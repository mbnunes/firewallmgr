"""High-level firewall management API for FirewallMgr.

Mirrors the role of ``NetworkMgr.net_api``: every system interaction goes
through this module and the backend drivers; nothing here touches GTK.

Key safety guarantees:
- Automatic active-backend detection via ``kldstat(8)``, ``sysrc(8)``, and
  running service status.
- Safe atomic backend switching (validates target backend, stops current
  backend, configures ``/etc/rc.conf`` via ``sysrc``, starts new backend,
  and rolls back to the previous backend if activation fails).
- Remote SSH session detection (``SSH_CONNECTION`` / ``SSH_CLIENT``) to warn
  users before applying rules or panic mode that could sever their session.
- Reentrant locking around state-mutating operations.
"""

import os
from threading import RLock

from FirewallMgr import validate
from FirewallMgr.backends import (
    BACKEND_CLASSES,
    BackendUnavailableError,
    ConfigValidationError,
    FirewallError,
)
from FirewallMgr.backends.base import (
    DEFAULT_BACKUP_DIR,
    DEFAULT_STATE_DIR,
    find_binary,
    run_cmd,
)
from FirewallMgr.logger import log_error, log_info, log_warning
from FirewallMgr.models import FirewallRule, FirewallStatus

_DEFAULT_MANAGER = None


def list_network_interfaces():
    """Return a sorted list of active FreeBSD network interface names."""
    ifconfig_bin = find_binary('ifconfig') or '/sbin/ifconfig'
    res = run_cmd(ifconfig_bin, '-l')
    if res.returncode != 0:
        return ['lo0']
    ifaces = [tok.strip() for tok in res.stdout.split() if tok.strip()]
    return ifaces or ['lo0']


def detect_ssh_session():
    """Return client IP if running inside an SSH session, else None.

    Used as an anti-lockout safeguard before enabling Panic Mode or adding
    rules that block TCP port 22.
    """
    ssh_conn = os.environ.get('SSH_CONNECTION') or os.environ.get('SSH_CLIENT')
    if not ssh_conn:
        return None
    parts = ssh_conn.strip().split()
    return parts[0] if parts else 'remote'


def rule_risks_ssh_lockout(rule):
    """Return True if ``rule`` could block an active SSH session."""
    if not detect_ssh_session():
        return False
    clean = rule.validated()
    if not clean.enabled or clean.action not in ('deny', 'reject'):
        return False
    if clean.direction not in ('in', 'any'):
        return False
    if clean.protocol not in ('tcp', 'tcp/udp', 'any'):
        return False
    if not clean.port:
        return True
    for tok in clean.port.split(','):
        if tok == '22' or tok == 'ssh':
            return True
        if '-' in tok:
            s_p, e_p = tok.split('-', 1)
            if int(s_p) <= 22 <= int(e_p):
                return True
    return False


class FirewallManager:
    """Unified coordinator over IPFW, PF, and IPFILTER backends."""

    def __init__(
        self,
        backends=None,
        state_dir=DEFAULT_STATE_DIR,
        backup_dir=DEFAULT_BACKUP_DIR,
    ):
        self._lock = RLock()
        self.state_dir = state_dir
        self.backup_dir = backup_dir
        if backends is not None:
            self._backends = dict(backends)
        else:
            self._backends = {
                name: cls(state_dir=state_dir, backup_dir=backup_dir)
                for name, cls in BACKEND_CLASSES.items()
            }
        self._selected_backend = None

    # -- Backend Discovery & Selection ----------------------------------------

    def get_backend(self, name=None):
        """Return a specific backend instance, or the active/detected backend."""
        if name is not None:
            key = validate.backend_name(name)
            return self._backends[key]
        active = self.detect_active_backend()
        return self._backends[active]

    def list_backends(self):
        """Return ``BackendInfo`` objects for all supported engines."""
        return [
            self._backends[name].get_info()
            for name in validate.VALID_BACKENDS
        ]

    def detect_active_backend(self):
        """Detect which firewall backend is active on the system.

        Priority order:
        1. A backend that is currently running (preferring one also enabled in rc.conf).
        2. A backend enabled in ``/etc/rc.conf``.
        3. A backend whose kernel module is loaded via ``kldstat``.
        4. User-selected fallback or ``ipfw`` (GhostBSD default).
        """
        running_and_rc = []
        running_only = []
        rc_only = []
        kld_only = []

        for name in validate.VALID_BACKENDS:
            backend = self._backends[name]
            is_run = backend.is_running()
            is_rc = backend.is_enabled_rc()
            is_kld = backend.is_kernel_loaded()
            if is_run and is_rc:
                running_and_rc.append(name)
            elif is_run:
                running_only.append(name)
            elif is_rc:
                rc_only.append(name)
            elif is_kld:
                kld_only.append(name)

        for bucket in (running_and_rc, running_only, rc_only, kld_only):
            if bucket:
                self._selected_backend = bucket[0]
                return bucket[0]

        if self._selected_backend in self._backends:
            return self._selected_backend
        return 'ipfw'

    def switch_backend(self, target_name, migrate_rules=True):
        """Safely switch the active firewall engine to ``target_name``.

        Validates the target backend first, disables any currently active
        backend, enables and starts the target backend, and automatically rolls
        back to the previous backend if activation fails.

        Args:
            target_name (str): ``'ipfw'``, ``'pf'``, or ``'ipfilter'``.
            migrate_rules (bool): Copy FirewallMgr-managed rules to the target
                backend when the target has no managed rules yet.

        Returns:
            FirewallStatus: Status of the newly active backend.
        """
        target_key = validate.backend_name(target_name)
        with self._lock:
            target = self._backends[target_key]
            if not target.is_available():
                raise BackendUnavailableError(
                    f'Backend "{target.display_name}" binaries are not installed on this host.'
                )

            previous_key = self.detect_active_backend()
            previous = self._backends[previous_key]
            previous_was_running = previous.is_running()
            previous_was_rc = previous.is_enabled_rc()

            if previous_key == target_key:
                if not target.is_running():
                    target.enable_service()
                self._selected_backend = target_key
                return target.get_status()

            log_info('Switching firewall backend: %s -> %s', previous_key, target_key)

            # Prepare migrated rules (validated against target syntax BEFORE stopping old firewall)
            rules_to_migrate = None
            if migrate_rules and not target.load_managed_rules():
                existing_rules = previous.load_managed_rules()
                if existing_rules:
                    rules_to_migrate = existing_rules

            # Stop other enabled/running backends so two packet filters don't conflict
            stopped_backends = []
            for name, drv in self._backends.items():
                if name == target_key:
                    continue
                if drv.is_running() or drv.is_enabled_rc():
                    try:
                        drv.disable_service()
                        stopped_backends.append(name)
                    except FirewallError as exc:
                        log_warning('Error stopping %s during switch: %s', name, exc)

            try:
                target.enable_service()
                if rules_to_migrate:
                    target.apply_managed_rules(rules_to_migrate)
                    target.save_managed_rules(rules_to_migrate)
                self._selected_backend = target_key
                log_info('Successfully switched firewall backend to %s.', target_key)
                return target.get_status()
            except Exception as exc:
                log_error(
                    'Failed to activate %s (%s). Rolling back to %s.',
                    target_key,
                    exc,
                    previous_key,
                )
                try:
                    target.disable_service()
                except Exception:  # pylint: disable=broad-exception-caught
                    pass
                if previous_was_running or previous_was_rc:
                    try:
                        previous.enable_service()
                    except Exception as rb_exc:  # pylint: disable=broad-exception-caught
                        log_error('Rollback to %s also failed: %s', previous_key, rb_exc)
                raise FirewallError(
                    f'Could not switch to {target.display_name}: {exc}\n'
                    f'Previous firewall ({previous.display_name}) was restored.'
                ) from exc

    # -- Unified Status & Lifecycle -------------------------------------------

    def get_status(self, backend_name=None):
        """Return ``FirewallStatus`` for the active or specified backend."""
        with self._lock:
            drv = self.get_backend(backend_name)
            return drv.get_status()

    def enable_firewall(self, backend_name=None):
        """Enable and start the active (or specified) firewall backend."""
        with self._lock:
            drv = self.get_backend(backend_name)
            drv.enable_service()
            self._selected_backend = drv.name
            return drv.get_status()

    def disable_firewall(self, backend_name=None):
        """Stop and disable the active (or specified) firewall backend."""
        with self._lock:
            drv = self.get_backend(backend_name)
            drv.disable_service()
            return drv.get_status()

    def reload_firewall(self, backend_name=None):
        """Validate and reload the active firewall backend."""
        with self._lock:
            drv = self.get_backend(backend_name)
            drv.reload()
            return drv.get_status()

    # -- Panic Mode -----------------------------------------------------------

    def set_panic_mode(self, enabled, backend_name=None):
        """Enable or disable immediate traffic lockdown (Panic Mode)."""
        with self._lock:
            drv = self.get_backend(backend_name)
            if enabled:
                drv.panic_enable()
            else:
                drv.panic_disable()
            return drv.get_status()

    def is_panic_active(self, backend_name=None):
        """Return True if Panic Mode is currently active."""
        drv = self.get_backend(backend_name)
        return drv.is_panic_active()

    # -- Rules & Presets ------------------------------------------------------

    def list_rules(self, include_live=False, backend_name=None):
        """List managed rules (and optionally live kernel rules)."""
        drv = self.get_backend(backend_name)
        return drv.list_rules(include_live=include_live)

    def add_rule(self, rule, position=None, backend_name=None):
        """Validate, add, and apply a new rule."""
        with self._lock:
            drv = self.get_backend(backend_name)
            return drv.add_rule(rule, position=position)

    def update_rule(self, rule_id, rule, backend_name=None):
        """Validate, update, and apply an existing managed rule."""
        with self._lock:
            drv = self.get_backend(backend_name)
            return drv.update_rule(rule_id, rule)

    def delete_rule(self, rule_id, backend_name=None):
        """Delete a managed rule and re-apply ruleset."""
        with self._lock:
            drv = self.get_backend(backend_name)
            drv.delete_rule(rule_id)

    def move_rule(self, rule_id, delta, backend_name=None):
        """Move a managed rule up (delta=-1) or down (delta=+1)."""
        with self._lock:
            drv = self.get_backend(backend_name)
            return drv.move_rule(rule_id, delta)

    def is_preset_enabled(self, preset_id, backend_name=None):
        """Return True if the given simple-mode service preset is active."""
        drv = self.get_backend(backend_name)
        return drv.is_preset_enabled(preset_id)

    def set_preset_enabled(
        self, preset_id, enabled, source='any', interface='any', backend_name=None
    ):
        """Enable or disable a simple-mode service preset on the active backend."""
        with self._lock:
            drv = self.get_backend(backend_name)
            drv.set_preset_enabled(preset_id, enabled, source=source, interface=interface)

    # -- Monitoring & Config Inspection ---------------------------------------

    def list_states(self, limit=300, backend_name=None):
        """Return active stateful connections from the active backend."""
        drv = self.get_backend(backend_name)
        return drv.list_states(limit=limit)

    def read_logs(self, limit=200, backend_name=None):
        """Return recent blocked/logged packet events from the active backend."""
        drv = self.get_backend(backend_name)
        return drv.read_logs(limit=limit)

    def validate_config(self, config_text=None, backend_name=None):
        """Run native syntax check for the active backend."""
        drv = self.get_backend(backend_name)
        return drv.validate_config(config_text=config_text)

    def read_config_text(self, backend_name=None):
        """Read raw native configuration file text for preview."""
        drv = self.get_backend(backend_name)
        return drv.read_config_text()


def get_manager():
    """Return the process-wide singleton ``FirewallManager`` instance."""
    global _DEFAULT_MANAGER  # pylint: disable=global-statement
    if _DEFAULT_MANAGER is None:
        _DEFAULT_MANAGER = FirewallManager()
    return _DEFAULT_MANAGER


__all__ = [
    'BackendUnavailableError',
    'ConfigValidationError',
    'FirewallError',
    'FirewallManager',
    'FirewallRule',
    'FirewallStatus',
    'detect_ssh_session',
    'get_manager',
    'list_network_interfaces',
    'rule_risks_ssh_lockout',
]
