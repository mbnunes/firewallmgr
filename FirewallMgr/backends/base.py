"""Abstract base class and shared system utilities for firewall backends.

Provides safe (shell-free) wrappers around FreeBSD ``sysrc(8)``, ``service(8)``,
``kldstat(8)``, ``kldload(8)``, atomic file writing with automatic backups, and
structured managed-rule persistence.
"""

from abc import ABC, abstractmethod
from datetime import datetime
import json
import os
import shutil
import sys
import tempfile
from platform import system
from subprocess import CompletedProcess, TimeoutExpired, run

from FirewallMgr import validate
from FirewallMgr.logger import log_debug, log_error, log_info, log_warning
from FirewallMgr.models import (
    BackendInfo,
    FirewallRule,
    FirewallStatus,
    LogEntry,
    StateEntry,
)
from FirewallMgr.presets import build_preset_rules

PREFIX = '/usr/local' if system() in ('FreeBSD', 'MidnightBSD', 'DragonFly') else sys.prefix
DEFAULT_STATE_DIR = f'{PREFIX}/etc/firewallmgr'
DEFAULT_BACKUP_DIR = f'{PREFIX}/etc/firewallmgr/backups'
MAX_BACKUPS_PER_FILE = 10

MANAGED_BEGIN = '# === BEGIN FIREWALLMGR MANAGED BLOCK (DO NOT EDIT BY HAND) ==='
MANAGED_END = '# === END FIREWALLMGR MANAGED BLOCK ==='


class FirewallError(Exception):
    """Base exception for firewall management failures."""


class ConfigValidationError(FirewallError):
    """Raised when a firewall configuration fails syntax validation."""


class BackendUnavailableError(FirewallError):
    """Raised when a requested firewall backend binary/module is unavailable."""


def run_cmd(*args, input_text=None, timeout=15, check=False):
    """Execute a system command safely without a shell.

    Args:
        *args (str): Program path/name and arguments.
        input_text (str or None): Optional stdin text.
        timeout (int): Maximum execution seconds.
        check (bool): Raise ``FirewallError`` if exit code is non-zero.

    Returns:
        CompletedProcess: Captured stdout/stderr result.
    """
    log_debug('Executing command: %s', ' '.join(str(a) for a in args))
    try:
        proc = run(
            [str(a) for a in args],
            input=input_text,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except FileNotFoundError as exc:
        if check:
            raise BackendUnavailableError(f'Command not found: {args[0]}') from exc
        return CompletedProcess(args, returncode=127, stdout='', stderr=str(exc))
    except TimeoutExpired as exc:
        if check:
            raise FirewallError(f'Command timed out: {args[0]}') from exc
        return CompletedProcess(args, returncode=124, stdout='', stderr=str(exc))
    except OSError as exc:
        if check:
            raise FirewallError(f'Failed to run {args[0]}: {exc}') from exc
        return CompletedProcess(args, returncode=1, stdout='', stderr=str(exc))

    if check and proc.returncode != 0:
        err = (proc.stderr or proc.stdout or '').strip()
        raise FirewallError(
            f'Command "{args[0]}" failed (exit {proc.returncode}): {err}'
        )
    return proc


_TRUSTED_BIN_DIRS = ('/sbin', '/usr/sbin', '/bin', '/usr/bin', '/usr/local/sbin', '/usr/local/bin')


def find_binary(name, extra_dirs=_TRUSTED_BIN_DIRS):
    """Locate a system executable in trusted FreeBSD directories.

    When running as root (euid == 0), never falls back to arbitrary ``PATH``
    entries so a tampered ``PATH`` cannot hijack privileged commands.
    """
    if '/' in (name or ''):
        return None
    for directory in extra_dirs:
        candidate = os.path.join(directory, name)
        if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
            return candidate
    if os.geteuid() == 0:
        return None
    return shutil.which(name)


def get_rc_var(var_name, default=''):
    """Read a variable from FreeBSD ``/etc/rc.conf`` via ``sysrc -n``."""
    validate.rc_conf_var(var_name, '')
    sysrc_bin = find_binary('sysrc') or 'sysrc'
    res = run_cmd(sysrc_bin, '-n', var_name)
    if res.returncode == 0:
        return res.stdout.strip()
    return default


def get_rc_bool(var_name):
    """Return True if an ``rc.conf`` boolean variable is enabled (YES/TRUE/ON/1)."""
    val = get_rc_var(var_name, 'NO').strip().lower()
    return val in ('yes', 'true', 'on', '1')


def set_rc_var(var_name, value):
    """Safely write a validated ``rc.conf`` variable via ``sysrc``."""
    validate.rc_conf_var(var_name, value)
    sysrc_bin = find_binary('sysrc') or 'sysrc'
    run_cmd(sysrc_bin, f'{var_name}={value}', check=True)
    log_info('sysrc set %s="%s"', var_name, value)


def del_rc_var(var_name):
    """Remove a variable from ``/etc/rc.conf`` via ``sysrc -x``."""
    validate.rc_conf_var(var_name, '')
    sysrc_bin = find_binary('sysrc') or 'sysrc'
    run_cmd(sysrc_bin, '-x', var_name, check=False)


def run_service(service_name, action):
    """Control a FreeBSD ``rc(8)`` service via ``/usr/sbin/service``."""
    service_bin = find_binary('service') or '/usr/sbin/service'
    return run_cmd(service_bin, service_name, action, timeout=30)


def is_kld_loaded(*module_names):
    """Return True if any of the given kernel module names appear in ``kldstat``."""
    kldstat_bin = find_binary('kldstat') or '/sbin/kldstat'
    res = run_cmd(kldstat_bin)
    if res.returncode != 0:
        return False
    loaded = set()
    for line in res.stdout.splitlines()[1:]:
        parts = line.split()
        if parts:
            loaded.add(parts[-1].strip().lower())
    for mod in module_names:
        m_low = mod.lower()
        if m_low in loaded or f'{m_low}.ko' in loaded:
            return True
    return False


def ensure_kld_loaded(module_name):
    """Load a kernel module via ``kldload`` if not already loaded."""
    if is_kld_loaded(module_name):
        return True
    kldload_bin = find_binary('kldload') or '/sbin/kldload'
    res = run_cmd(kldload_bin, module_name)
    if res.returncode == 0:
        log_info('Loaded kernel module %s', module_name)
        return True
    log_warning('Could not load kernel module %s: %s', module_name, res.stderr.strip())
    return False


def atomic_write_file(path, content, mode=0o644):
    """Atomically write ``content`` to ``path``, refusing symlinks."""
    if os.path.islink(path):
        raise FirewallError(f'Refusing to overwrite symlink: {path}')
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    fd, tmp_path = tempfile.mkstemp(prefix='.fwm_', dir=parent)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


def backup_file(path, backup_dir=DEFAULT_BACKUP_DIR):
    """Create a timestamped backup copy of ``path`` if it exists.

    Returns:
        str or None: Path to the created backup file, or None if ``path`` does
        not exist or is a symlink.
    """
    if os.path.islink(path) or not os.path.isfile(path):
        return None
    os.makedirs(backup_dir, mode=0o700, exist_ok=True)
    try:
        os.chmod(backup_dir, 0o700)
    except OSError:
        pass
    base = os.path.basename(path)
    stamp = datetime.now().strftime('%Y%m%d-%H%M%S-%f')
    dst = os.path.join(backup_dir, f'{base}.{stamp}.bak')
    shutil.copy2(path, dst)
    try:
        os.chmod(dst, 0o600)
    except OSError:
        pass
    _prune_old_backups(backup_dir, base)
    return dst


def _prune_old_backups(backup_dir, base_name):
    """Keep only the most recent ``MAX_BACKUPS_PER_FILE`` backups for a file."""
    prefix = f'{base_name}.'
    try:
        matches = sorted(
            f for f in os.listdir(backup_dir)
            if f.startswith(prefix) and f.endswith('.bak')
        )
        for stale in matches[:-MAX_BACKUPS_PER_FILE]:
            try:
                os.unlink(os.path.join(backup_dir, stale))
            except OSError:
                pass
    except OSError:
        pass


def replace_managed_block(existing_text, block_lines, default_template):
    """Insert or replace the FirewallMgr managed block inside a config file.

    Preserves user-defined configuration outside the markers. If the file was
    empty, ``default_template`` (containing the markers) is used.
    """
    rendered_block = '\n'.join([MANAGED_BEGIN, *block_lines, MANAGED_END])
    if not existing_text or not existing_text.strip():
        return default_template.replace(
            f'{MANAGED_BEGIN}\n{MANAGED_END}',
            rendered_block,
        )

    lines = existing_text.splitlines()
    start_idx = None
    end_idx = None
    for idx, line in enumerate(lines):
        if line.strip() == MANAGED_BEGIN and start_idx is None:
            start_idx = idx
        elif line.strip() == MANAGED_END and start_idx is not None:
            end_idx = idx
            break

    if start_idx is not None and end_idx is not None:
        new_lines = lines[:start_idx] + [MANAGED_BEGIN, *block_lines, MANAGED_END] + lines[end_idx + 1:]
        return '\n'.join(new_lines).rstrip() + '\n'

    return existing_text.rstrip() + '\n\n' + rendered_block + '\n'


class FirewallBackend(ABC):
    """Unified interface implemented by IPFW, PF, and IPFILTER drivers."""

    name = ''
    display_name = ''
    description = ''
    config_path = ''

    def __init__(self, state_dir=DEFAULT_STATE_DIR, backup_dir=DEFAULT_BACKUP_DIR):
        self.state_dir = state_dir
        self.backup_dir = backup_dir

    @property
    def rules_store_path(self):
        """Path to the JSON metadata store of FirewallMgr-managed rules."""
        return os.path.join(self.state_dir, f'{self.name}_rules.json')

    @property
    def panic_flag_path(self):
        """Path to the panic mode state marker for this backend."""
        return os.path.join(self.state_dir, f'{self.name}.panic')

    # -- Availability & status ------------------------------------------------

    @abstractmethod
    def is_available(self):
        """Return True if the required binaries exist on the host."""

    @abstractmethod
    def is_kernel_loaded(self):
        """Return True if the kernel module is loaded."""

    @abstractmethod
    def is_enabled_rc(self):
        """Return True if enabled in ``/etc/rc.conf``."""

    @abstractmethod
    def is_running(self):
        """Return True if the firewall service is currently active."""

    @abstractmethod
    def get_status(self):
        """Return a populated ``FirewallStatus`` snapshot."""

    def get_info(self):
        """Return a ``BackendInfo`` discovery descriptor."""
        return BackendInfo(
            name=self.name,
            display_name=self.display_name,
            description=self.description,
            available=self.is_available(),
            kernel_loaded=self.is_kernel_loaded(),
            enabled_rc=self.is_enabled_rc(),
            running=self.is_running(),
            config_path=self.config_path,
        )

    # -- Service lifecycle ----------------------------------------------------

    @abstractmethod
    def enable_service(self):
        """Enable in ``rc.conf``, ensure safe config exists, and start service."""

    @abstractmethod
    def disable_service(self):
        """Stop the firewall service and disable it in ``rc.conf``."""

    @abstractmethod
    def reload(self):
        """Validate and reload rules cleanly without dropping existing config."""

    # -- Rule management ------------------------------------------------------

    def load_managed_rules(self):
        """Load FirewallMgr-managed rules from the persistent JSON store."""
        if not os.path.isfile(self.rules_store_path):
            return []
        try:
            with open(self.rules_store_path, 'r', encoding='utf-8') as fh:
                payload = json.load(fh)
            if not isinstance(payload, list):
                return []
            rules = []
            for item in payload:
                try:
                    rules.append(FirewallRule.from_dict(item))
                except (ValueError, TypeError) as exc:
                    log_warning('Skipping invalid stored rule: %s', exc)
            return rules
        except (OSError, json.JSONDecodeError) as exc:
            log_error('Failed to load managed rules from %s: %s', self.rules_store_path, exc)
            return []

    def save_managed_rules(self, rules):
        """Persist validated managed rules to JSON atomically."""
        validated = [r.validated() for r in rules]
        data = json.dumps([r.to_dict() for r in validated], indent=2) + '\n'
        atomic_write_file(self.rules_store_path, data, mode=0o600)
        return validated

    @abstractmethod
    def render_rule(self, rule, index=0):
        """Translate one ``FirewallRule`` into native backend syntax line(s)."""

    @abstractmethod
    def apply_managed_rules(self, rules):
        """Write, validate, and apply ``rules`` to the backend."""

    @abstractmethod
    def list_live_rules(self):
        """Return currently active kernel rules as ``list[FirewallRule]``."""

    def list_rules(self, include_live=False):
        """Return managed rules, optionally followed by live system rules."""
        managed = self.load_managed_rules()
        if not include_live:
            return managed
        return managed + self.list_live_rules()

    def add_rule(self, rule, position=None):
        """Validate, insert, and apply a new managed rule."""
        clean = rule.validated()
        rules = self.load_managed_rules()
        if position is None or position >= len(rules):
            rules.append(clean)
        else:
            rules.insert(max(0, position), clean)
        self._commit_rules(rules)
        return clean

    def update_rule(self, rule_id, updated_rule):
        """Replace an existing managed rule by ``rule_id`` and apply."""
        clean = updated_rule.validated()
        clean.rule_id = rule_id
        rules = self.load_managed_rules()
        replaced = False
        for idx, existing in enumerate(rules):
            if existing.rule_id == rule_id:
                rules[idx] = clean
                replaced = True
                break
        if not replaced:
            raise FirewallError(f'Rule "{rule_id}" not found.')
        self._commit_rules(rules)
        return clean

    def delete_rule(self, rule_id):
        """Remove a managed rule by ``rule_id`` and apply."""
        rules = self.load_managed_rules()
        new_rules = [r for r in rules if r.rule_id != rule_id]
        if len(new_rules) == len(rules):
            raise FirewallError(f'Rule "{rule_id}" not found.')
        self._commit_rules(new_rules)

    def move_rule(self, rule_id, delta):
        """Reorder a managed rule up (delta=-1) or down (delta=+1) and apply."""
        rules = self.load_managed_rules()
        idx = next((i for i, r in enumerate(rules) if r.rule_id == rule_id), None)
        if idx is None:
            raise FirewallError(f'Rule "{rule_id}" not found.')
        new_idx = max(0, min(len(rules) - 1, idx + delta))
        if new_idx == idx:
            return False
        item = rules.pop(idx)
        rules.insert(new_idx, item)
        self._commit_rules(rules)
        return True

    def _commit_rules(self, rules):
        """Apply rules first (validating), then persist JSON metadata on success."""
        self.apply_managed_rules(rules)
        self.save_managed_rules(rules)

    # -- Presets (Simple Mode) ------------------------------------------------

    def is_preset_enabled(self, preset_id):
        """Return True if all rules belonging to ``preset_id`` are active."""
        rules = self.load_managed_rules()
        matched = [r for r in rules if r.preset_id == preset_id and r.enabled]
        return len(matched) > 0

    def set_preset_enabled(self, preset_id, enabled, source='any', interface='any'):
        """Enable or disable a common service preset atomically."""
        rules = [r for r in self.load_managed_rules() if r.preset_id != preset_id]
        if enabled:
            preset_rules = build_preset_rules(
                preset_id, source=source, interface=interface
            )
            rules.extend(preset_rules)
        self._commit_rules(rules)

    # -- Panic mode -----------------------------------------------------------

    def is_panic_active(self):
        """Return True if panic mode is currently active for this backend."""
        return os.path.isfile(self.panic_flag_path)

    def _mark_panic(self, active):
        os.makedirs(self.state_dir, exist_ok=True)
        if active:
            atomic_write_file(self.panic_flag_path, 'PANIC_ACTIVE\n', mode=0o644)
        else:
            try:
                os.unlink(self.panic_flag_path)
            except FileNotFoundError:
                pass

    @abstractmethod
    def panic_enable(self):
        """Immediately block all inbound and outbound non-loopback traffic."""

    @abstractmethod
    def panic_disable(self):
        """Restore normal firewall rules after panic mode."""

    # -- Config validation & inspection ---------------------------------------

    @abstractmethod
    def validate_config(self, config_text=None):
        """Validate configuration syntax. Returns ``(ok: bool, output: str)``."""

    def read_config_text(self):
        """Return raw configuration file text for inspection."""
        if self.config_path and os.path.isfile(self.config_path):
            try:
                with open(self.config_path, 'r', encoding='utf-8', errors='replace') as fh:
                    return fh.read()
            except OSError as exc:
                return f'# Unable to read {self.config_path}: {exc}\n'
        return ''

    # -- Monitoring (Logs & States) -------------------------------------------

    @abstractmethod
    def list_states(self, limit=300):
        """Return active stateful connections as ``list[StateEntry]``."""

    @abstractmethod
    def read_logs(self, limit=200):
        """Return recent blocked/logged packet events as ``list[LogEntry]``."""
