"""PF (Packet Filter) firewall backend driver for FreeBSD / GhostBSD.

Manages:
- ``/etc/rc.conf`` variables via ``sysrc``: ``pf_enable``, ``pflog_enable``,
  and ``pf_rules`` (default ``/etc/pf.conf``).
- Structured FirewallMgr managed block inside ``/etc/pf.conf`` while preserving
  user-defined macros, tables, NAT rules, and options outside the block.
- Mandatory pre-apply syntax validation via ``pfctl -nf <tmpfile>`` before
  atomically replacing ``/etc/pf.conf`` and reloading with ``pfctl -f``.
- Live rules (``pfctl -sr``), active states (``pfctl -ss``), and blocked packet
  log inspection via ``tcpdump -n -e -ttt -r /var/log/pflog``.
"""

import os
import re
import tempfile

from FirewallMgr.backends.base import (
    DEFAULT_BACKUP_DIR,
    DEFAULT_STATE_DIR,
    MANAGED_BEGIN,
    MANAGED_END,
    ConfigValidationError,
    FirewallBackend,
    FirewallError,
    atomic_write_file,
    backup_file,
    ensure_kld_loaded,
    find_binary,
    get_rc_bool,
    get_rc_var,
    is_kld_loaded,
    replace_managed_block,
    run_cmd,
    run_service,
    set_rc_var,
)
from FirewallMgr.logger import log_info, log_warning
from FirewallMgr.models import FirewallRule, FirewallStatus, LogEntry, StateEntry

DEFAULT_PF_CONF = '/etc/pf.conf'
DEFAULT_PFLOG_FILE = '/var/log/pflog'

DEFAULT_PF_TEMPLATE = f"""# GhostBSD / FreeBSD PF configuration managed by FirewallMgr
set skip on lo0
scrub in all

# Default workstation policy: block unsolicited inbound, allow stateful outbound
block in log all
pass out all keep state

{MANAGED_BEGIN}
{MANAGED_END}
"""

_PF_STATE_RE = re.compile(
    r'^(?P<iface>\S+)\s+(?P<proto>\S+)\s+(?P<ep1>\S+)\s+(?P<arrow><-|->)\s+'
    r'(?P<ep2>\S+)\s+(?P<state>.+)$'
)
_PFLOG_LINE_RE = re.compile(
    r'^(?P<ts>\S+\s+\S+|\S+)\s+rule\s+(?P<rule>[^:]+):\s+'
    r'(?P<action>block|pass)\s+(?P<dir>in|out)\s+on\s+(?P<iface>[^:]+):\s+'
    r'(?P<rest>.+)$'
)
_PFLOG_ADDR_RE = re.compile(r'(?P<src>\S+)\s+>\s+(?P<dst>[^:]+):')


class PfBackend(FirewallBackend):
    """FreeBSD / GhostBSD PF (Packet Filter) backend."""

    name = 'pf'
    display_name = 'PF (Packet Filter)'
    description = (
        'OpenBSD Packet Filter ported to FreeBSD: expressive ruleset syntax, '
        'stateful inspection, NAT, tables, and pflog binary logging.'
    )

    def __init__(
        self,
        state_dir=DEFAULT_STATE_DIR,
        backup_dir=DEFAULT_BACKUP_DIR,
        pf_conf=None,
        pflog_file=DEFAULT_PFLOG_FILE,
    ):
        super().__init__(state_dir=state_dir, backup_dir=backup_dir)
        self.config_path = pf_conf or get_rc_var('pf_rules', DEFAULT_PF_CONF) or DEFAULT_PF_CONF
        self.pflog_file = pflog_file

    def _pfctl_bin(self):
        return find_binary('pfctl') or '/sbin/pfctl'

    # -- Availability & Status ------------------------------------------------

    def is_available(self):
        return find_binary('pfctl') is not None

    def is_kernel_loaded(self):
        return is_kld_loaded('pf', 'pf.ko')

    def is_enabled_rc(self):
        return get_rc_bool('pf_enable')

    def is_running(self):
        if not self.is_available():
            return False
        res = run_cmd(self._pfctl_bin(), '-s', 'info')
        if res.returncode != 0:
            return False
        return 'Status: Enabled' in res.stdout

    def get_rc_settings(self):
        """Return PF-specific ``rc.conf`` settings."""
        return {
            'pf_enable': get_rc_bool('pf_enable'),
            'pflog_enable': get_rc_bool('pflog_enable'),
            'pf_rules': self.config_path,
        }

    def update_rc_settings(self, pflog_enable=None):
        """Update PF rc.conf logging settings."""
        if pflog_enable is not None:
            set_rc_var('pflog_enable', 'YES' if pflog_enable else 'NO')
            if pflog_enable:
                ensure_kld_loaded('pflog')
                run_service('pflog', 'onestart')
            else:
                run_service('pflog', 'onestop')

    def get_status(self):
        running = self.is_running()
        live_rules = self.list_live_rules() if running else []
        states = self.list_states(limit=500) if running else []
        return FirewallStatus(
            backend=self.name,
            display_name=self.display_name,
            running=running,
            enabled_rc=self.is_enabled_rc(),
            kernel_loaded=self.is_kernel_loaded(),
            panic_active=self.is_panic_active(),
            profile='pf.conf',
            rule_count=len(live_rules) or len(self.load_managed_rules()),
            state_count=len(states),
            logging_enabled=get_rc_bool('pflog_enable'),
            config_path=self.config_path,
            extra={
                'pf_rules': self.config_path,
                'pflog_enable': 'YES' if get_rc_bool('pflog_enable') else 'NO',
            },
        )

    # -- Service Lifecycle ----------------------------------------------------

    def ensure_config_exists(self):
        """Create a safe GhostBSD default ``/etc/pf.conf`` if absent."""
        if os.path.isfile(self.config_path) and os.path.getsize(self.config_path) > 0:
            return
        ok, msg = self.validate_config(DEFAULT_PF_TEMPLATE)
        if not ok:
            raise ConfigValidationError(f'Default PF config failed validation: {msg}')
        atomic_write_file(self.config_path, DEFAULT_PF_TEMPLATE, mode=0o644)
        log_info('Created default PF configuration at %s', self.config_path)

    def enable_service(self):
        if not self.is_available():
            raise FirewallError('pfctl binary not found on this system.')
        ensure_kld_loaded('pf')
        ensure_kld_loaded('pflog')
        self.ensure_config_exists()
        ok, msg = self.validate_config()
        if not ok:
            raise ConfigValidationError(
                f'{self.config_path} has syntax errors:\n{msg}'
            )
        set_rc_var('pf_enable', 'YES')
        set_rc_var('pflog_enable', 'YES')
        set_rc_var('pf_rules', self.config_path)
        run_service('pflog', 'onestart')
        res = run_service('pf', 'restart')
        if res.returncode != 0:
            res = run_service('pf', 'onestart')
            if res.returncode != 0:
                raise FirewallError(
                    f'Failed to start PF service: {(res.stderr or res.stdout).strip()}'
                )
        if self.load_managed_rules():
            self.apply_managed_rules(self.load_managed_rules())
        log_info('PF firewall enabled and started.')

    def disable_service(self):
        self._mark_panic(False)
        run_service('pf', 'onestop')
        run_service('pflog', 'onestop')
        set_rc_var('pf_enable', 'NO')
        set_rc_var('pflog_enable', 'NO')
        log_info('PF firewall stopped and disabled.')

    def reload(self):
        if not self.is_available():
            raise FirewallError('pfctl binary not found.')
        ok, msg = self.validate_config()
        if not ok:
            raise ConfigValidationError(f'PF syntax validation failed:\n{msg}')
        res = run_cmd(self._pfctl_bin(), '-f', self.config_path)
        if res.returncode != 0:
            raise FirewallError(
                f'Failed to reload PF rules: {(res.stderr or res.stdout).strip()}'
            )

    # -- Rule Rendering & Application -----------------------------------------

    @staticmethod
    def _format_pf_port(port_spec):
        if not port_spec:
            return ''
        parts = [tok.replace('-', ':') for tok in port_spec.split(',') if tok]
        if len(parts) == 1:
            return f'port {parts[0]}'
        return f'port {{ {", ".join(parts)} }}'

    @staticmethod
    def _format_pf_addr(addr):
        if addr == 'me':
            return '(self)'
        return addr

    def render_rule(self, rule, index=0):
        """Translate one ``FirewallRule`` into a valid PF rule line."""
        del index
        clean = rule.validated()
        act_map = {
            'allow': 'pass',
            'deny': 'block drop',
            'reject': 'block return',
        }
        parts = [act_map[clean.action]]
        if clean.direction in ('in', 'out'):
            parts.append(clean.direction)
        if clean.log:
            parts.append('log')
        parts.append('quick')
        if clean.interface != 'any':
            parts.extend(['on', clean.interface])

        if clean.protocol == 'icmp':
            parts.extend(['inet', 'proto', 'icmp'])
        elif clean.protocol == 'icmp6':
            parts.extend(['inet6', 'proto', 'icmp6'])
        elif clean.protocol == 'tcp/udp':
            parts.extend(['proto', '{ tcp, udp }'])
        elif clean.protocol in ('tcp', 'udp'):
            parts.extend(['proto', clean.protocol])

        parts.extend([
            'from', self._format_pf_addr(clean.source),
            'to', self._format_pf_addr(clean.destination),
        ])

        if clean.port and clean.protocol in ('tcp', 'udp', 'tcp/udp'):
            parts.append(self._format_pf_port(clean.port))

        if clean.action == 'allow':
            if clean.protocol == 'tcp':
                parts.extend(['flags', 'S/SA', 'keep', 'state'])
            else:
                parts.extend(['keep', 'state'])

        line = ' '.join(parts)
        tag = f'[fwm:{clean.rule_id}]'
        comment_suffix = f' # {tag} {clean.comment}' if clean.comment else f' # {tag}'
        return [f'{line}{comment_suffix}']

    def render_config_with_rules(self, rules):
        """Produce the full ``/etc/pf.conf`` content with updated managed rules."""
        existing = self.read_config_text()
        block_lines = []
        for idx, rule in enumerate(rules):
            clean = rule.validated()
            rendered = self.render_rule(clean, index=idx)
            if not clean.enabled:
                block_lines.extend(f'# DISABLED: {ln}' for ln in rendered)
            else:
                block_lines.extend(rendered)
        return replace_managed_block(existing, block_lines, DEFAULT_PF_TEMPLATE)

    def validate_config(self, config_text=None):
        """Validate PF configuration via ``pfctl -nf`` without applying it."""
        if not self.is_available():
            return True, 'pfctl binary unavailable (syntax check skipped).'

        pfctl_bin = self._pfctl_bin()
        if config_text is None:
            if not os.path.isfile(self.config_path):
                return False, f'Configuration file not found: {self.config_path}'
            res = run_cmd(pfctl_bin, '-nf', self.config_path)
            ok = res.returncode == 0
            return ok, (res.stderr or res.stdout or 'PF syntax OK.').strip()

        fd, tmp_path = tempfile.mkstemp(prefix='fwm_pf_check_', suffix='.conf')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                fh.write(config_text)
            res = run_cmd(pfctl_bin, '-nf', tmp_path)
            ok = res.returncode == 0
            return ok, (res.stderr or res.stdout or 'PF syntax OK.').strip()
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def apply_managed_rules(self, rules):
        """Validate with ``pfctl -nf``, atomically update ``pf.conf``, and reload."""
        new_conf = self.render_config_with_rules(rules)
        ok, msg = self.validate_config(new_conf)
        if not ok:
            raise ConfigValidationError(f'PF syntax error (changes NOT applied):\n{msg}')

        backup_file(self.config_path, self.backup_dir)
        atomic_write_file(self.config_path, new_conf, mode=0o644)

        if self.is_running():
            res = run_cmd(self._pfctl_bin(), '-f', self.config_path)
            if res.returncode != 0:
                raise FirewallError(
                    f'pfctl failed to load {self.config_path}: '
                    f'{(res.stderr or res.stdout).strip()}'
                )

    def list_live_rules(self):
        """Parse active kernel PF rules from ``pfctl -sr``."""
        if not self.is_available():
            return []
        res = run_cmd(self._pfctl_bin(), '-sr')
        if res.returncode != 0:
            return []
        return self.parse_pf_rules_output(res.stdout)

    @staticmethod
    def parse_pf_rules_output(output):
        """Parse ``pfctl -sr`` lines into read-only ``FirewallRule`` entries."""
        rules = []
        for idx, raw in enumerate((output or '').splitlines(), start=1):
            sline = raw.strip()
            if not sline or sline.startswith('#'):
                continue
            tokens = sline.split()
            act = 'allow' if tokens[0] == 'pass' else (
                'reject' if 'return' in tokens[:3] else 'deny'
            )
            direction = 'in' if 'in' in tokens[:4] else ('out' if 'out' in tokens[:4] else 'any')
            log_flag = 'log' in tokens[:5]
            iface = 'any'
            if 'on' in tokens:
                o_idx = tokens.index('on')
                if o_idx + 1 < len(tokens):
                    iface = tokens[o_idx + 1]
            proto = 'any'
            if 'proto' in tokens:
                p_idx = tokens.index('proto')
                if p_idx + 1 < len(tokens):
                    p_val = tokens[p_idx + 1].strip('{}')
                    if p_val in ('tcp', 'udp', 'icmp', 'icmp6'):
                        proto = p_val
            src = 'any'
            dst = 'any'
            if 'from' in tokens:
                f_idx = tokens.index('from')
                if f_idx + 1 < len(tokens):
                    src = tokens[f_idx + 1]
            if 'to' in tokens:
                t_idx = tokens.index('to')
                if t_idx + 1 < len(tokens):
                    dst = tokens[t_idx + 1]
            port = ''
            if 'port' in tokens:
                pt_idx = tokens.index('port')
                if pt_idx + 1 < len(tokens):
                    val = tokens[pt_idx + 1]
                    if val == '=' and pt_idx + 2 < len(tokens):
                        port = tokens[pt_idx + 2]
                    else:
                        port = val.strip('{}')

            rules.append(
                FirewallRule(
                    rule_id=f'pf_live_{idx}',
                    rule_number=idx,
                    action=act,
                    direction=direction,
                    protocol=proto,
                    port=port,
                    source=src,
                    destination=dst,
                    interface=iface,
                    enabled=True,
                    log=log_flag,
                    comment=sline,
                    raw_line=sline,
                    is_system=True,
                )
            )
        return rules

    # -- Panic Mode -----------------------------------------------------------

    def panic_enable(self):
        if not self.is_available():
            raise FirewallError('pfctl binary not found.')
        ensure_kld_loaded('pf')
        backup_file(self.config_path, self.backup_dir)
        panic_rules = 'set skip on lo0\nblock drop log all\n'
        pfctl_bin = self._pfctl_bin()
        res = run_cmd(pfctl_bin, '-f', '-', input_text=panic_rules)
        if res.returncode != 0:
            raise FirewallError(
                f'Failed to apply PF panic rules: {(res.stderr or res.stdout).strip()}'
            )
        run_cmd(pfctl_bin, '-e')
        self._mark_panic(True)
        log_warning('PF PANIC MODE ACTIVATED: all external traffic blocked.')

    def panic_disable(self):
        self._mark_panic(False)
        if not self.is_available():
            return
        if os.path.isfile(self.config_path):
            self.reload()
        else:
            run_cmd(self._pfctl_bin(), '-d')
        log_info('PF panic mode deactivated; normal rules restored.')

    # -- Monitoring (States & Logs) -------------------------------------------

    def list_states(self, limit=300):
        if not self.is_available():
            return []
        res = run_cmd(self._pfctl_bin(), '-ss')
        if res.returncode != 0:
            return []
        return self.parse_pf_states_output(res.stdout, limit=limit)

    @staticmethod
    def parse_pf_states_output(output, limit=300):
        """Parse active state table entries from ``pfctl -ss``."""
        states = []
        for raw in (output or '').splitlines():
            sline = raw.strip()
            match = _PF_STATE_RE.match(sline)
            if not match:
                continue
            arrow = match.group('arrow')
            direction = 'OUT' if arrow == '->' else 'IN'
            states.append(
                StateEntry(
                    protocol=match.group('proto').upper(),
                    direction=direction,
                    source=match.group('ep1'),
                    destination=match.group('ep2'),
                    state=match.group('state'),
                    interface=match.group('iface'),
                    raw=sline,
                )
            )
            if len(states) >= limit:
                break
        return states

    def read_logs(self, limit=200):
        tcpdump_bin = find_binary('tcpdump') or '/usr/sbin/tcpdump'
        if os.path.isfile(self.pflog_file) and os.path.getsize(self.pflog_file) > 0:
            res = run_cmd(
                tcpdump_bin, '-n', '-e', '-ttt', '-r', self.pflog_file, timeout=10
            )
            if res.returncode == 0 and res.stdout.strip():
                return self.parse_pflog_output(res.stdout.splitlines(), limit=limit)
        return []

    @staticmethod
    def parse_pflog_output(lines, limit=200):
        """Parse ``tcpdump -n -e -ttt -r /var/log/pflog`` lines."""
        entries = []
        for raw in reversed(lines):
            sline = raw.strip()
            if not sline:
                continue
            match = _PFLOG_LINE_RE.match(sline)
            if match:
                rest = match.group('rest')
                addr_m = _PFLOG_ADDR_RE.search(rest)
                src = addr_m.group('src') if addr_m else ''
                dst = addr_m.group('dst') if addr_m else ''
                proto = 'TCP' if 'Flags' in rest else (
                    'UDP' if 'UDP' in rest else ('ICMP' if 'ICMP' in rest else 'IP')
                )
                entries.append(
                    LogEntry(
                        timestamp=match.group('ts'),
                        action=match.group('action').upper(),
                        direction=match.group('dir'),
                        protocol=proto,
                        interface=match.group('iface'),
                        source=src,
                        destination=dst,
                        rule=match.group('rule'),
                        raw=sline,
                    )
                )
            else:
                entries.append(
                    LogEntry(
                        timestamp='',
                        action='LOG',
                        direction='',
                        protocol='',
                        interface='',
                        source='',
                        destination='',
                        rule='',
                        raw=sline,
                    )
                )
            if len(entries) >= limit:
                break
        return entries
