"""IPFILTER (IPF) firewall backend driver for FreeBSD / GhostBSD.

Manages:
- ``/etc/rc.conf`` variables via ``sysrc``: ``ipfilter_enable``,
  ``ipmon_enable``, ``ipmon_flags``, and ``ipfilter_rules`` (default
  ``/etc/ipf.rules``).
- Structured FirewallMgr managed block inside ``/etc/ipf.rules``.
- Pre-apply syntax validation via ``ipf -n -f <tmpfile>`` before atomically
  updating ``/etc/ipf.rules`` and reloading safely with
  ``ipf -Fa -f /etc/ipf.rules``.
- Live rules (``ipfstat -ioh``), active states (``ipfstat -sl``), and log
  reading from ``/var/log/ipflog`` or ``/var/log/security`` (``ipmon``).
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

DEFAULT_IPF_RULES = '/etc/ipf.rules'
DEFAULT_IPF_LOG = '/var/log/ipflog'

DEFAULT_IPF_TEMPLATE = f"""# GhostBSD / FreeBSD IPFILTER configuration managed by FirewallMgr
# Allow unrestricted loopback traffic
pass in quick on lo0 all
pass out quick on lo0 all

# Allow outbound stateful connections
pass out quick proto tcp from any to any flags S keep state
pass out quick proto udp from any to any keep state
pass out quick proto icmp from any to any keep state

{MANAGED_BEGIN}
{MANAGED_END}

# Default inbound deny with logging
block in log all
"""

_IPF_STATE_RE = re.compile(
    r'^(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s+ttl\s+(?P<ttl>\S+)\s+pass\s+\S+\s+'
    r'pr\s+(?P<proto>\d+)\s+state\s+(?P<state>\S+)'
)
_IPMON_LOG_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}|\d{2}/\d{2}/\d{4}\s+\d{2}:\d{2}:\d{2}\.\d+)'
    r'.*?ipmon\[\d+\]:\s+\S+\s+(?P<iface>\S+)\s+@(?P<rule>\S+)\s+(?P<act>[pPbB])\s+'
    r'(?P<src>\S+)\s+->\s+(?P<dst>\S+)\s+PR\s+(?P<proto>\S+)\s+.*?(?P<dir>IN|OUT)'
)
_PROTO_NUM_MAP = {'6': 'TCP', '17': 'UDP', '1': 'ICMP', '58': 'ICMP6'}


class IpfilterBackend(FirewallBackend):
    """FreeBSD / GhostBSD IPFILTER (IPF) backend."""

    name = 'ipfilter'
    display_name = 'IPFILTER (IPF)'
    description = (
        'Classic portable BSD stateful firewall using /etc/ipf.rules, '
        'ipf(8), ipfstat(8), and ipmon(8) logging.'
    )

    def __init__(
        self,
        state_dir=DEFAULT_STATE_DIR,
        backup_dir=DEFAULT_BACKUP_DIR,
        ipf_rules=None,
        ipf_log=DEFAULT_IPF_LOG,
        security_log='/var/log/security',
    ):
        super().__init__(state_dir=state_dir, backup_dir=backup_dir)
        self.config_path = (
            ipf_rules or get_rc_var('ipfilter_rules', DEFAULT_IPF_RULES) or DEFAULT_IPF_RULES
        )
        self.ipf_log = ipf_log
        self.security_log = security_log

    def _ipf_bin(self):
        return find_binary('ipf') or '/sbin/ipf'

    def _ipfstat_bin(self):
        return find_binary('ipfstat') or '/sbin/ipfstat'

    # -- Availability & Status ------------------------------------------------

    def is_available(self):
        return find_binary('ipf') is not None

    def is_kernel_loaded(self):
        return is_kld_loaded('ipl', 'ipl.ko', 'ipfilter', 'ipfilter.ko')

    def is_enabled_rc(self):
        return get_rc_bool('ipfilter_enable')

    def is_running(self):
        if not self.is_available():
            return False
        res = run_cmd(self._ipf_bin(), '-V')
        if res.returncode != 0:
            return False
        return 'Running: yes' in res.stdout or self.is_kernel_loaded() and self.is_enabled_rc()

    def get_rc_settings(self):
        """Return IPFILTER-specific ``rc.conf`` settings."""
        return {
            'ipfilter_enable': get_rc_bool('ipfilter_enable'),
            'ipmon_enable': get_rc_bool('ipmon_enable'),
            'ipmon_flags': get_rc_var('ipmon_flags', '-Ds'),
            'ipfilter_rules': self.config_path,
        }

    def update_rc_settings(self, ipmon_enable=None):
        """Update IPFILTER ``ipmon`` logging settings."""
        if ipmon_enable is not None:
            set_rc_var('ipmon_enable', 'YES' if ipmon_enable else 'NO')
            if ipmon_enable:
                set_rc_var('ipmon_flags', '-Ds')
                run_service('ipmon', 'onestart')
            else:
                run_service('ipmon', 'onestop')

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
            profile='ipf.rules',
            rule_count=len(live_rules) or len(self.load_managed_rules()),
            state_count=len(states),
            logging_enabled=get_rc_bool('ipmon_enable'),
            config_path=self.config_path,
            extra={
                'ipfilter_rules': self.config_path,
                'ipmon_enable': 'YES' if get_rc_bool('ipmon_enable') else 'NO',
            },
        )

    # -- Service Lifecycle ----------------------------------------------------

    def ensure_config_exists(self):
        """Create a safe GhostBSD default ``/etc/ipf.rules`` if absent."""
        if os.path.isfile(self.config_path) and os.path.getsize(self.config_path) > 0:
            return
        ok, msg = self.validate_config(DEFAULT_IPF_TEMPLATE)
        if not ok:
            raise ConfigValidationError(f'Default IPF rules failed validation: {msg}')
        atomic_write_file(self.config_path, DEFAULT_IPF_TEMPLATE, mode=0o644)
        log_info('Created default IPFILTER rules at %s', self.config_path)

    def enable_service(self):
        if not self.is_available():
            raise FirewallError('ipf binary not found on this system.')
        ensure_kld_loaded('ipl')
        self.ensure_config_exists()
        ok, msg = self.validate_config()
        if not ok:
            raise ConfigValidationError(
                f'{self.config_path} has syntax errors:\n{msg}'
            )
        set_rc_var('ipfilter_enable', 'YES')
        set_rc_var('ipfilter_rules', self.config_path)
        set_rc_var('ipmon_enable', 'YES')
        set_rc_var('ipmon_flags', '-Ds')
        res = run_service('ipfilter', 'restart')
        if res.returncode != 0:
            res = run_service('ipfilter', 'onestart')
            if res.returncode != 0:
                raise FirewallError(
                    f'Failed to start IPFILTER service: {(res.stderr or res.stdout).strip()}'
                )
        run_service('ipmon', 'onestart')
        if self.load_managed_rules():
            self.apply_managed_rules(self.load_managed_rules())
        log_info('IPFILTER firewall enabled and started.')

    def disable_service(self):
        self._mark_panic(False)
        run_service('ipmon', 'onestop')
        run_service('ipfilter', 'onestop')
        set_rc_var('ipfilter_enable', 'NO')
        set_rc_var('ipmon_enable', 'NO')
        log_info('IPFILTER firewall stopped and disabled.')

    def reload(self):
        if not self.is_available():
            raise FirewallError('ipf binary not found.')
        ok, msg = self.validate_config()
        if not ok:
            raise ConfigValidationError(f'IPFILTER syntax validation failed:\n{msg}')
        res = run_cmd(self._ipf_bin(), '-Fa', '-f', self.config_path)
        if res.returncode != 0:
            raise FirewallError(
                f'Failed to reload IPFILTER rules: {(res.stderr or res.stdout).strip()}'
            )

    # -- Rule Rendering & Application -----------------------------------------

    @staticmethod
    def _format_ipf_port_clause(token):
        """Format a single port or inclusive port range into ipf(5) syntax."""
        if '-' in token:
            start_s, end_s = token.split('-', 1)
            start_p, end_p = int(start_s), int(end_s)
            if start_p <= 1:
                return f'port <= {end_p}'
            if end_p >= 65535:
                return f'port >= {start_p}'
            return f'port {start_p - 1} >< {end_p + 1}'
        return f'port = {token}'

    @staticmethod
    def _format_ipf_addr(addr):
        return 'any' if addr == 'me' else addr

    def render_rule(self, rule, index=0):
        """Translate one ``FirewallRule`` into one or more valid IPF rule lines."""
        del index
        clean = rule.validated()
        directions = ['in', 'out'] if clean.direction == 'any' else [clean.direction]
        port_tokens = [tok for tok in clean.port.split(',') if tok] if clean.port else ['']

        lines = []
        for direction in directions:
            for p_tok in port_tokens:
                if clean.action == 'allow':
                    act = 'pass'
                elif clean.action == 'reject':
                    act = 'block return-rst' if clean.protocol == 'tcp' else 'block return-icmp'
                else:
                    act = 'block'

                parts = [act, direction]
                if clean.log:
                    parts.append('log')
                parts.append('quick')
                if clean.interface != 'any':
                    parts.extend(['on', clean.interface])

                if clean.protocol == 'tcp/udp':
                    parts.extend(['proto', 'tcp/udp'])
                elif clean.protocol == 'icmp6':
                    parts.extend(['proto', 'ipv6-icmp'])
                elif clean.protocol in ('tcp', 'udp', 'icmp'):
                    parts.extend(['proto', clean.protocol])

                parts.extend([
                    'from', self._format_ipf_addr(clean.source),
                    'to', self._format_ipf_addr(clean.destination),
                ])

                if p_tok and clean.protocol in ('tcp', 'udp', 'tcp/udp'):
                    parts.append(self._format_ipf_port_clause(p_tok))

                if clean.action == 'allow':
                    if clean.protocol == 'tcp':
                        parts.extend(['flags', 'S', 'keep', 'state'])
                    elif clean.protocol in ('udp', 'tcp/udp', 'icmp', 'icmp6'):
                        parts.extend(['keep', 'state'])

                tag = f'[fwm:{clean.rule_id}]'
                suffix = f' # {tag} {clean.comment}' if clean.comment else f' # {tag}'
                lines.append(' '.join(parts) + suffix)
        return lines

    def render_config_with_rules(self, rules):
        """Produce full ``/etc/ipf.rules`` content with updated managed rules."""
        existing = self.read_config_text()
        block_lines = []
        for idx, rule in enumerate(rules):
            clean = rule.validated()
            rendered = self.render_rule(clean, index=idx)
            if not clean.enabled:
                block_lines.extend(f'# DISABLED: {ln}' for ln in rendered)
            else:
                block_lines.extend(rendered)
        return replace_managed_block(existing, block_lines, DEFAULT_IPF_TEMPLATE)

    def validate_config(self, config_text=None):
        """Validate IPF syntax using ``ipf -n -f <file>`` without applying."""
        if not self.is_available():
            return True, 'ipf binary unavailable (syntax check skipped).'

        ipf_bin = self._ipf_bin()
        if config_text is None:
            if not os.path.isfile(self.config_path):
                return False, f'Configuration file not found: {self.config_path}'
            res = run_cmd(ipf_bin, '-n', '-f', self.config_path)
            ok = res.returncode == 0
            return ok, (res.stderr or res.stdout or 'IPFILTER syntax OK.').strip()

        fd, tmp_path = tempfile.mkstemp(prefix='fwm_ipf_check_', suffix='.rules')
        try:
            with os.fdopen(fd, 'w', encoding='utf-8') as fh:
                fh.write(config_text)
            res = run_cmd(ipf_bin, '-n', '-f', tmp_path)
            ok = res.returncode == 0
            return ok, (res.stderr or res.stdout or 'IPFILTER syntax OK.').strip()
        finally:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    def apply_managed_rules(self, rules):
        """Validate with ``ipf -n -f``, atomically write ``ipf.rules``, and reload."""
        new_conf = self.render_config_with_rules(rules)
        ok, msg = self.validate_config(new_conf)
        if not ok:
            raise ConfigValidationError(
                f'IPFILTER syntax error (changes NOT applied):\n{msg}'
            )

        backup_file(self.config_path, self.backup_dir)
        atomic_write_file(self.config_path, new_conf, mode=0o644)

        if self.is_running():
            res = run_cmd(self._ipf_bin(), '-Fa', '-f', self.config_path)
            if res.returncode != 0:
                raise FirewallError(
                    f'ipf failed to reload {self.config_path}: '
                    f'{(res.stderr or res.stdout).strip()}'
                )

    def list_live_rules(self):
        """Parse active kernel IPF rules from ``ipfstat -ioh``."""
        if not self.is_available():
            return []
        res = run_cmd(self._ipfstat_bin(), '-ioh')
        if res.returncode != 0:
            return []
        return self.parse_ipfstat_rules_output(res.stdout)

    @staticmethod
    def parse_ipfstat_rules_output(output):
        """Parse ``ipfstat -ioh`` output into read-only ``FirewallRule`` items."""
        rules = []
        for idx, raw in enumerate((output or '').splitlines(), start=1):
            sline = raw.strip()
            if not sline or sline.startswith('#'):
                continue
            tokens = sline.split()
            pkts = 0
            if tokens[0].isdigit():
                pkts = int(tokens[0])
                tokens = tokens[1:]
            if not tokens:
                continue

            act = 'allow' if tokens[0] == 'pass' else (
                'reject' if any(t.startswith('return-') for t in tokens[:3]) else 'deny'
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
                    p_val = tokens[p_idx + 1].lower()
                    if p_val in ('tcp', 'udp', 'tcp/udp', 'icmp'):
                        proto = p_val
                    elif p_val == 'ipv6-icmp':
                        proto = 'icmp6'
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
                if pt_idx + 2 < len(tokens):
                    port = ' '.join(tokens[pt_idx + 1:pt_idx + 3])

            rules.append(
                FirewallRule(
                    rule_id=f'ipf_live_{idx}',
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
                    packets=pkts,
                )
            )
        return rules

    # -- Panic Mode -----------------------------------------------------------

    def panic_enable(self):
        if not self.is_available():
            raise FirewallError('ipf binary not found.')
        ensure_kld_loaded('ipl')
        backup_file(self.config_path, self.backup_dir)
        panic_rules = (
            'pass in quick on lo0 all\n'
            'pass out quick on lo0 all\n'
            'block in log quick all\n'
            'block out log quick all\n'
        )
        res = run_cmd(self._ipf_bin(), '-Fa', '-f', '-', input_text=panic_rules)
        if res.returncode != 0:
            raise FirewallError(
                f'Failed to apply IPFILTER panic rules: {(res.stderr or res.stdout).strip()}'
            )
        self._mark_panic(True)
        log_warning('IPFILTER PANIC MODE ACTIVATED: all external traffic blocked.')

    def panic_disable(self):
        self._mark_panic(False)
        if not self.is_available():
            return
        if os.path.isfile(self.config_path):
            self.reload()
        else:
            run_cmd(self._ipf_bin(), '-Fa')
        log_info('IPFILTER panic mode deactivated; normal rules restored.')

    # -- Monitoring (States & Logs) -------------------------------------------

    def list_states(self, limit=300):
        if not self.is_available():
            return []
        res = run_cmd(self._ipfstat_bin(), '-sl')
        if res.returncode != 0:
            return []
        return self.parse_ipf_states_output(res.stdout, limit=limit)

    @staticmethod
    def parse_ipf_states_output(output, limit=300):
        """Parse active state entries from ``ipfstat -sl``."""
        states = []
        for raw in (output or '').splitlines():
            sline = raw.strip()
            match = _IPF_STATE_RE.match(sline)
            if not match:
                continue
            proto = _PROTO_NUM_MAP.get(match.group('proto'), match.group('proto'))
            states.append(
                StateEntry(
                    protocol=proto,
                    direction='STATE',
                    source=match.group('src'),
                    destination=match.group('dst'),
                    state=f"{match.group('state')} (TTL {match.group('ttl')})",
                    raw=sline,
                )
            )
            if len(states) >= limit:
                break
        return states

    def read_logs(self, limit=200):
        for candidate in (self.ipf_log, self.security_log):
            if candidate and os.path.isfile(candidate):
                try:
                    with open(candidate, 'r', encoding='utf-8', errors='replace') as fh:
                        lines = fh.readlines()
                except OSError:
                    continue
                parsed = self.parse_ipmon_log(lines, limit=limit)
                if parsed:
                    return parsed
        return []

    @staticmethod
    def parse_ipmon_log(lines, limit=200):
        """Parse ``ipmon`` entries from ``/var/log/ipflog`` or ``/var/log/security``."""
        entries = []
        for raw in reversed(lines):
            if 'ipmon' not in raw and ' PR ' not in raw:
                continue
            sline = raw.strip()
            match = _IPMON_LOG_RE.match(sline)
            if match:
                act_ch = match.group('act').lower()
                act = 'ALLOW' if act_ch == 'p' else 'BLOCK'
                entries.append(
                    LogEntry(
                        timestamp=match.group('ts'),
                        action=act,
                        direction=match.group('dir').lower(),
                        protocol=match.group('proto').upper(),
                        interface=match.group('iface'),
                        source=match.group('src'),
                        destination=match.group('dst'),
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
