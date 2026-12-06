"""IPFW firewall backend driver for FreeBSD / GhostBSD.

IPFW is the default firewall on GhostBSD. This driver manages:
- ``/etc/rc.conf`` variables via ``sysrc``: ``firewall_enable``,
  ``firewall_type`` (workstation, open, client, simple, closed),
  ``firewall_myservices``, ``firewall_allowservices``, ``firewall_trusted``,
  ``firewall_logdeny``, ``firewall_logging``, and ``firewall_coscripts``.
- Custom persistent FirewallMgr rules stored in
  ``/usr/local/etc/firewallmgr/ipfw.rules`` (rule range 1000-49999) so they
  coexist cleanly with ``/etc/rc.firewall`` loopback rules (100-500) and the
  workstation default-deny tail (65000+).
- Live rule inspection (``ipfw -a list``), dynamic states (``ipfw -d show``),
  and ``/var/log/security`` blocked packet log parsing.
"""

import os
import re

from FirewallMgr import validate
from FirewallMgr.backends.base import (
    DEFAULT_BACKUP_DIR,
    DEFAULT_STATE_DIR,
    PREFIX,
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
    run_cmd,
    run_service,
    set_rc_var,
)
from FirewallMgr.logger import log_info, log_warning
from FirewallMgr.models import FirewallRule, FirewallStatus, LogEntry, StateEntry

COSCRIPT_PATH = f'{PREFIX}/share/firewallmgr/ipfw-custom-rules.sh'
# Dedicated IPFW kernel rule sets keep FirewallMgr rules 100% isolated from
# /etc/rc.firewall (which lives in set 0). `ipfw delete set 20` can never
# accidentally delete system rules such as workstation's check-state / pass-out.
CUSTOM_RULE_SET = 20
PANIC_RULE_SET = 21
CUSTOM_RULE_START = 30000
CUSTOM_RULE_STEP = 10
CUSTOM_RULE_MAX = 64000
OUTBOUND_DENY_START = 510
OUTBOUND_DENY_STEP = 2
OUTBOUND_DENY_MAX = 598
PANIC_LO_RULE = 1
PANIC_DENY_RULE = 2

_IPFW_LIST_RE = re.compile(
    r'^(?P<num>\d+)\s+(?P<pkts>\d+)\s+(?P<bytes>\d+)\s+(?P<body>.+)$'
)
_IPFW_STATE_RE = re.compile(
    r'^(?P<num>\d+)\s+(?P<pkts>\d+)\s+(?P<bytes>\d+)\s+\((?P<ttl>[^)]+)\)\s+'
    r'STATE\s+(?P<proto>\S+)\s+(?P<src>\S+(?:\s+\d+)?)\s+<->\s+(?P<dst>\S+(?:\s+\d+)?)'
)
_IPFW_LOG_RE = re.compile(
    r'^(?P<ts>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2})\s+\S+\s+kernel:\s+'
    r'ipfw:\s+(?P<rule>\d+)\s+(?P<action>\S+)\s+(?P<proto>\S+)\s+'
    r'(?P<src>\S+)\s+(?P<dst>\S+)\s+(?P<dir>in|out)\s+via\s+(?P<iface>\S+)'
)


class IpfwBackend(FirewallBackend):
    """FreeBSD / GhostBSD IPFW firewall backend."""

    name = 'ipfw'
    display_name = 'IPFW (FreeBSD / GhostBSD Default)'
    description = (
        'FreeBSD native stateful IP firewall with built-in workstation, '
        'client, simple, open, and closed profiles.'
    )

    def __init__(
        self,
        state_dir=DEFAULT_STATE_DIR,
        backup_dir=DEFAULT_BACKUP_DIR,
        rules_file=None,
        security_log='/var/log/security',
    ):
        super().__init__(state_dir=state_dir, backup_dir=backup_dir)
        self.rules_file = rules_file or os.path.join(self.state_dir, 'ipfw.rules')
        self.config_path = self.rules_file
        self.security_log = security_log

    def _ipfw_bin(self):
        return find_binary('ipfw') or '/sbin/ipfw'

    # -- Availability & Status ------------------------------------------------

    def is_available(self):
        return find_binary('ipfw') is not None

    def is_kernel_loaded(self):
        return is_kld_loaded('ipfw', 'ipfw.ko')

    def is_enabled_rc(self):
        return get_rc_bool('firewall_enable')

    def is_running(self):
        if not self.is_available():
            return False
        sysctl_bin = find_binary('sysctl') or '/sbin/sysctl'
        sres = run_cmd(sysctl_bin, '-n', 'net.inet.ip.fw.enable')
        if sres.returncode == 0:
            if sres.stdout.strip() == '1':
                return True
            if sres.stdout.strip() == '0':
                return False
        res = run_cmd(self._ipfw_bin(), 'list')
        if res.returncode != 0:
            return False
        lines = [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]
        if len(lines) > 1:
            return True
        return len(lines) == 1 and self.is_enabled_rc()

    def get_rc_settings(self):
        """Return IPFW-specific ``/etc/rc.conf`` settings."""
        fw_type = get_rc_var('firewall_type', 'workstation').strip().lower()
        if fw_type not in validate.VALID_IPFW_TYPES:
            fw_type = 'workstation'
        return {
            'firewall_type': fw_type,
            'firewall_myservices': get_rc_var('firewall_myservices', ''),
            'firewall_allowservices': get_rc_var('firewall_allowservices', 'any') or 'any',
            'firewall_trusted': get_rc_var('firewall_trusted', ''),
            'firewall_logdeny': get_rc_bool('firewall_logdeny'),
            'firewall_logging': get_rc_bool('firewall_logging'),
            'firewall_quiet': get_rc_bool('firewall_quiet'),
        }

    def update_rc_settings(
        self,
        firewall_type=None,
        myservices=None,
        allowservices=None,
        trusted=None,
        logdeny=None,
        logging_enabled=None,
        reload_service=True,
    ):
        """Validate and persist IPFW ``rc.conf`` settings via ``sysrc``."""
        if firewall_type is not None:
            set_rc_var('firewall_type', validate.ipfw_type(firewall_type))
        if myservices is not None:
            set_rc_var('firewall_myservices', validate.ipfw_myservices(myservices))
        if allowservices is not None:
            cleaned_allow = validate.ipfw_address_list(
                allowservices, field='Allowed Services Sources', allow_any=True
            )
            set_rc_var('firewall_allowservices', cleaned_allow or 'any')
        if trusted is not None:
            cleaned_trusted = validate.ipfw_address_list(
                trusted, field='Trusted Hosts', allow_any=False
            )
            set_rc_var('firewall_trusted', cleaned_trusted)
        if logdeny is not None:
            set_rc_var('firewall_logdeny', 'YES' if logdeny else 'NO')
        if logging_enabled is not None:
            set_rc_var('firewall_logging', 'YES' if logging_enabled else 'NO')

        self._ensure_coscript_registered()
        if reload_service and self.is_running():
            self.reload()

    def _ensure_coscript_registered(self):
        """Register FirewallMgr's coscript in ``firewall_coscripts`` safely."""
        if not os.path.isfile(COSCRIPT_PATH):
            return
        current = get_rc_var('firewall_coscripts', '').split()
        if COSCRIPT_PATH not in current:
            current.append(COSCRIPT_PATH)
            set_rc_var('firewall_coscripts', ' '.join(current))

    def get_status(self):
        rc_cfg = self.get_rc_settings()
        live_rules = self.list_live_rules() if self.is_running() else []
        states = self.list_states(limit=500) if self.is_running() else []
        return FirewallStatus(
            backend=self.name,
            display_name=self.display_name,
            running=self.is_running(),
            enabled_rc=self.is_enabled_rc(),
            kernel_loaded=self.is_kernel_loaded(),
            panic_active=self.is_panic_active(),
            profile=rc_cfg['firewall_type'],
            rule_count=len(live_rules) or len(self.load_managed_rules()),
            state_count=len(states),
            logging_enabled=rc_cfg['firewall_logging'] or rc_cfg['firewall_logdeny'],
            config_path=self.rules_file,
            extra={
                'firewall_type': rc_cfg['firewall_type'],
                'firewall_myservices': rc_cfg['firewall_myservices'],
                'firewall_allowservices': rc_cfg['firewall_allowservices'],
                'firewall_trusted': rc_cfg['firewall_trusted'],
            },
        )

    # -- Service Lifecycle ----------------------------------------------------

    def enable_service(self):
        if not self.is_available():
            raise FirewallError('ipfw binary not found on this system.')
        ensure_kld_loaded('ipfw')
        set_rc_var('firewall_enable', 'YES')
        current_type = get_rc_var('firewall_type', '').strip().lower()
        if current_type not in validate.VALID_IPFW_TYPES:
            set_rc_var('firewall_type', 'workstation')
        self._ensure_coscript_registered()
        res = run_service('ipfw', 'restart')
        if res.returncode != 0:
            res = run_service('ipfw', 'onestart')
            if res.returncode != 0:
                raise FirewallError(
                    f'Failed to start IPFW service: {(res.stderr or res.stdout).strip()}'
                )
        self.apply_managed_rules(self.load_managed_rules())
        log_info('IPFW firewall enabled and started.')

    def disable_service(self):
        self._mark_panic(False)
        run_service('ipfw', 'onestop')
        set_rc_var('firewall_enable', 'NO')
        log_info('IPFW firewall stopped and disabled.')

    def reload(self):
        if not self.is_available():
            raise FirewallError('ipfw binary not found.')
        self._ensure_coscript_registered()
        res = run_service('ipfw', 'restart')
        if res.returncode != 0:
            raise FirewallError(
                f'Failed to reload IPFW: {(res.stderr or res.stdout).strip()}'
            )
        self.apply_managed_rules(self.load_managed_rules())

    # -- Rule Rendering & Application -----------------------------------------

    def _ipfw_action(self, rule):
        if rule.action == 'allow':
            return 'allow'
        if rule.action == 'reject':
            return 'reset' if rule.protocol == 'tcp' else 'unreach port'
        return 'deny'

    def render_rule(self, rule, index=0):
        """Render a ``FirewallRule`` into one or two ``ipfw add ... set 20`` lines."""
        clean = rule.validated()
        is_outbound_block = (
            clean.direction == 'out' and clean.action in ('deny', 'reject')
        )
        if is_outbound_block:
            base_num = OUTBOUND_DENY_START + (index * OUTBOUND_DENY_STEP)
            if base_num > OUTBOUND_DENY_MAX:
                raise FirewallError('Maximum number of outbound block IPFW rules exceeded.')
            sub_step = 1
        else:
            base_num = CUSTOM_RULE_START + (index * CUSTOM_RULE_STEP)
            if base_num > CUSTOM_RULE_MAX:
                raise FirewallError('Maximum number of FirewallMgr IPFW rules exceeded.')
            sub_step = 1

        protos = ['tcp', 'udp'] if clean.protocol == 'tcp/udp' else [clean.protocol]
        lines = []
        for sub_idx, proto in enumerate(protos):
            rnum = base_num + (sub_idx * sub_step)
            ipfw_proto = 'ip' if proto == 'any' else ('ipv6-icmp' if proto == 'icmp6' else proto)
            act = self._ipfw_action(clean)
            if clean.action == 'reject' and proto == 'tcp':
                act = 'reset'
            elif clean.action == 'reject':
                act = 'unreach port'

            parts = ['add', str(rnum), 'set', str(CUSTOM_RULE_SET), act]
            if clean.log:
                parts.append('log')
            parts.append(ipfw_proto)
            parts.extend(['from', clean.source, 'to', clean.destination])
            if clean.port and proto in ('tcp', 'udp'):
                parts.append(clean.port)
            if clean.direction in ('in', 'out'):
                parts.append(clean.direction)
            if clean.interface != 'any':
                parts.extend(['via', clean.interface])
            if clean.action == 'allow' and proto in ('tcp', 'udp', 'icmp', 'ipv6-icmp'):
                parts.append('keep-state')

            cmd_line = ' '.join(parts)
            if clean.comment:
                cmd_line = f'{cmd_line} // {clean.comment}'
            lines.append(cmd_line)
        return lines

    def render_rules_file(self, rules):
        """Render the complete ``ipfw.rules`` file text."""
        header = [
            '# FirewallMgr managed IPFW custom rules',
            '# Loaded automatically after /etc/rc.firewall via firewall_coscripts.',
            f'# All FirewallMgr rules use IPFW set {CUSTOM_RULE_SET} so set 0 (/etc/rc.firewall) is never modified.',
            '',
        ]
        body = []
        normal_idx = 0
        out_deny_idx = 0
        for rule in rules:
            clean = rule.validated()
            is_out_block = clean.direction == 'out' and clean.action in ('deny', 'reject')
            idx = out_deny_idx if is_out_block else normal_idx
            if not clean.enabled:
                for line in self.render_rule(clean, index=idx):
                    body.append(f'# DISABLED: {line}')
            else:
                body.extend(self.render_rule(clean, index=idx))
            if is_out_block:
                out_deny_idx += 1
            else:
                normal_idx += 1
        return '\n'.join(header + body).rstrip() + '\n'

    def validate_config(self, config_text=None):
        """Validate IPFW rule lines using ``ipfw -n`` dry-run checks."""
        text = config_text if config_text is not None else self.read_config_text()
        if not self.is_available():
            return True, 'ipfw binary unavailable (syntax check skipped).'

        ipfw_bin = self._ipfw_bin()
        errors = []
        for lineno, raw in enumerate(text.splitlines(), start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith('#'):
                continue
            cmd_part = stripped.split('//', 1)[0].strip()
            tokens = cmd_part.split()
            if not tokens or tokens[0] != 'add':
                errors.append(f'Line {lineno}: expected "add ..." rule.')
                continue
            res = run_cmd(ipfw_bin, '-n', *tokens)
            if res.returncode != 0:
                msg = (res.stderr or res.stdout).strip()
                errors.append(f'Line {lineno}: {msg}')
        if errors:
            return False, '\n'.join(errors)
        return True, 'IPFW rules syntax OK.'

    def apply_managed_rules(self, rules):
        """Validate, write ``ipfw.rules``, and apply rules live if IPFW is running."""
        rendered = self.render_rules_file(rules)
        ok, msg = self.validate_config(rendered)
        if not ok:
            raise ConfigValidationError(f'IPFW rule validation failed:\n{msg}')

        backup_file(self.rules_file, self.backup_dir)
        atomic_write_file(self.rules_file, rendered, mode=0o644)

        if not self.is_running():
            return

        ipfw_bin = self._ipfw_bin()
        # Clear ONLY FirewallMgr's dedicated kernel set (set 20); never touch
        # /etc/rc.firewall system rules in set 0.
        run_cmd(ipfw_bin, '-q', 'delete', 'set', str(CUSTOM_RULE_SET))
        for raw in rendered.splitlines():
            stripped = raw.strip()
            if not stripped or stripped.startswith('#'):
                continue
            tokens = stripped.split('//', 1)[0].strip().split()
            if tokens and tokens[0] == 'add':
                res = run_cmd(ipfw_bin, '-q', *tokens)
                if res.returncode != 0:
                    log_warning(
                        'IPFW rule failed to apply (%s): %s',
                        stripped,
                        (res.stderr or res.stdout).strip(),
                    )

    def list_live_rules(self):
        """Parse active kernel IPFW rules from ``ipfw -a list``."""
        if not self.is_available():
            return []
        res = run_cmd(self._ipfw_bin(), '-a', 'list')
        if res.returncode != 0:
            return []
        return self.parse_ipfw_list_output(res.stdout)

    @staticmethod
    def parse_ipfw_list_output(output):
        """Parse ``ipfw -a list`` output into ``FirewallRule`` entries."""
        rules = []
        for line in (output or '').splitlines():
            match = _IPFW_LIST_RE.match(line.strip())
            if not match:
                continue
            rnum = int(match.group('num'))
            pkts = int(match.group('pkts'))
            byte_cnt = int(match.group('bytes'))
            body = match.group('body').strip()
            tokens = body.split()
            if not tokens:
                continue

            raw_act = tokens[0].lower()
            act = 'allow' if raw_act in ('allow', 'pass', 'accept', 'permit') else (
                'reject' if raw_act in ('reset', 'unreach') else 'deny'
            )
            log_flag = 'log' in tokens[1:4]
            direction = 'in' if 'in' in tokens else ('out' if 'out' in tokens else 'any')

            iface = 'any'
            if 'via' in tokens:
                v_idx = tokens.index('via')
                if v_idx + 1 < len(tokens):
                    iface = tokens[v_idx + 1]

            proto = 'any'
            src = 'any'
            dst = 'any'
            port = ''
            if 'from' in tokens and 'to' in tokens:
                f_idx = tokens.index('from')
                t_idx = tokens.index('to')
                if f_idx > 1:
                    p_tok = tokens[f_idx - 1].lower()
                    if p_tok in ('tcp', 'udp', 'icmp', 'ipv6-icmp'):
                        proto = 'icmp6' if p_tok == 'ipv6-icmp' else p_tok
                if f_idx + 1 < t_idx:
                    src = tokens[f_idx + 1]
                if t_idx + 1 < len(tokens):
                    dst = tokens[t_idx + 1]
                if t_idx + 2 < len(tokens):
                    maybe_port = tokens[t_idx + 2]
                    if re.fullmatch(r'[0-9,-]+', maybe_port):
                        port = maybe_port

            rules.append(
                FirewallRule(
                    rule_id=f'ipfw_live_{rnum}',
                    rule_number=rnum,
                    action=act,
                    direction=direction,
                    protocol=proto,
                    port=port,
                    source=src,
                    destination=dst,
                    interface=iface,
                    enabled=True,
                    log=log_flag,
                    comment=body,
                    raw_line=line.strip(),
                    is_system=True,
                    packets=pkts,
                    bytes_count=byte_cnt,
                )
            )
        return rules

    # -- Panic Mode -----------------------------------------------------------

    def panic_enable(self):
        if not self.is_available():
            raise FirewallError('ipfw binary not found.')
        ensure_kld_loaded('ipfw')
        ipfw_bin = self._ipfw_bin()
        run_cmd(ipfw_bin, '-q', 'delete', 'set', str(PANIC_RULE_SET))
        # Preserve loopback so local X11/GTK/D-Bus desktop remains responsive
        run_cmd(
            ipfw_bin, '-q', 'add', str(PANIC_LO_RULE), 'set', str(PANIC_RULE_SET),
            'allow', 'ip', 'from', 'any', 'to', 'any', 'via', 'lo0',
            check=True,
        )
        run_cmd(
            ipfw_bin, '-q', 'add', str(PANIC_DENY_RULE), 'set', str(PANIC_RULE_SET),
            'deny', 'log', 'ip', 'from', 'any', 'to', 'any',
            check=True,
        )
        self._mark_panic(True)
        log_warning('IPFW PANIC MODE ACTIVATED: all external traffic blocked.')

    def panic_disable(self):
        if not self.is_available():
            self._mark_panic(False)
            return
        ipfw_bin = self._ipfw_bin()
        run_cmd(ipfw_bin, '-q', 'delete', 'set', str(PANIC_RULE_SET))
        self._mark_panic(False)
        if self.is_enabled_rc():
            self.apply_managed_rules(self.load_managed_rules())
        log_info('IPFW panic mode deactivated; normal rules restored.')

    # -- Monitoring (States & Logs) -------------------------------------------

    def list_states(self, limit=300):
        if not self.is_available():
            return []
        res = run_cmd(self._ipfw_bin(), '-d', 'show')
        if res.returncode != 0:
            return []
        return self.parse_ipfw_states_output(res.stdout, limit=limit)

    @staticmethod
    def parse_ipfw_states_output(output, limit=300):
        """Parse dynamic state entries from ``ipfw -d show``."""
        states = []
        in_dynamic = False
        for line in (output or '').splitlines():
            sline = line.strip()
            if sline.startswith('## Dynamic rules'):
                in_dynamic = True
                continue
            if not in_dynamic:
                continue
            match = _IPFW_STATE_RE.match(sline)
            if match:
                src_raw = ':'.join(match.group('src').split())
                dst_raw = ':'.join(match.group('dst').split())
                states.append(
                    StateEntry(
                        protocol=match.group('proto').upper(),
                        direction='STATE',
                        source=src_raw,
                        destination=dst_raw,
                        state=f"TTL {match.group('ttl')}",
                        packets=match.group('pkts'),
                        bytes_count=match.group('bytes'),
                        raw=sline,
                    )
                )
                if len(states) >= limit:
                    break
        return states

    def read_logs(self, limit=200):
        if not os.path.isfile(self.security_log):
            return []
        try:
            with open(self.security_log, 'r', encoding='utf-8', errors='replace') as fh:
                lines = fh.readlines()
        except OSError:
            return []
        return self.parse_security_log(lines, limit=limit)

    @staticmethod
    def parse_security_log(lines, limit=200):
        """Parse IPFW lines from ``/var/log/security``."""
        entries = []
        for raw in reversed(lines):
            if 'ipfw:' not in raw:
                continue
            sline = raw.strip()
            match = _IPFW_LOG_RE.match(sline)
            if match:
                entries.append(
                    LogEntry(
                        timestamp=match.group('ts'),
                        action=match.group('action'),
                        direction=match.group('dir'),
                        protocol=match.group('proto'),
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
