"""Strict input validation for FirewallMgr.

Values written to /etc/rc.conf via sysrc, /etc/pf.conf, /etc/ipf.rules, or
passed to ipfw(8)/pfctl(8)/ipf(8) execute with root privileges. Every field
accepted from the GUI or CLI is validated and normalized here before touching
any firewall configuration file or system command.
"""

import re
from ipaddress import ip_address, ip_network

VALID_BACKENDS = ('ipfw', 'pf', 'ipfilter')
VALID_ACTIONS = ('allow', 'deny', 'reject')
VALID_DIRECTIONS = ('in', 'out', 'any')
VALID_PROTOCOLS = ('tcp', 'udp', 'tcp/udp', 'icmp', 'icmp6', 'any')
VALID_IPFW_TYPES = ('workstation', 'open', 'client', 'simple', 'closed')

INTERFACE_REGEX = re.compile(r'^[A-Za-z][A-Za-z0-9_.]{0,14}$')
PORT_NUM_REGEX = re.compile(r'^[0-9]{1,5}$')
PORT_RANGE_REGEX = re.compile(r'^([0-9]{1,5})[:-]([0-9]{1,5})$')
SERVICE_NAME_REGEX = re.compile(r'^[a-zA-Z][a-zA-Z0-9_-]{0,31}$')
RC_CONF_SAFE_REGEX = re.compile(r'^[A-Za-z0-9_.:%/@ -]*$')
RC_CONF_NAME_REGEX = re.compile(r'^[A-Za-z_][A-Za-z0-9_]*$')
IPFW_SERVICE_TOKEN_REGEX = re.compile(
    r'^([0-9]{1,5}(?:-[0-9]{1,5})?|[a-zA-Z][a-zA-Z0-9_-]{0,31})/(tcp|udp|proto)$',
    re.IGNORECASE,
)
RULE_ID_REGEX = re.compile(r'^[A-Za-z0-9_-]{1,48}$')
COMMENT_UNSAFE_REGEX = re.compile(r'[\r\n\x00\x1b`$;|&<>\\"\'*?\[\]#]')


def backend_name(value):
    """Validate a firewall backend identifier."""
    norm = (value or '').strip().lower()
    if norm not in VALID_BACKENDS:
        raise ValueError(
            f'Invalid firewall backend "{value}". '
            f'Expected one of: {", ".join(VALID_BACKENDS)}.'
        )
    return norm


def action(value):
    """Validate and normalize a rule action (allow, deny, reject)."""
    norm = (value or '').strip().lower()
    aliases = {
        'pass': 'allow',
        'accept': 'allow',
        'permit': 'allow',
        'block': 'deny',
        'drop': 'deny',
        'unreach': 'reject',
        'reset': 'reject',
    }
    norm = aliases.get(norm, norm)
    if norm not in VALID_ACTIONS:
        raise ValueError(
            f'Invalid rule action "{value}". Expected allow, deny, or reject.'
        )
    return norm


def direction(value):
    """Validate and normalize traffic direction (in, out, any)."""
    norm = (value or '').strip().lower()
    aliases = {'inbound': 'in', 'outbound': 'out', 'both': 'any', '': 'in'}
    norm = aliases.get(norm, norm)
    if norm not in VALID_DIRECTIONS:
        raise ValueError(
            f'Invalid traffic direction "{value}". Expected in, out, or any.'
        )
    return norm


def protocol(value):
    """Validate and normalize a protocol (tcp, udp, tcp/udp, icmp, icmp6, any)."""
    norm = (value or '').strip().lower()
    aliases = {
        '': 'any',
        'all': 'any',
        'ip': 'any',
        'ipv6-icmp': 'icmp6',
        'icmpv6': 'icmp6',
        'both': 'tcp/udp',
    }
    norm = aliases.get(norm, norm)
    if norm not in VALID_PROTOCOLS:
        raise ValueError(
            f'Invalid protocol "{value}". '
            f'Expected one of: {", ".join(VALID_PROTOCOLS)}.'
        )
    return norm


def interface(name, allow_any=True):
    """Validate a FreeBSD network interface name (e.g. em0, wlan0, lo0) or 'any'."""
    norm = (name or '').strip()
    if not norm or norm.lower() == 'any':
        if allow_any:
            return 'any'
        raise ValueError('Interface name is required.')
    if not INTERFACE_REGEX.fullmatch(norm):
        raise ValueError(f'"{name}" is not a valid network interface name.')
    return norm


def address_or_cidr(text, field='Address', allow_keywords=True):
    """Validate an IPv4/IPv6 address, CIDR subnet, or keyword ('any', 'me')."""
    value = (text or '').strip()
    if not value:
        if allow_keywords:
            return 'any'
        raise ValueError(f'{field}: an address is required.')

    lower = value.lower()
    if allow_keywords and lower in ('any', 'me'):
        return lower

    if '/' in value:
        try:
            net = ip_network(value, strict=False)
            return str(net)
        except ValueError:
            raise ValueError(
                f'{field}: "{text}" is not a valid IP/CIDR network.'
            ) from None

    try:
        addr = ip_address(value)
        return str(addr)
    except ValueError:
        raise ValueError(
            f'{field}: "{text}" is not a valid IPv4/IPv6 address or CIDR.'
        ) from None


def port_spec(text, proto='tcp'):
    """Validate a port specification: empty/'any', single port, range, or comma list.

    Normalizes range separators to '-' (e.g. '8000:8010' -> '8000-8010').
    """
    value = (text or '').strip()
    if not value or value.lower() == 'any':
        return ''

    if proto in ('icmp', 'icmp6', 'any') and value:
        raise ValueError(
            f'Ports cannot be specified for protocol "{proto}". '
            'Select TCP, UDP, or TCP/UDP.'
        )

    tokens = [tok.strip() for tok in value.split(',') if tok.strip()]
    if not tokens:
        return ''

    normalized = []
    for tok in tokens:
        if PORT_NUM_REGEX.fullmatch(tok):
            port = int(tok)
            if not 1 <= port <= 65535:
                raise ValueError(f'Port "{tok}" must be between 1 and 65535.')
            normalized.append(str(port))
            continue

        match = PORT_RANGE_REGEX.fullmatch(tok)
        if match:
            start, end = int(match.group(1)), int(match.group(2))
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise ValueError(f'Port range "{tok}" must be within 1-65535.')
            if start >= end:
                raise ValueError(
                    f'Port range "{tok}" start port must be less than end port.'
                )
            normalized.append(f'{start}-{end}')
            continue

        if SERVICE_NAME_REGEX.fullmatch(tok):
            normalized.append(tok.lower())
            continue

        raise ValueError(
            f'Invalid port specification "{tok}". '
            'Use a port number (22), range (8000-8010), or comma-separated list (80,443).'
        )

    return ','.join(normalized)


def comment(text, max_len=120):
    """Sanitize and validate a rule comment so it cannot inject directives."""
    cleaned = COMMENT_UNSAFE_REGEX.sub('', str(text or ''))
    cleaned = cleaned.replace('//', '/').strip()
    return cleaned[:max_len]


def rule_id(value):
    """Validate an internal rule identifier used in config markers and JSON."""
    norm = (value or '').strip()
    if not RULE_ID_REGEX.fullmatch(norm):
        raise ValueError(f'Invalid rule identifier: "{value}".')
    return norm


def ipfw_type(value):
    """Validate an IPFW rc.firewall profile type."""
    norm = (value or '').strip().lower()
    if norm not in VALID_IPFW_TYPES:
        raise ValueError(
            f'Invalid IPFW firewall_type "{value}". '
            f'Expected one of: {", ".join(VALID_IPFW_TYPES)}.'
        )
    return norm


def ipfw_myservices(text):
    """Validate a space-separated list of IPFW firewall_myservices tokens."""
    tokens = [tok.strip() for tok in (text or '').split() if tok.strip()]
    validated = []
    for tok in tokens:
        if PORT_NUM_REGEX.fullmatch(tok):
            port = int(tok)
            if not 1 <= port <= 65535:
                raise ValueError(f'Invalid port "{tok}" in firewall_myservices.')
            validated.append(f'{port}/tcp')
            continue
        match = IPFW_SERVICE_TOKEN_REGEX.fullmatch(tok)
        if not match:
            raise ValueError(
                f'Invalid firewall_myservices entry "{tok}". '
                'Expected format like "22/tcp", "53/udp", or "6881-6889/tcp".'
            )
        port_part, proto_part = match.group(1), match.group(2).lower()
        if '-' in port_part:
            start_s, end_s = port_part.split('-', 1)
            start_p, end_p = int(start_s), int(end_s)
            if not (1 <= start_p < end_p <= 65535):
                raise ValueError(f'Invalid port range "{tok}" in firewall_myservices.')
        elif port_part.isdigit():
            port_i = int(port_part)
            if not 1 <= port_i <= 65535:
                raise ValueError(f'Invalid port "{tok}" in firewall_myservices.')
        validated.append(f'{port_part}/{proto_part}')
    return ' '.join(validated)


def ipfw_address_list(text, field='Addresses', allow_any=True):
    """Validate a space-separated list of IP/CIDR entries for rc.conf variables."""
    tokens = [tok.strip() for tok in (text or '').split() if tok.strip()]
    validated = []
    for tok in tokens:
        if tok.lower() == 'any':
            if not allow_any:
                raise ValueError(f'{field}: "any" is not allowed here.')
            validated.append('any')
        else:
            validated.append(address_or_cidr(tok, field=field, allow_keywords=False))
    return ' '.join(validated)


def rc_conf_var(name, value):
    """Validate an rc.conf variable name and value against shell injection."""
    if not RC_CONF_NAME_REGEX.fullmatch(name or ''):
        raise ValueError(f'Invalid rc.conf variable name: "{name}".')
    if not RC_CONF_SAFE_REGEX.fullmatch(value or ''):
        raise ValueError(
            f'Unsafe characters in rc.conf value for {name}: "{value}".'
        )
    return name, value
