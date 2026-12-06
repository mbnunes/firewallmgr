"""Common service presets for FirewallMgr Simple Mode.

Allows beginners to enable or disable well-known desktop and server services
with a single click. Each preset translates cleanly into backend-agnostic
``FirewallRule`` objects applied to IPFW, PF, or IPFILTER.
"""

from FirewallMgr.i18n import _
from FirewallMgr.models import FirewallRule, ServicePreset

SERVICE_PRESETS = (
    ServicePreset(
        preset_id='ssh',
        name='SSH',
        description=_('Secure Shell remote login and SFTP file transfer'),
        category=_('Remote Access'),
        icon_name='utilities-terminal',
        ports=(('tcp', '22'),),
    ),
    ServicePreset(
        preset_id='http_https',
        name='HTTP / HTTPS',
        description=_('Web server traffic (ports 80 and 443)'),
        category=_('Web & Network'),
        icon_name='web-browser',
        ports=(('tcp', '80'), ('tcp', '443')),
    ),
    ServicePreset(
        preset_id='samba',
        name='Samba (SMB / CIFS)',
        description=_('Windows / LAN file and printer sharing'),
        category=_('File Sharing'),
        icon_name='folder-remote',
        ports=(('tcp', '139,445'), ('udp', '137-138')),
        warning=_('Recommended for trusted local networks (LAN) only.'),
    ),
    ServicePreset(
        preset_id='vnc',
        name='VNC',
        description=_('Remote desktop sharing (RFB / VNC)'),
        category=_('Remote Access'),
        icon_name='preferences-desktop-remote-desktop',
        ports=(('tcp', '5900-5910'),),
        warning=_('Consider restricting VNC to your local network or SSH tunnel.'),
    ),
    ServicePreset(
        preset_id='syncthing',
        name='Syncthing',
        description=_('Peer-to-peer continuous file synchronization'),
        category=_('File Sharing'),
        icon_name='emblem-synchronizing',
        ports=(('tcp', '22000'), ('udp', '22000'), ('udp', '21027')),
    ),
    ServicePreset(
        preset_id='torrent',
        name='BitTorrent',
        description=_('BitTorrent peer-to-peer downloads and DHT'),
        category=_('File Sharing'),
        icon_name='folder-download',
        ports=(('tcp', '6881-6889'), ('udp', '6881-6889'), ('tcp', '51413'), ('udp', '51413')),
    ),
    ServicePreset(
        preset_id='cups',
        name=_('Printing (CUPS / IPP)'),
        description=_('Network printer sharing and discovery via CUPS'),
        category=_('Local Services'),
        icon_name='printer',
        ports=(('tcp', '631'), ('udp', '631')),
    ),
    ServicePreset(
        preset_id='mdns',
        name='mDNS / Avahi',
        description=_('Zero-configuration local network device discovery'),
        category=_('Local Services'),
        icon_name='network-workgroup',
        ports=(('udp', '5353'),),
    ),
    ServicePreset(
        preset_id='kdeconnect',
        name='KDE Connect / GSConnect',
        description=_('Phone-to-desktop integration on local Wi-Fi'),
        category=_('Local Services'),
        icon_name='phone',
        ports=(('tcp', '1714-1764'), ('udp', '1714-1764')),
    ),
    ServicePreset(
        preset_id='rdp',
        name='RDP (xrdp)',
        description=_('Remote Desktop Protocol server'),
        category=_('Remote Access'),
        icon_name='computer',
        ports=(('tcp', '3389'),),
    ),
    ServicePreset(
        preset_id='dns',
        name='DNS',
        description=_('Domain Name System server (TCP/UDP 53)'),
        category=_('Web & Network'),
        icon_name='network-server',
        ports=(('tcp', '53'), ('udp', '53')),
    ),
    ServicePreset(
        preset_id='ntp',
        name='NTP',
        description=_('Network Time Protocol synchronization server'),
        category=_('Web & Network'),
        icon_name='preferences-system-time',
        ports=(('udp', '123'),),
    ),
    ServicePreset(
        preset_id='wireguard',
        name='WireGuard VPN',
        description=_('WireGuard VPN listener port (UDP 51820)'),
        category=_('Web & Network'),
        icon_name='network-vpn',
        ports=(('udp', '51820'),),
    ),
    ServicePreset(
        preset_id='postgresql',
        name='PostgreSQL',
        description=_('PostgreSQL database server (TCP 5432)'),
        category=_('Databases'),
        icon_name='drive-harddisk',
        ports=(('tcp', '5432'),),
        warning=_('Restrict database access to trusted subnets whenever possible.'),
    ),
    ServicePreset(
        preset_id='mysql',
        name='MySQL / MariaDB',
        description=_('MySQL / MariaDB database server (TCP 3306)'),
        category=_('Databases'),
        icon_name='drive-harddisk',
        ports=(('tcp', '3306'),),
        warning=_('Restrict database access to trusted subnets whenever possible.'),
    ),
)

PRESET_BY_ID = {preset.preset_id: preset for preset in SERVICE_PRESETS}


def get_preset(preset_id):
    """Look up a ServicePreset by ID, raising ValueError if unknown."""
    preset = PRESET_BY_ID.get(preset_id)
    if preset is None:
        raise ValueError(f'Unknown service preset: "{preset_id}".')
    return preset


def build_preset_rules(preset_id, source='any', interface='any'):
    """Generate validated ``FirewallRule`` objects for a service preset.

    Args:
        preset_id (str): Identifier from ``SERVICE_PRESETS``.
        source (str): Allowed source IP/CIDR or ``'any'``.
        interface (str): Target interface or ``'any'``.

    Returns:
        list[FirewallRule]: One rule per (protocol, port) entry in the preset.
    """
    preset = get_preset(preset_id)
    rules = []
    for idx, (proto, port) in enumerate(preset.ports):
        rule = FirewallRule(
            rule_id=f'preset_{preset.preset_id}_{idx}',
            action='allow',
            direction=preset.default_direction,
            protocol=proto,
            port=port,
            source=source,
            destination='any',
            interface=interface,
            enabled=True,
            log=False,
            comment=f'Preset: {preset.name}',
            preset_id=preset.preset_id,
        ).validated()
        rules.append(rule)
    return rules
