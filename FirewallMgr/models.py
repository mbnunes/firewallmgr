"""Data models for FirewallMgr.

Defines backend-agnostic dataclasses used across all firewall drivers (IPFW,
PF, IPFILTER), the API facade, the GTK3 GUI, and the system tray daemon.
"""

from dataclasses import dataclass, field
from typing import Dict, List, Optional
import uuid

from FirewallMgr import validate


@dataclass
class FirewallRule:
    """Backend-agnostic representation of a firewall rule."""

    action: str = 'allow'           # allow | deny | reject
    direction: str = 'in'           # in | out | any
    protocol: str = 'tcp'           # tcp | udp | tcp/udp | icmp | icmp6 | any
    port: str = ''                  # '', '22', '80,443', '8000-8010'
    source: str = 'any'             # 'any', 'me', IP, CIDR
    destination: str = 'any'        # 'any', 'me', IP, CIDR
    interface: str = 'any'          # 'any', 'em0', 'wlan0', ...
    enabled: bool = True
    log: bool = False
    comment: str = ''
    preset_id: str = ''
    rule_id: str = field(default_factory=lambda: uuid.uuid4().hex[:8])
    rule_number: Optional[int] = None
    raw_line: str = ''
    is_system: bool = False         # True for read-only live/system rules
    packets: int = 0
    bytes_count: int = 0

    def validated(self):
        """Return a validated, normalized copy of this rule."""
        norm_proto = validate.protocol(self.protocol)
        return FirewallRule(
            action=validate.action(self.action),
            direction=validate.direction(self.direction),
            protocol=norm_proto,
            port=validate.port_spec(self.port, proto=norm_proto),
            source=validate.address_or_cidr(self.source, field='Source'),
            destination=validate.address_or_cidr(self.destination, field='Destination'),
            interface=validate.interface(self.interface, allow_any=True),
            enabled=bool(self.enabled),
            log=bool(self.log),
            comment=validate.comment(self.comment),
            preset_id=validate.comment(self.preset_id, max_len=40),
            rule_id=validate.rule_id(self.rule_id or uuid.uuid4().hex[:8]),
            rule_number=self.rule_number,
            raw_line=self.raw_line,
            is_system=bool(self.is_system),
            packets=int(self.packets or 0),
            bytes_count=int(self.bytes_count or 0),
        )

    def to_dict(self):
        """Serialize rule to a JSON-compatible dictionary."""
        return {
            'rule_id': self.rule_id,
            'action': self.action,
            'direction': self.direction,
            'protocol': self.protocol,
            'port': self.port,
            'source': self.source,
            'destination': self.destination,
            'interface': self.interface,
            'enabled': self.enabled,
            'log': self.log,
            'comment': self.comment,
            'preset_id': self.preset_id,
            'rule_number': self.rule_number,
        }

    @classmethod
    def from_dict(cls, data):
        """Construct a validated FirewallRule from a dictionary."""
        return cls(
            rule_id=str(data.get('rule_id') or uuid.uuid4().hex[:8]),
            action=str(data.get('action', 'allow')),
            direction=str(data.get('direction', 'in')),
            protocol=str(data.get('protocol', 'tcp')),
            port=str(data.get('port', '')),
            source=str(data.get('source', 'any')),
            destination=str(data.get('destination', 'any')),
            interface=str(data.get('interface', 'any')),
            enabled=bool(data.get('enabled', True)),
            log=bool(data.get('log', False)),
            comment=str(data.get('comment', '')),
            preset_id=str(data.get('preset_id', '')),
            rule_number=data.get('rule_number'),
        ).validated()


@dataclass
class FirewallStatus:
    """Snapshot of the active firewall backend status."""

    backend: str                    # 'ipfw', 'pf', 'ipfilter', or 'none'
    display_name: str
    running: bool
    enabled_rc: bool
    kernel_loaded: bool
    panic_active: bool = False
    profile: str = ''               # e.g. 'workstation', 'default', 'custom'
    rule_count: int = 0
    state_count: int = 0
    logging_enabled: bool = False
    config_path: str = ''
    extra: Dict[str, str] = field(default_factory=dict)


@dataclass
class BackendInfo:
    """Discovery information for one firewall engine."""

    name: str
    display_name: str
    description: str
    available: bool
    kernel_loaded: bool
    enabled_rc: bool
    running: bool
    config_path: str


@dataclass
class StateEntry:
    """One active stateful connection entry."""

    protocol: str
    direction: str
    source: str
    destination: str
    state: str
    interface: str = ''
    packets: str = ''
    bytes_count: str = ''
    age: str = ''
    raw: str = ''


@dataclass
class LogEntry:
    """One parsed firewall log line (typically a blocked or allowed packet)."""

    timestamp: str
    action: str
    direction: str
    protocol: str
    interface: str
    source: str
    destination: str
    rule: str = ''
    raw: str = ''


@dataclass(frozen=True)
class ServicePreset:
    """User-friendly preset for common desktop/server services."""

    preset_id: str
    name: str
    description: str
    category: str
    icon_name: str
    ports: tuple                    # tuple of (protocol, port_spec) pairs
    default_direction: str = 'in'
    warning: str = ''

    @property
    def ports_summary(self):
        """Human-readable port/protocol summary such as '80/tcp, 443/tcp'."""
        return ', '.join(f'{port}/{proto}' for proto, port in self.ports)
