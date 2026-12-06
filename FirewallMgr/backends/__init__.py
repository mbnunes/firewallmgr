"""Firewall backend drivers for FreeBSD / GhostBSD.

Exposes the three supported engines:
- ``ipfw``: FreeBSD IPFW (default on GhostBSD)
- ``pf``: OpenBSD Packet Filter (PF)
- ``ipfilter``: IPFILTER (IPF)
"""

from FirewallMgr.backends.base import (
    BackendUnavailableError,
    ConfigValidationError,
    FirewallBackend,
    FirewallError,
)
from FirewallMgr.backends.ipfilter import IpfilterBackend
from FirewallMgr.backends.ipfw import IpfwBackend
from FirewallMgr.backends.pf import PfBackend

BACKEND_CLASSES = {
    'ipfw': IpfwBackend,
    'pf': PfBackend,
    'ipfilter': IpfilterBackend,
}

__all__ = [
    'BACKEND_CLASSES',
    'BackendUnavailableError',
    'ConfigValidationError',
    'FirewallBackend',
    'FirewallError',
    'IpfilterBackend',
    'IpfwBackend',
    'PfBackend',
]
