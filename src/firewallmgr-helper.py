#!/usr/local/bin/python3
# -*- coding: utf-8 -*-

"""Privileged helper CLI for FirewallMgr.

Installed to ``/usr/local/share/firewallmgr/firewallmgr-helper.py`` and invoked
via Polkit (``pkexec``) or ``sudo`` for privileged firewall actions.
"""

import argparse
from dataclasses import asdict
import json
import os
import sys


def _sanitize_root_sys_path():
    """Strip untrusted module search paths when installed and running as root."""
    if os.geteuid() != 0:
        return
    if not os.path.realpath(__file__).startswith('/usr/local/'):
        return
    trusted_prefixes = ('/usr/local/lib/', '/usr/lib/')
    sys.path[:] = [
        p for p in sys.path
        if p and os.path.isabs(p) and os.path.realpath(p).startswith(trusted_prefixes)
    ]


_sanitize_root_sys_path()

# pylint: disable=wrong-import-position
from FirewallMgr.fw_api import FirewallError, get_manager
from FirewallMgr.logger import set_verbose

_MUTATING_COMMANDS = frozenset({'enable', 'disable', 'reload', 'switch', 'panic', 'preset'})


def main():
    """Parse CLI arguments and dispatch to ``FirewallManager``."""
    parser = argparse.ArgumentParser(
        prog='firewallmgr-helper',
        description='Privileged backend helper for GhostBSD FirewallMgr',
    )
    parser.add_argument('-v', '--verbose', action='store_true')
    sub = parser.add_subparsers(dest='command', required=True)

    sub.add_parser('status', help='Print active firewall status as JSON')
    sub.add_parser('backends', help='List available firewall backends as JSON')
    sub.add_parser('enable', help='Enable and start the active firewall')
    sub.add_parser('disable', help='Stop and disable the active firewall')
    sub.add_parser('reload', help='Validate and reload active firewall rules')
    sub.add_parser('validate', help='Validate native firewall configuration syntax')

    p_switch = sub.add_parser('switch', help='Switch active firewall backend')
    p_switch.add_argument('backend', choices=('ipfw', 'pf', 'ipfilter'))
    p_switch.add_argument('--no-migrate', action='store_true')

    p_panic = sub.add_parser('panic', help='Enable or disable Panic Mode')
    p_panic.add_argument('state', choices=('on', 'off'))

    p_preset = sub.add_parser('preset', help='Enable or disable a service preset')
    p_preset.add_argument('preset_id')
    p_preset.add_argument('state', choices=('on', 'off'))
    p_preset.add_argument('--source', default='any')

    args = parser.parse_args()
    if args.verbose:
        set_verbose(True)

    if args.command in _MUTATING_COMMANDS and os.geteuid() != 0:
        print('Error: root privileges are required for this action.', file=sys.stderr)
        sys.exit(1)

    mgr = get_manager()
    try:
        if args.command == 'status':
            print(json.dumps(asdict(mgr.get_status()), indent=2))
        elif args.command == 'backends':
            print(json.dumps([asdict(b) for b in mgr.list_backends()], indent=2))
        elif args.command == 'enable':
            print(json.dumps(asdict(mgr.enable_firewall()), indent=2))
        elif args.command == 'disable':
            print(json.dumps(asdict(mgr.disable_firewall()), indent=2))
        elif args.command == 'reload':
            print(json.dumps(asdict(mgr.reload_firewall()), indent=2))
        elif args.command == 'validate':
            ok, msg = mgr.validate_config()
            print(msg)
            sys.exit(0 if ok else 1)
        elif args.command == 'switch':
            status = mgr.switch_backend(args.backend, migrate_rules=not args.no_migrate)
            print(json.dumps(asdict(status), indent=2))
        elif args.command == 'panic':
            status = mgr.set_panic_mode(args.state == 'on')
            print(json.dumps(asdict(status), indent=2))
        elif args.command == 'preset':
            mgr.set_preset_enabled(
                args.preset_id, args.state == 'on', source=args.source
            )
            print(json.dumps({'preset': args.preset_id, 'enabled': args.state == 'on'}))
    except (FirewallError, ValueError) as exc:
        print(f'Error: {exc}', file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
