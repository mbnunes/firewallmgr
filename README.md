# FirewallMgr

A graphical firewall manager written in Python 3 and GTK3 (PyGObject) for **GhostBSD** and **FreeBSD**.

FirewallMgr natively supports all three FreeBSD firewall engines:
- **IPFW** (GhostBSD default): `firewall_enable`, `firewall_type` (`workstation`, `open`, `client`, `simple`, `closed`), `firewall_myservices`, `firewall_allowservices`, `firewall_trusted`, `firewall_logdeny`, and persistent custom rules via `firewall_coscripts`.
- **PF (Packet Filter)**: `pf_enable`, `pflog_enable`, structured managed blocks in `/etc/pf.conf`, mandatory syntax validation via `pfctl -nf`, and atomic reloading (`pfctl -f`).
- **IPFILTER (IPF)**: `ipfilter_enable`, `ipmon_enable`, structured managed blocks in `/etc/ipf.rules`, validation via `ipf -n -f`, and atomic reloading (`ipf -Fa -f`).

## Screenshots

### Status & Engine Settings
![FirewallMgr Status](screenshots/fwmgr_status.png)

### Common Services (Simple Mode)
![FirewallMgr Common Services](screenshots/fwmgr_common_services.png)

### Rules Manager
![FirewallMgr Rules Manager](screenshots/fwmgr_rules_manager.png)

### Logs & Active Connections
![FirewallMgr Logs and Connections](screenshots/fwmgr_logs_connections.png)

## Features

- **Multi-Backend Detection & Safe Switching:** Automatically inspects kernel modules (`kldstat`) and `/etc/rc.conf` (`sysrc`) to detect the active engine, and lets you switch cleanly between IPFW, PF, and IPFILTER with automatic rollback if activation fails.
- **Panic Mode (Emergency Kill-Switch):** Immediately blocks all inbound and outbound external traffic while keeping local loopback (`lo0`) open so the desktop session remains responsive.
- **Common Services Wizard (Simple Mode):** One-click presets for SSH, HTTP/HTTPS, Samba, VNC, Syncthing, BitTorrent, CUPS Printing, mDNS, KDE Connect, RDP, DNS, NTP, WireGuard, PostgreSQL, and MySQL — automatically translated to the active firewall engine.
- **Full Rules Manager:** Visual `Gtk.TreeView` to add, edit, enable/disable, remove, and reorder rules with inline validation, live kernel rule inspection, and SSH anti-lockout warnings.
- **Real-Time Logs & Active Connections:** Monitor blocked packets (`/var/log/security`, `pflog`, `ipmon`) and active stateful connections (`ipfw -d show`, `pfctl -ss`, `ipfstat -sl`).
- **Multi-Desktop Compatibility:** Native GTK3 look across MATE, XFCE, Cinnamon, KDE Plasma, LXQt, and lightweight window managers, with an optional system tray daemon (`firewallmgr-tray`) supporting `AyatanaAppIndicator3`, `AppIndicator3`, and `Gtk.StatusIcon`.

## Installation

Install the required FreeBSD / GhostBSD packages:

```shell
pkg install sudo py312-setuptools py312-gobject3 py312-python-distutils-extra libayatana-appindicator gtk-update-icon-cache hicolor-icon-theme
```

Build and install FirewallMgr:

```shell
cd firewallmgr
sudo python3.12 setup.py install
```

Users of FirewallMgr must belong to the `wheel` group (authentication is requested via Polkit `pkexec` / `sudo` when launching FirewallMgr):

```shell
pw groupmod wheel -m username
```

## Running

- **Main GUI:** `firewallmgr` (or via the Desktop Menu: *Control Center -> Internet and Network -> Firewall*)
- **System Tray Icon:** `firewallmgr-tray` (autostarts on XDG-compliant desktops via `/usr/local/etc/xdg/autostart/firewallmgr.desktop`)
- **Verbose Debug Mode:** `firewallmgr --verbose` or `firewallmgr-tray --verbose`

## Managing Translations

```shell
./setup.py create_translation --locale=fr
./setup.py update_translations
```

## Running Tests

```shell
python3.12 -m unittest discover -s tests -v
```

## License

BSD 3-Clause License — see [LICENSE](LICENSE).
