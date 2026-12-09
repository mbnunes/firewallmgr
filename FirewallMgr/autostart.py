"""XDG autostart management for the FirewallMgr system tray icon.

Manages per-user autostart overrides in ``$XDG_CONFIG_HOME/autostart``
(``~/.config/autostart/firewallmgr.desktop``) in accordance with the XDG
Desktop Application Autostart Specification.

When invoked from the elevated FirewallMgr GUI (running as root via ``pkexec``
or ``sudo``), this module resolves the invoking desktop user's home directory
via ``PKEXEC_UID`` / ``SUDO_UID`` and preserves the user's file ownership
without following symlinks.
"""

import os
import pwd
import stat
import tempfile

from FirewallMgr.logger import log_info
from FirewallMgr.single_instance import get_session_uid_gid

DESKTOP_FILENAME = 'firewallmgr.desktop'
DEFAULT_SYSTEM_CONFIG_DIRS = ('/usr/local/etc/xdg', '/etc/xdg')

_CONTROL_KEYS = (
    'Hidden',
    'X-MATE-Autostart-enabled',
    'X-GNOME-Autostart-enabled',
)

_FALLBACK_DESKTOP_ENTRY = """[Desktop Entry]
Name=FirewallMgr Tray
Name[pt_BR]=Bandeja do FirewallMgr
Name[es]=Bandeja de FirewallMgr
Comment=GhostBSD Firewall Manager System Tray Icon
Comment[pt_BR]=Ícone de Bandeja do Gerenciador de Firewall do GhostBSD
Comment[es]=Icono de bandeja del Administrador de Cortafuegos de GhostBSD
Exec=firewallmgr-tray
Icon=firewallmgr
Terminal=false
Type=Application
Categories=
NoDisplay=true
X-Mate-Autostart-Notify=true
X-KDE-autostart-after=panel
"""


def get_session_user_info():
    """Return ``(uid, gid, home_dir)`` for the invoking desktop user."""
    uid, gid = get_session_uid_gid()
    try:
        pw_entry = pwd.getpwuid(uid)
        home_dir = pw_entry.pw_dir
        gid = pw_entry.pw_gid
    except KeyError:
        home_dir = os.path.expanduser('~')
    return uid, gid, home_dir


def get_user_autostart_dir():
    """Return the desktop user's XDG autostart directory path."""
    uid, _gid, home_dir = get_session_user_info()
    if os.geteuid() == uid:
        xdg_cfg = os.environ.get('XDG_CONFIG_HOME', '').strip()
        if xdg_cfg and os.path.isabs(xdg_cfg):
            return os.path.join(xdg_cfg, 'autostart')
    return os.path.join(home_dir, '.config', 'autostart')


def get_user_autostart_file(user_autostart_dir=None):
    """Return the path to the user's ``firewallmgr.desktop`` autostart file."""
    base_dir = user_autostart_dir if user_autostart_dir is not None else get_user_autostart_dir()
    return os.path.join(base_dir, DESKTOP_FILENAME)


def get_system_autostart_files(system_autostart_dirs=None):
    """Return existing system-wide ``firewallmgr.desktop`` autostart paths."""
    if system_autostart_dirs is not None:
        candidate_dirs = list(system_autostart_dirs)
    else:
        config_dirs = []
        raw_xdg = os.environ.get('XDG_CONFIG_DIRS', '')
        for entry in raw_xdg.split(':'):
            entry = entry.strip()
            if entry and os.path.isabs(entry) and entry not in config_dirs:
                config_dirs.append(entry)
        for fallback in DEFAULT_SYSTEM_CONFIG_DIRS:
            if fallback not in config_dirs:
                config_dirs.append(fallback)
        candidate_dirs = [os.path.join(d, 'autostart') for d in config_dirs]

    found = []
    for autostart_dir in candidate_dirs:
        path = os.path.join(autostart_dir, DESKTOP_FILENAME)
        if os.path.isfile(path):
            found.append(path)
    return found


def _parse_desktop_entry_enabled(path):
    """Return False if a ``.desktop`` file explicitly disables autostart."""
    try:
        with open(path, 'r', encoding='utf-8', errors='replace') as fh:
            lines = fh.readlines()
    except OSError:
        return False

    in_desktop_entry = False
    for raw_line in lines:
        line = raw_line.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('[') and line.endswith(']'):
            in_desktop_entry = (line == '[Desktop Entry]')
            continue
        if not in_desktop_entry or '=' not in line:
            continue
        key, _sep, value = line.partition('=')
        key = key.strip()
        val = value.strip().lower()
        if key == 'Hidden' and val == 'true':
            return False
        if key in ('X-MATE-Autostart-enabled', 'X-GNOME-Autostart-enabled') and val == 'false':
            return False
    return True


def is_tray_autostart_enabled(user_autostart_dir=None, system_autostart_dirs=None):
    """Return True if the FirewallMgr tray icon is configured to start on login."""
    user_file = get_user_autostart_file(user_autostart_dir=user_autostart_dir)
    if os.path.isfile(user_file):
        return _parse_desktop_entry_enabled(user_file)

    system_files = get_system_autostart_files(system_autostart_dirs=system_autostart_dirs)
    if system_files:
        return _parse_desktop_entry_enabled(system_files[0])

    return False


def _render_desktop_entry(base_text, enabled):
    """Return ``.desktop`` text with updated XDG/MATE/GNOME autostart flags."""
    control_lines = [
        f'Hidden={"false" if enabled else "true"}',
        f'X-MATE-Autostart-enabled={"true" if enabled else "false"}',
        f'X-GNOME-Autostart-enabled={"true" if enabled else "false"}',
    ]

    output = []
    in_desktop_entry = False
    saw_desktop_entry = False
    inserted = False

    for raw_line in base_text.splitlines():
        stripped = raw_line.strip()
        if stripped.startswith('[') and stripped.endswith(']'):
            if in_desktop_entry and not inserted:
                output.extend(control_lines)
                inserted = True
            in_desktop_entry = (stripped == '[Desktop Entry]')
            if in_desktop_entry:
                saw_desktop_entry = True
            output.append(raw_line)
            continue

        if in_desktop_entry and '=' in stripped and not stripped.startswith('#'):
            key, _sep, _val = stripped.partition('=')
            if key.strip() in _CONTROL_KEYS:
                continue

        output.append(raw_line)

    if not saw_desktop_entry:
        output.append('[Desktop Entry]')
    if not inserted:
        output.extend(control_lines)

    return '\n'.join(output) + '\n'


def _ensure_safe_dir(path, uid, gid, mode):
    """Create a directory if missing, refusing symlinks and setting user ownership."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        os.mkdir(path, mode)
        if os.geteuid() == 0 and uid != 0:
            os.chown(path, uid, gid)
        return

    if not stat.S_ISDIR(st.st_mode):
        raise OSError(f'Refusing to use non-directory path: {path}')


def _ensure_autostart_dir(autostart_dir, uid, gid, custom_dir=False):
    """Ensure the target autostart directory exists safely."""
    if custom_dir:
        os.makedirs(autostart_dir, mode=0o755, exist_ok=True)
        return

    config_dir = os.path.dirname(autostart_dir)
    _ensure_safe_dir(config_dir, uid, gid, mode=0o700)
    _ensure_safe_dir(autostart_dir, uid, gid, mode=0o755)


def set_tray_autostart(enabled, user_autostart_dir=None, system_autostart_dirs=None):
    """Enable or disable automatic startup of ``firewallmgr-tray`` on login.

    Args:
        enabled (bool): True to launch the tray icon at login, False to suppress it.
        user_autostart_dir (str | None): Optional override directory (for testing).
        system_autostart_dirs (list[str] | None): Optional system autostart dirs (for testing).

    Returns:
        bool: The resulting autostart state.
    """
    enabled = bool(enabled)
    uid, gid, _home = get_session_user_info()
    custom_dir = user_autostart_dir is not None
    autostart_dir = user_autostart_dir if custom_dir else get_user_autostart_dir()
    user_file = os.path.join(autostart_dir, DESKTOP_FILENAME)
    system_files = get_system_autostart_files(system_autostart_dirs=system_autostart_dirs)

    if enabled and system_files and _parse_desktop_entry_enabled(system_files[0]):
        try:
            st = os.lstat(user_file)
        except FileNotFoundError:
            log_info('[Autostart] Tray autostart already active via %s', system_files[0])
            return True
        if stat.S_ISDIR(st.st_mode):
            raise OSError(f'Refusing to remove directory at autostart file path: {user_file}')
        os.unlink(user_file)
        log_info('[Autostart] Removed user override %s; tray autostart enabled.', user_file)
        return True

    base_text = _FALLBACK_DESKTOP_ENTRY
    if system_files:
        try:
            with open(system_files[0], 'r', encoding='utf-8', errors='replace') as fh:
                base_text = fh.read()
        except OSError:
            pass

    content = _render_desktop_entry(base_text, enabled=enabled)
    _ensure_autostart_dir(autostart_dir, uid, gid, custom_dir=custom_dir)

    if os.path.islink(user_file):
        raise OSError(f'Refusing to write through symlink: {user_file}')

    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(
            mode='w',
            encoding='utf-8',
            dir=autostart_dir,
            prefix='.firewallmgr.desktop.',
            delete=False,
        ) as tmp_fh:
            tmp_path = tmp_fh.name
            tmp_fh.write(content)
        os.chmod(tmp_path, 0o644)
        if os.geteuid() == 0 and uid != 0 and not custom_dir:
            os.chown(tmp_path, uid, gid)
        os.replace(tmp_path, user_file)
        tmp_path = None
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    log_info(
        '[Autostart] Wrote %s (tray autostart %s).',
        user_file,
        'enabled' if enabled else 'disabled',
    )
    return enabled
