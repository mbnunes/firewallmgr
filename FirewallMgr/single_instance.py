"""Single-instance IPC for FirewallMgr across user and elevated (root) contexts.

When FirewallMgr is already open and authenticated as root (via ``pkexec`` or
``sudo``), subsequent launches from the desktop menu, tray icon, or terminal
start as the unprivileged user. Before triggering another password prompt, the
new launcher calls ``try_activate_existing()``, which connects to a per-user,
per-display Unix domain socket owned by the invoking user (mode ``0600`` inside
root-owned ``/var/run/firewallmgr``). The socket accepts only a single
harmless ``PRESENT`` signal that brings the already-authenticated window to the
front.
"""

import atexit
import os
import pwd
import re
import socket
import stat
import threading

from FirewallMgr.logger import log_debug, log_warning

RUNTIME_DIR = '/var/run/firewallmgr'
_SAFE_TOKEN_RE = re.compile(r'[^A-Za-z0-9_-]+')


def get_session_uid_gid():
    """Return ``(uid, gid)`` of the invoking desktop user (even under pkexec/sudo)."""
    if os.geteuid() == 0:
        for env_key in ('PKEXEC_UID', 'SUDO_UID'):
            raw = os.environ.get(env_key, '').strip()
            if raw.isdigit():
                uid = int(raw)
                try:
                    gid = pwd.getpwuid(uid).pw_gid
                except KeyError:
                    gid = uid
                return uid, gid
    return os.getuid(), os.getgid()


def normalize_display(display=None, wayland=None):
    """Normalize X11 ``DISPLAY`` (e.g. ``:0.0`` and ``:0`` -> ``0``) or Wayland."""
    disp = (os.environ.get('DISPLAY', '') if display is None else display).strip()
    if disp:
        # Strip host prefix if any, leading ':', and '.0' default screen suffix
        if ':' in disp:
            disp = disp.rsplit(':', 1)[-1]
        if disp.endswith('.0'):
            disp = disp[:-2]
        cleaned = _SAFE_TOKEN_RE.sub('_', disp).strip('_')
        if cleaned:
            return cleaned

    wl = (os.environ.get('WAYLAND_DISPLAY', '') if wayland is None else wayland).strip()
    if wl:
        cleaned = _SAFE_TOKEN_RE.sub('_', wl).strip('_')
        if cleaned:
            return f'wl_{cleaned}'

    return 'default'


def _socket_filename(uid, disp_token):
    return f'gui-{uid}-{disp_token}.sock'


def get_socket_paths(base_dir=None):
    """Return ordered candidate socket paths for the current user session."""
    uid, _gid = get_session_uid_gid()
    disp = normalize_display()
    fname = _socket_filename(uid, disp)
    if base_dir is not None:
        return [os.path.join(base_dir, fname)]
    return [
        os.path.join(RUNTIME_DIR, fname),
        os.path.join(f'/tmp/firewallmgr-{uid}', fname),
    ]


def try_activate_existing(timeout=0.5, base_dir=None):
    """Ask an already-open FirewallMgr window to raise itself.

    Verifies via ``lstat`` that the candidate path is a real Unix socket owned
    by either the invoking user or root before connecting.

    Returns:
        bool: True if an existing authenticated instance acknowledged the
        activation request; False otherwise.
    """
    uid, _gid = get_session_uid_gid()
    allowed_uids = {0, uid, os.geteuid()}
    for path in get_socket_paths(base_dir=base_dir):
        try:
            st = os.lstat(path)
        except OSError:
            continue
        if not stat.S_ISSOCK(st.st_mode) or st.st_uid not in allowed_uids:
            continue
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect(path)
            sock.sendall(b'PRESENT\n')
            reply = sock.recv(16)
            if reply.startswith(b'OK'):
                log_debug('[SingleInstance] Activated existing window via %s', path)
                return True
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return False


class SingleInstanceServer:
    """Unix socket listener that raises the active FirewallMgr window on demand."""

    def __init__(self, on_activate, base_dir=None):
        self._on_activate = on_activate
        self._base_dir = base_dir
        self._sock = None
        self._path = None
        self._stop_event = threading.Event()
        self._thread = None

    @property
    def socket_path(self):
        """Return the active bound socket path, or None if not started."""
        return self._path

    def _choose_socket_path(self):
        uid, gid = get_session_uid_gid()
        disp = normalize_display()
        fname = _socket_filename(uid, disp)

        if self._base_dir is not None:
            os.makedirs(self._base_dir, exist_ok=True)
            return os.path.join(self._base_dir, fname), uid, gid

        if os.geteuid() == 0:
            os.makedirs(RUNTIME_DIR, mode=0o755, exist_ok=True)
            try:
                os.chmod(RUNTIME_DIR, 0o755)
            except OSError:
                pass
            return os.path.join(RUNTIME_DIR, fname), uid, gid

        fallback_dir = f'/tmp/firewallmgr-{uid}'
        if os.path.exists(fallback_dir) or os.path.islink(fallback_dir):
            st = os.lstat(fallback_dir)
            if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
                raise OSError(
                    f'Unsafe runtime directory ownership/type: {fallback_dir}'
                )
        else:
            os.makedirs(fallback_dir, mode=0o700, exist_ok=True)
        try:
            os.chmod(fallback_dir, 0o700)
        except OSError:
            pass
        return os.path.join(fallback_dir, fname), uid, gid

    def start(self):
        """Bind the per-session socket with restrictive umask and start serving."""
        path, uid, gid = self._choose_socket_path()
        if os.path.islink(path):
            raise OSError(f'Refusing to bind over symlink: {path}')
        if os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        # Prevent race window between bind() and chmod(0o600)
        old_umask = os.umask(0o177)
        try:
            sock.bind(path)
        finally:
            os.umask(old_umask)
        if os.geteuid() == 0:
            try:
                os.chown(path, uid, gid)
            except OSError as exc:
                log_warning('[SingleInstance] Could not chown %s: %s', path, exc)
        os.chmod(path, 0o600)
        sock.listen(5)
        sock.settimeout(0.5)

        self._sock = sock
        self._path = path
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._serve_loop, daemon=True)
        self._thread.start()
        atexit.register(self.stop)
        log_debug('[SingleInstance] Listening on %s (uid=%d)', path, uid)
        return path

    def _serve_loop(self):
        while not self._stop_event.is_set() and self._sock is not None:
            try:
                conn, _addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                conn.settimeout(0.5)
                data = conn.recv(32)
                if data.strip() == b'PRESENT':
                    if self._on_activate is not None:
                        self._on_activate()
                    conn.sendall(b'OK\n')
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass

    def stop(self):
        """Close the socket and remove the socket file cleanly."""
        self._stop_event.set()
        sock = self._sock
        self._sock = None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        path = self._path
        self._path = None
        if path and os.path.exists(path):
            try:
                os.unlink(path)
            except OSError:
                pass
