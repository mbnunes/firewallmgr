"""System tray backend abstraction for FirewallMgr.

Directly follows the multi-desktop tray architecture of GhostBSD NetworkMgr:

- ``AppIndicatorBackend``: Uses ``AyatanaAppIndicator3`` (preferred) or
  ``AppIndicator3`` so the tray icon works on desktops and compositors that
  use StatusNotifierItem (KDE Plasma, GNOME with AppIndicator extension,
  XFCE StatusNotifier plugin, Wayland bars, Enlightenment).
- ``GtkStatusIconBackend``: Uses classic ``Gtk.StatusIcon`` (XEmbed) on
  MATE, XFCE, Cinnamon, LXQt, Openbox, i3, and whenever AppIndicator is
  unavailable or no ``org.kde.StatusNotifierWatcher`` is active.

Override via ``FIREWALLMGR_TRAY_BACKEND`` (``auto``, ``appindicator``, ``gtk``).
"""

import ctypes
import ctypes.util
import os
import stat
import gi

gi.require_version('Gdk', '3.0')
gi.require_version('Gtk', '3.0')

# pylint: disable=wrong-import-position
from gi.repository import Gdk, Gio, GLib, GObject, Gtk
from FirewallMgr.logger import log_debug, log_info, log_warning

VALID_TRAY_BACKENDS = ('auto', 'appindicator', 'gtk')
_SNI_WATCHER_BUS_NAME = 'org.kde.StatusNotifierWatcher'


def _is_kde_desktop():
    """Return True when running inside a KDE Plasma session."""
    desktops = os.environ.get('XDG_CURRENT_DESKTOP', '').upper().split(':')
    return 'KDE' in desktops


def has_xembed_tray():
    """Return True if an X11 XEmbed system tray manager is currently active."""
    try:
        display = Gdk.Display.get_default()
        if display is None or 'X11' not in type(display).__name__:
            return False
        lib_name = ctypes.util.find_library('X11') or 'libX11.so.6'
        x11 = ctypes.CDLL(lib_name)
        x11.XOpenDisplay.restype = ctypes.c_void_p
        x11.XOpenDisplay.argtypes = [ctypes.c_char_p]
        x11.XDefaultScreen.restype = ctypes.c_int
        x11.XDefaultScreen.argtypes = [ctypes.c_void_p]
        x11.XInternAtom.restype = ctypes.c_ulong
        x11.XInternAtom.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_int]
        x11.XGetSelectionOwner.restype = ctypes.c_ulong
        x11.XGetSelectionOwner.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
        x11.XCloseDisplay.restype = ctypes.c_int
        x11.XCloseDisplay.argtypes = [ctypes.c_void_p]

        dpy = x11.XOpenDisplay(None)
        if not dpy:
            return False
        try:
            screen = x11.XDefaultScreen(dpy)
            atom_name = f'_NET_SYSTEM_TRAY_S{screen}'.encode('ascii')
            atom = x11.XInternAtom(dpy, atom_name, 0)
            if not atom:
                return False
            return bool(x11.XGetSelectionOwner(dpy, atom))
        finally:
            x11.XCloseDisplay(dpy)
    except Exception as exc:  # pylint: disable=broad-exception-caught
        log_debug('[Tray] Could not query X11 XEmbed system tray: %s', exc)
        return False


def load_appindicator_module():
    """Try to load AyatanaAppIndicator3 first, then legacy AppIndicator3."""
    for namespace in ('AyatanaAppIndicator3', 'AppIndicator3'):
        try:
            gi.require_version(namespace, '0.1')
            module = __import__(f'gi.repository.{namespace}', fromlist=[namespace])
            return module, namespace
        except (ValueError, ImportError):
            continue
    return None, None


def _ensure_session_bus_env():
    """Recover the invoking user's D-Bus session bus address under sudo."""
    if os.environ.get('DBUS_SESSION_BUS_ADDRESS'):
        return
    sudo_uid = os.environ.get('SUDO_UID', '').strip()
    if not sudo_uid.isdigit():
        return
    for base in ('/var/run/user', '/run/user'):
        bus_path = os.path.join(base, sudo_uid, 'bus')
        try:
            if stat.S_ISSOCK(os.stat(bus_path).st_mode):
                os.environ['DBUS_SESSION_BUS_ADDRESS'] = f'unix:path={bus_path}'
                log_debug('[Tray] Recovered session D-Bus address from %s', bus_path)
                return
        except OSError:
            continue


def has_status_notifier_watcher():
    """Return True if a StatusNotifierWatcher is active on the session D-Bus."""
    _ensure_session_bus_env()
    try:
        bus = Gio.bus_get_sync(Gio.BusType.SESSION, None)
        result = bus.call_sync(
            'org.freedesktop.DBus',
            '/org/freedesktop/DBus',
            'org.freedesktop.DBus',
            'NameHasOwner',
            GLib.Variant('(s)', (_SNI_WATCHER_BUS_NAME,)),
            GLib.VariantType('(b)'),
            Gio.DBusCallFlags.NONE,
            1000,
            None,
        )
        return bool(result.unpack()[0])
    except Exception as exc:  # pylint: disable=broad-exception-caught
        log_debug('[Tray] Could not query D-Bus for %s: %s', _SNI_WATCHER_BUS_NAME, exc)
        return False


class GtkStatusIconBackend:
    """Classic GTK3 ``Gtk.StatusIcon`` (XEmbed) tray backend."""

    name = 'gtk'
    uses_attached_menu = False

    def __init__(self, on_menu_requested, on_left_activate=None):
        self._on_menu_requested = on_menu_requested
        self._on_left_activate = on_left_activate
        self.status_icon = Gtk.StatusIcon()
        self.status_icon.set_visible(True)
        self.status_icon.connect('activate', self._on_left_click)
        self.status_icon.connect('popup-menu', self._on_popup_menu)

    def _on_left_click(self, status_icon):
        if self._on_left_activate is not None:
            self._on_left_activate()
            return
        event_time = Gtk.get_current_event_time()
        menu = self._on_menu_requested()
        menu.popup(
            None, None, Gtk.StatusIcon.position_menu,
            status_icon, 1, event_time,
        )

    def _on_popup_menu(self, status_icon, button, event_time):
        menu = self._on_menu_requested()
        menu.popup(
            None, None, Gtk.StatusIcon.position_menu,
            status_icon, button, event_time,
        )

    def set_icon(self, icon_name, description=''):
        """Update the tray icon by theme icon name."""
        del description
        self.status_icon.set_from_icon_name(icon_name)

    def set_tooltip(self, text):
        """Update the tray icon tooltip text."""
        self.status_icon.set_tooltip_text(text)

    def set_menu(self, menu):
        """No-op for Gtk.StatusIcon; menus are built on demand on click."""
        del menu


class AppIndicatorBackend:
    """StatusNotifierItem / AppIndicator tray backend."""

    name = 'appindicator'
    uses_attached_menu = True

    def __init__(
        self,
        appindicator_module,
        on_menu_requested=None,
        app_id='firewallmgr',
        initial_icon='firewallmgr',
    ):
        self._module = appindicator_module
        self._on_menu_requested = on_menu_requested
        self._tooltip = ''
        self._icon_name = initial_icon
        self._attached_menu = None
        self._popup_menu = None
        self.indicator = appindicator_module.Indicator.new(
            app_id,
            initial_icon,
            appindicator_module.IndicatorCategory.SYSTEM_SERVICES,
        )
        self.indicator.set_status(appindicator_module.IndicatorStatus.ACTIVE)
        if (
            self._on_menu_requested is not None
            and GObject.signal_lookup('activate', type(self.indicator)) != 0
        ):
            self.indicator.connect('activate', self._on_activate)

    def _on_activate(self, _indicator, x, y):
        if self._on_menu_requested is None:
            return
        menu = self._on_menu_requested()
        if menu is None:
            return
        self._popup_menu = menu
        event_time = Gtk.get_current_event_time()
        if x or y:
            def _position(_menu, *_args):
                return (int(x), int(y), True)
            menu.popup(None, None, _position, None, 0, event_time)
        else:
            menu.popup(None, None, None, None, 0, event_time)

    def set_icon(self, icon_name, description=''):
        """Update the indicator icon by theme icon name."""
        self._icon_name = icon_name
        desc = description or self._tooltip or icon_name
        if hasattr(self.indicator, 'set_icon_full'):
            self.indicator.set_icon_full(icon_name, desc)
        else:
            self.indicator.set_icon(icon_name)

    def set_tooltip(self, text):
        """Update the indicator title / accessible description."""
        self._tooltip = text or ''
        if hasattr(self.indicator, 'set_title'):
            self.indicator.set_title(self._tooltip or 'FirewallMgr')
        if hasattr(self.indicator, 'set_icon_full') and self._icon_name:
            self.indicator.set_icon_full(
                self._icon_name, self._tooltip or self._icon_name
            )

    def set_menu(self, menu):
        """Attach a DBusMenu-compatible ``Gtk.Menu`` to the indicator."""
        self._attached_menu = menu
        self.indicator.set_menu(menu)


def create_tray_backend(on_menu_requested, preferred=None, on_left_activate=None):
    """Select and instantiate the most suitable tray backend for the active DE."""
    choice = (
        preferred
        or os.environ.get('FIREWALLMGR_TRAY_BACKEND', 'auto')
    ).strip().lower()

    if choice not in VALID_TRAY_BACKENDS:
        log_warning('[Tray] Unknown tray backend "%s"; falling back to "auto".', choice)
        choice = 'auto'

    if choice == 'gtk':
        log_info('[Tray] Using Gtk.StatusIcon backend (explicitly selected).')
        return GtkStatusIconBackend(on_menu_requested, on_left_activate=on_left_activate)

    if choice == 'auto' and has_xembed_tray() and not _is_kde_desktop():
        log_info('[Tray] Native XEmbed system tray detected; using Gtk.StatusIcon backend.')
        return GtkStatusIconBackend(on_menu_requested, on_left_activate=on_left_activate)

    module, namespace = load_appindicator_module()
    if module is None:
        log_debug('[Tray] AppIndicator libraries unavailable; using Gtk.StatusIcon.')
        return GtkStatusIconBackend(on_menu_requested, on_left_activate=on_left_activate)

    if choice == 'appindicator' or has_status_notifier_watcher():
        _ensure_session_bus_env()
        log_info('[Tray] Using %s (AppIndicator) backend.', namespace)
        return AppIndicatorBackend(module, on_menu_requested=on_menu_requested)

    log_info(
        '[Tray] %s installed, but %s is not active; using Gtk.StatusIcon.',
        namespace,
        _SNI_WATCHER_BUS_NAME,
    )
    return GtkStatusIconBackend(on_menu_requested, on_left_activate=on_left_activate)
