"""System tray icon daemon for FirewallMgr.

Runs safely inside the user's desktop session without requiring root at login.
Displays real-time firewall state (Active / Inactive / Panic Mode) across MATE,
XFCE, Cinnamon, KDE Plasma, LXQt, and lightweight window managers. Opening the
GUI or applying privileged actions from the tray prompts for administrator
authentication via Polkit (``pkexec``).
"""

import os
import shutil
import subprocess
import threading
import gi

gi.require_version('Gtk', '3.0')

# pylint: disable=wrong-import-position
from gi.repository import GLib, Gtk

from FirewallMgr.autostart import is_tray_autostart_enabled, set_tray_autostart
from FirewallMgr.fw_api import FirewallError, get_manager
from FirewallMgr.i18n import _
from FirewallMgr.logger import log_error, log_info, set_verbose
from FirewallMgr.single_instance import try_activate_existing
from FirewallMgr.tray_backend import create_tray_backend

INSTALLED_GUI_BIN = '/usr/local/bin/firewallmgr'
INSTALLED_HELPER_BIN = '/usr/local/share/firewallmgr/firewallmgr-helper.py'


def _resolve_icon_name(preferred, fallback):
    """Return ``preferred`` if present in the active icon theme, else ``fallback``."""
    theme = Gtk.IconTheme.get_default()
    if theme is not None and theme.has_icon(preferred):
        return preferred
    return fallback


class FirewallTrayIcon:
    """FirewallMgr system tray controller."""

    POLL_INTERVAL_SECONDS = 5

    def __init__(self, verbose=False, tray_backend=None):
        if verbose:
            set_verbose(True)
        self.manager = get_manager()
        self._window = None
        self._status = None
        self._backends_info = []
        self._stop_event = threading.Event()
        self.backend = create_tray_backend(
            on_menu_requested=self._build_menu,
            preferred=tray_backend,
            on_left_activate=self._open_main_window,
        )
        self._refresh_sync()

    def _status_icon_name(self, status):
        if status is None:
            return _resolve_icon_name('firewallmgr-inactive', 'security-low')
        if status.panic_active:
            return _resolve_icon_name('firewallmgr-panic', 'dialog-error')
        if status.running:
            return _resolve_icon_name('firewallmgr-active', 'security-high')
        return _resolve_icon_name('firewallmgr-inactive', 'security-low')

    def _status_tooltip(self, status):
        if status is None:
            return _('FirewallMgr — Status unavailable')
        if status.panic_active:
            return _('FirewallMgr — PANIC MODE ACTIVE (%s)') % status.backend.upper()
        if status.running:
            profile_part = f' ({status.profile})' if status.profile else ''
            return _('FirewallMgr — %s Active%s') % (status.backend.upper(), profile_part)
        return _('FirewallMgr — %s Inactive') % status.backend.upper()

    def _refresh_sync(self):
        try:
            status = self.manager.get_status()
            backends = self.manager.list_backends()
        except Exception as exc:  # pylint: disable=broad-exception-caught
            log_error('[Tray] Status refresh error: %s', exc)
            return
        self._apply_status(status, backends)

    def _apply_status(self, status, backends):
        self._status = status
        self._backends_info = backends
        icon = self._status_icon_name(status)
        tooltip = self._status_tooltip(status)
        self.backend.set_icon(icon, tooltip)
        self.backend.set_tooltip(tooltip)
        if self.backend.uses_attached_menu:
            self.backend.set_menu(self._build_menu())

    def _poll_loop(self):
        while not self._stop_event.wait(self.POLL_INTERVAL_SECONDS):
            try:
                status = self.manager.get_status()
                backends = self.manager.list_backends()
                GLib.idle_add(self._apply_status, status, backends)
            except Exception as exc:  # pylint: disable=broad-exception-caught
                log_error('[Tray] Background poll failed: %s', exc)

    def _build_menu(self):
        menu = Gtk.Menu()
        status = self._status

        header_text = self._status_tooltip(status)
        header_item = Gtk.MenuItem(label=header_text)
        header_item.set_sensitive(False)
        menu.append(header_item)
        menu.append(Gtk.SeparatorMenuItem())

        open_item = Gtk.MenuItem(label=_('Open FirewallMgr...'))
        open_item.connect('activate', lambda _w: self._open_main_window())
        menu.append(open_item)

        if status and status.running:
            toggle_item = Gtk.MenuItem(label=_('Disable Firewall'))
            toggle_item.connect(
                'activate',
                lambda _w: self._run_privileged(['disable'], self.manager.disable_firewall),
            )
        else:
            toggle_item = Gtk.MenuItem(label=_('Enable Firewall'))
            toggle_item.connect(
                'activate',
                lambda _w: self._run_privileged(['enable'], self.manager.enable_firewall),
            )
        menu.append(toggle_item)

        reload_item = Gtk.MenuItem(label=_('Reload Rules'))
        reload_item.connect(
            'activate',
            lambda _w: self._run_privileged(['reload'], self.manager.reload_firewall),
        )
        menu.append(reload_item)

        menu.append(Gtk.SeparatorMenuItem())

        if status and status.panic_active:
            panic_item = Gtk.MenuItem(label=_('Deactivate Panic Mode'))
            panic_item.connect(
                'activate',
                lambda _w: self._run_privileged(
                    ['panic', 'off'],
                    lambda: self.manager.set_panic_mode(False),
                ),
            )
        else:
            panic_item = Gtk.MenuItem(label=_('PANIC MODE: Block All Traffic'))
            panic_item.connect(
                'activate',
                lambda _w: self._run_privileged(
                    ['panic', 'on'],
                    lambda: self.manager.set_panic_mode(True),
                ),
            )
        menu.append(panic_item)

        menu.append(Gtk.SeparatorMenuItem())
        autostart_item = Gtk.CheckMenuItem(label=_('Start Tray Icon on Login'))
        autostart_item.set_active(is_tray_autostart_enabled())
        autostart_item.connect('toggled', self._on_toggle_autostart)
        menu.append(autostart_item)

        quit_item = Gtk.MenuItem(label=_('Quit Tray Icon'))
        quit_item.connect('activate', self._on_quit)
        menu.append(quit_item)

        menu.show_all()
        return menu

    def _run_privileged(self, helper_args, root_func):
        """Execute a firewall change directly if root, or via pkexec helper."""
        def _worker():
            try:
                if os.geteuid() == 0:
                    root_func()
                else:
                    pkexec_bin = next(
                        (
                            p for p in ('/usr/local/bin/pkexec', '/usr/bin/pkexec')
                            if os.path.isfile(p) and os.access(p, os.X_OK)
                        ),
                        shutil.which('pkexec') or '/usr/local/bin/pkexec',
                    )
                    res = subprocess.run(
                        [pkexec_bin, INSTALLED_HELPER_BIN] + list(helper_args),
                        capture_output=True,
                        text=True,
                        check=False,
                    )
                    if res.returncode not in (0, 126):
                        err = (res.stderr or res.stdout or _('Authentication failed.')).strip()
                        raise FirewallError(err)
            except FirewallError as exc:
                log_error('[Tray] Action error: %s', exc)
                GLib.idle_add(self._show_error, str(exc))
            finally:
                try:
                    st = self.manager.get_status()
                    bks = self.manager.list_backends()
                    GLib.idle_add(self._apply_status, st, bks)
                except Exception:  # pylint: disable=broad-exception-caught
                    pass

        threading.Thread(target=_worker, daemon=True).start()

    def _show_error(self, message):
        dlg = Gtk.MessageDialog(
            message_type=Gtk.MessageType.ERROR,
            buttons=Gtk.ButtonsType.OK,
            text=_('Firewall Error'),
        )
        dlg.format_secondary_text(message)
        dlg.run()
        dlg.destroy()
        return False

    def _open_main_window(self):
        # If an authenticated FirewallMgr window is already open, raise it immediately
        if try_activate_existing():
            return

        if os.geteuid() == 0:
            from FirewallMgr.gui import FirewallMgrWindow  # pylint: disable=import-outside-toplevel

            if self._window is not None and self._window.get_visible():
                self._window.present()
                return
            self._window = FirewallMgrWindow(
                manager=self.manager,
                on_status_changed=self._refresh_sync,
            )
            self._window.connect('destroy', self._on_window_closed)
            self._window.show_all()
            self._window.present()
            return

        # Launch firewallmgr as an external process so Polkit prompts for password
        gui_bin = (
            INSTALLED_GUI_BIN
            if os.path.isfile(INSTALLED_GUI_BIN)
            else (shutil.which('firewallmgr') or INSTALLED_GUI_BIN)
        )
        try:
            subprocess.Popen(  # pylint: disable=consider-using-with
                [gui_bin],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                stdin=subprocess.DEVNULL,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            self._show_error(str(exc))

    def _on_window_closed(self, _win):
        self._window = None
        self._refresh_sync()

    def _on_toggle_autostart(self, widget):
        desired = bool(widget.get_active())
        if desired == is_tray_autostart_enabled():
            return
        try:
            set_tray_autostart(desired)
        except OSError as exc:
            log_error('[Tray] Failed to update autostart setting: %s', exc)
            self._show_error(str(exc))
        if self.backend.uses_attached_menu:
            self.backend.set_menu(self._build_menu())

    def _on_quit(self, _widget):
        self._stop_event.set()
        Gtk.main_quit()

    def run(self):
        """Start the background status polling thread and GTK main loop."""
        log_info('[Tray] Starting FirewallMgr system tray (%s backend).', self.backend.name)
        poller = threading.Thread(target=self._poll_loop, daemon=True)
        poller.start()
        Gtk.main()
