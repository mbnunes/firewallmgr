"""Main GTK3 graphical user interface for FirewallMgr.

Follows GhostBSD's native desktop look and feel (compatible with MATE, XFCE,
Cinnamon, KDE Plasma, LXQt, and lightweight window managers):
- Persistent top status header with master firewall toggle and Panic Mode button.
- Four clear tabs:
  1. Status & Backend (active engine info, safe IPFW/PF/IPFILTER switcher,
     and engine-specific rc.conf profile/logging controls).
  2. Common Services — Simple Mode (one-click service presets with scope control).
  3. Rules Manager (Gtk.TreeView with Add, Edit, Delete, Reorder, Reload, and
     live kernel rule inspection).
  4. Logs & Active Connections (real-time blocked packet log viewer and active
     stateful connections table).
"""

import threading
import gi

gi.require_version('Gdk', '3.0')
gi.require_version('Gtk', '3.0')

# pylint: disable=wrong-import-position
from gi.repository import Gdk, GLib, Gtk, Pango

from FirewallMgr import __version__
from FirewallMgr.autostart import is_tray_autostart_enabled, set_tray_autostart
from FirewallMgr.dialogs import (
    BackendSwitchDialog,
    ConfigPreviewDialog,
    RuleEditorDialog,
    show_confirm_dialog,
    show_error_dialog,
    show_info_dialog,
)
from FirewallMgr.fw_api import (
    FirewallError,
    detect_ssh_session,
    get_manager,
    list_network_interfaces,
)
from FirewallMgr.i18n import _
from FirewallMgr.logger import log_error
from FirewallMgr.presets import SERVICE_PRESETS
from FirewallMgr.single_instance import SingleInstanceServer, try_activate_existing
from FirewallMgr import validate

_CSS_INSTALLED = False

_GUI_CSS = b"""
.fwm-header-box {
    padding: 10px 14px;
    border-bottom: 1px solid rgba(128, 128, 128, 0.28);
}
.fwm-status-active {
    color: #26a269;
    font-weight: bold;
}
.fwm-status-inactive {
    color: #77767b;
    font-weight: bold;
}
.fwm-status-panic {
    color: #e01b24;
    font-weight: bold;
}
.fwm-panic-btn {
    font-weight: bold;
    border: 1px solid #c01c28;
    color: #c01c28;
}
.fwm-panic-btn:checked {
    background-image: none;
    background-color: #e01b24;
    color: #ffffff;
    border-color: #a51d2d;
}
.fwm-panic-banner {
    background-color: #e01b24;
    color: #ffffff;
    padding: 8px 12px;
    border-radius: 4px;
    font-weight: bold;
}
.fwm-card {
    padding: 10px;
}
.fwm-dim {
    opacity: 0.72;
}
"""


def _ensure_css():
    global _CSS_INSTALLED  # pylint: disable=global-statement
    if _CSS_INSTALLED:
        return
    _CSS_INSTALLED = True
    try:
        screen = Gdk.Screen.get_default()
        if screen is None:
            return
        provider = Gtk.CssProvider()
        provider.load_from_data(_GUI_CSS)
        Gtk.StyleContext.add_provider_for_screen(
            screen, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )
    except Exception:  # pylint: disable=broad-exception-caught
        pass


def _resolve_icon(preferred, fallback):
    theme = Gtk.IconTheme.get_default()
    if theme is not None and theme.has_icon(preferred):
        return preferred
    return fallback


class FirewallMgrWindow(Gtk.Window):
    """Primary GTK3 application window for GhostBSD FirewallMgr."""

    MONITOR_INTERVAL_MS = 3000

    def __init__(self, manager=None, on_status_changed=None):
        super().__init__(title=_('GhostBSD Firewall Manager'))
        _ensure_css()
        self.manager = manager or get_manager()
        self.on_status_changed = on_status_changed

        self._status = None
        self._backends_info = []
        self._rules_cache = []
        self._preset_switches = {}
        self._suppress_signals = False
        self._monitor_timer_id = None
        self._busy = False
        self._instance_server = None

        self.set_default_size(940, 660)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.set_icon_name(_resolve_icon('firewallmgr', 'security-high'))

        root = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self.add(root)

        root.pack_start(self._build_top_header(), False, False, 0)

        # Panic warning banner (hidden unless panic mode is active)
        self.panic_banner = Gtk.Label(
            label=_(
                'PANIC MODE ACTIVE — All inbound and outbound external traffic is blocked! '
                'Click "Deactivate Panic Mode" to restore normal connectivity.'
            )
        )
        self.panic_banner.get_style_context().add_class('fwm-panic-banner')
        self.panic_banner.set_line_wrap(True)
        self.panic_banner.set_no_show_all(True)
        root.pack_start(self.panic_banner, False, False, 4)

        # Main notebook
        self.notebook = Gtk.Notebook()
        self.notebook.set_border_width(8)
        self.notebook.connect('switch-page', self._on_tab_switched)
        root.pack_start(self.notebook, True, True, 0)

        self.notebook.append_page(
            self._build_status_tab(),
            self._tab_label('security-high', _('Status')),
        )
        self.notebook.append_page(
            self._build_services_tab(),
            self._tab_label('preferences-system-network', _('Common Services')),
        )
        self.notebook.append_page(
            self._build_rules_tab(),
            self._tab_label('view-list-symbolic', _('Rules Manager')),
        )
        self.notebook.append_page(
            self._build_monitor_tab(),
            self._tab_label('utilities-system-monitor', _('Logs & Connections')),
        )

        # Bottom status bar
        status_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        status_bar.set_border_width(6)
        self.spinner = Gtk.Spinner()
        self.footer_label = Gtk.Label(label=_('Ready'))
        self.footer_label.set_xalign(0.0)
        ver_label = Gtk.Label(label=f'FirewallMgr {__version__}')
        ver_label.get_style_context().add_class('fwm-dim')
        status_bar.pack_start(self.spinner, False, False, 4)
        status_bar.pack_start(self.footer_label, True, True, 0)
        status_bar.pack_end(ver_label, False, False, 6)
        root.pack_end(status_bar, False, False, 0)

        self.connect('destroy', self._on_destroy)
        self._start_single_instance_server()
        self.refresh_all()

    def _start_single_instance_server(self):
        try:
            self._instance_server = SingleInstanceServer(
                on_activate=lambda: GLib.idle_add(self._bring_to_front)
            )
            self._instance_server.start()
        except OSError as exc:
            log_error('Could not start single-instance listener: %s', exc)
            self._instance_server = None

    def _bring_to_front(self):
        """Restore and focus the already-open window across MATE/XFCE/KDE/WMs."""
        self.deiconify()
        self.show()
        self.set_keep_above(True)
        self.present_with_time(Gdk.CURRENT_TIME)
        self.set_keep_above(False)
        return False

    @staticmethod
    def _tab_label(icon_name, text):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        img = Gtk.Image.new_from_icon_name(icon_name, Gtk.IconSize.MENU)
        lbl = Gtk.Label(label=text)
        box.pack_start(img, False, False, 0)
        box.pack_start(lbl, False, False, 0)
        box.show_all()
        return box

    # -------------------------------------------------------------------------
    # Top Status Header
    # -------------------------------------------------------------------------

    def _build_top_header(self):
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        box.get_style_context().add_class('fwm-header-box')

        self.header_icon = Gtk.Image.new_from_icon_name(
            _resolve_icon('firewallmgr', 'security-high'),
            Gtk.IconSize.DIALOG,
        )
        box.pack_start(self.header_icon, False, False, 0)

        title_col = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self.header_title = Gtk.Label()
        self.header_title.set_xalign(0.0)
        self.header_subtitle = Gtk.Label()
        self.header_subtitle.set_xalign(0.0)
        self.header_subtitle.get_style_context().add_class('fwm-dim')
        title_col.pack_start(self.header_title, False, False, 0)
        title_col.pack_start(self.header_subtitle, False, False, 0)
        box.pack_start(title_col, True, True, 0)

        # Firewall master toggle
        switch_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        switch_lbl = Gtk.Label(label=_('Firewall:'))
        self.master_switch = Gtk.Switch()
        self.master_switch.set_valign(Gtk.Align.CENTER)
        self.master_switch.connect('state-set', self._on_master_switch_toggled)
        switch_box.pack_start(switch_lbl, False, False, 0)
        switch_box.pack_start(self.master_switch, False, False, 0)
        box.pack_start(switch_box, False, False, 8)

        # Panic button
        self.panic_btn = Gtk.ToggleButton(label=_('Panic Mode'))
        self.panic_btn.set_tooltip_text(
            _('Emergency kill-switch: immediately block all inbound and outbound traffic')
        )
        self.panic_btn.get_style_context().add_class('fwm-panic-btn')
        self.panic_btn.set_valign(Gtk.Align.CENTER)
        self.panic_btn.connect('toggled', self._on_panic_toggled)
        box.pack_end(self.panic_btn, False, False, 0)

        return box

    # -------------------------------------------------------------------------
    # Tab 1: Status (Auto-Detected Engine & Engine Settings)
    # -------------------------------------------------------------------------

    def _build_status_tab(self):
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        vbox.set_border_width(12)
        scroll.add(vbox)

        # --- Overview frame ---
        overview_frame = Gtk.Frame(label=_(' Active Firewall Summary '))
        overview_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        overview_box.set_border_width(10)
        overview_frame.add(overview_box)

        grid = Gtk.Grid(column_spacing=20, row_spacing=6)
        overview_box.pack_start(grid, False, False, 0)

        self.summary_labels = {}
        fields = (
            ('backend', _('Detected Engine:')),
            ('running', _('Service Status:')),
            ('kernel', _('Kernel Module:')),
            ('rc_conf', _('Start at Boot (rc.conf):')),
            ('profile', _('Profile / Ruleset:')),
            ('counts', _('Rules / Active States:')),
            ('config_path', _('Configuration Path:')),
        )
        for idx, (key, title) in enumerate(fields):
            row_idx = idx // 2
            col_offset = (idx % 2) * 2
            k_lbl = Gtk.Label()
            k_lbl.set_markup(f'<b>{title}</b>')
            k_lbl.set_halign(Gtk.Align.END)
            v_lbl = Gtk.Label(label='—')
            v_lbl.set_halign(Gtk.Align.START)
            v_lbl.set_selectable(True)
            grid.attach(k_lbl, col_offset, row_idx, 1, 1)
            grid.attach(v_lbl, col_offset + 1, row_idx, 1, 1)
            self.summary_labels[key] = v_lbl

        action_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        reload_btn = Gtk.Button(label=_('Reload Rules'))
        reload_btn.connect('clicked', lambda _w: self._run_async(
            _('Reloading firewall rules...'), self.manager.reload_firewall
        ))
        validate_btn = Gtk.Button(label=_('Validate Configuration'))
        validate_btn.connect('clicked', self._on_validate_config_clicked)
        preview_btn = Gtk.Button(label=_('Inspect Config File...'))
        preview_btn.connect('clicked', self._on_preview_config_clicked)
        switch_adv_btn = Gtk.Button(label=_('Switch Engine...'))
        switch_adv_btn.set_tooltip_text(
            _('Advanced: migrate to another firewall engine (IPFW, PF, or IPFILTER)')
        )
        switch_adv_btn.connect('clicked', self._on_switch_backend_clicked)
        refresh_btn = Gtk.Button(label=_('Refresh'))
        refresh_btn.connect('clicked', lambda _w: self.refresh_all())
        action_bar.pack_start(reload_btn, False, False, 0)
        action_bar.pack_start(validate_btn, False, False, 0)
        action_bar.pack_start(preview_btn, False, False, 0)
        action_bar.pack_end(refresh_btn, False, False, 0)
        action_bar.pack_end(switch_adv_btn, False, False, 0)
        overview_box.pack_start(action_bar, False, False, 4)

        vbox.pack_start(overview_frame, False, False, 0)

        # --- Engine-Specific Settings Stack ---
        settings_frame = Gtk.Frame(label=_(' Engine-Specific Settings (/etc/rc.conf) '))
        self.engine_stack = Gtk.Stack()
        self.engine_stack.set_border_width(10)
        settings_frame.add(self.engine_stack)

        self.engine_stack.add_named(self._build_ipfw_settings_panel(), 'ipfw')
        self.engine_stack.add_named(self._build_pf_settings_panel(), 'pf')
        self.engine_stack.add_named(self._build_ipf_settings_panel(), 'ipfilter')

        vbox.pack_start(settings_frame, False, False, 0)

        # --- Desktop & System Tray Preferences ---
        tray_frame = Gtk.Frame(label=_(' System Tray & Startup '))
        tray_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        tray_box.set_border_width(10)
        tray_frame.add(tray_box)

        tray_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
        tray_lbl = Gtk.Label(label=_('Start system tray icon automatically on login'))
        tray_lbl.set_xalign(0.0)
        self.tray_autostart_switch = Gtk.Switch()
        self.tray_autostart_switch.set_valign(Gtk.Align.CENTER)
        self.tray_autostart_switch.connect('state-set', self._on_tray_autostart_toggled)
        tray_row.pack_start(tray_lbl, True, True, 0)
        tray_row.pack_end(self.tray_autostart_switch, False, False, 0)
        tray_box.pack_start(tray_row, False, False, 0)

        tray_note = Gtk.Label(
            label=_(
                'When disabled, the system firewall continues running normally in the '
                'background; only the tray icon will not appear when you log in.'
            )
        )
        tray_note.set_xalign(0.0)
        tray_note.set_line_wrap(True)
        tray_note.get_style_context().add_class('fwm-dim')
        tray_box.pack_start(tray_note, False, False, 0)

        vbox.pack_start(tray_frame, False, False, 0)
        return scroll

    def _build_ipfw_settings_panel(self):
        grid = Gtk.Grid(column_spacing=12, row_spacing=8)

        lbl_type = Gtk.Label(label=_('IPFW Profile (firewall_type):'))
        lbl_type.set_halign(Gtk.Align.END)
        self.ipfw_type_combo = Gtk.ComboBoxText()
        for t_id, t_desc in (
            ('workstation', _('workstation — Stateful desktop protection (GhostBSD default)')),
            ('open', _('open — Allow all traffic')),
            ('client', _('client — Protect this machine on a LAN')),
            ('simple', _('simple — Protect a whole network')),
            ('closed', _('closed — Block all IP traffic except loopback')),
        ):
            self.ipfw_type_combo.append(t_id, t_desc)
        self.ipfw_type_combo.set_hexpand(True)
        grid.attach(lbl_type, 0, 0, 1, 1)
        grid.attach(self.ipfw_type_combo, 1, 0, 1, 1)

        lbl_my = Gtk.Label(label=_('Published Services (firewall_myservices):'))
        lbl_my.set_halign(Gtk.Align.END)
        self.ipfw_myservices_entry = Gtk.Entry()
        self.ipfw_myservices_entry.set_placeholder_text('22/tcp 80/tcp 443/tcp')
        grid.attach(lbl_my, 0, 1, 1, 1)
        grid.attach(self.ipfw_myservices_entry, 1, 1, 1, 1)

        lbl_allow = Gtk.Label(label=_('Allowed Sources (firewall_allowservices):'))
        lbl_allow.set_halign(Gtk.Align.END)
        self.ipfw_allowservices_entry = Gtk.Entry()
        self.ipfw_allowservices_entry.set_placeholder_text('any or 192.168.1.0/24')
        grid.attach(lbl_allow, 0, 2, 1, 1)
        grid.attach(self.ipfw_allowservices_entry, 1, 2, 1, 1)

        lbl_trusted = Gtk.Label(label=_('Trusted Hosts (firewall_trusted):'))
        lbl_trusted.set_halign(Gtk.Align.END)
        self.ipfw_trusted_entry = Gtk.Entry()
        self.ipfw_trusted_entry.set_placeholder_text(_('Optional space-separated IPs/CIDRs'))
        grid.attach(lbl_trusted, 0, 3, 1, 1)
        grid.attach(self.ipfw_trusted_entry, 1, 3, 1, 1)

        checks_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        self.ipfw_logging_check = Gtk.CheckButton(label=_('Enable IPFW logging (firewall_logging)'))
        self.ipfw_logdeny_check = Gtk.CheckButton(label=_('Log denied packets (firewall_logdeny)'))
        checks_box.pack_start(self.ipfw_logging_check, False, False, 0)
        checks_box.pack_start(self.ipfw_logdeny_check, False, False, 0)
        grid.attach(checks_box, 1, 4, 1, 1)

        save_btn = Gtk.Button(label=_('Apply IPFW Settings'))
        save_btn.get_style_context().add_class('suggested-action')
        save_btn.set_halign(Gtk.Align.END)
        save_btn.connect('clicked', self._on_save_ipfw_settings)
        grid.attach(save_btn, 1, 5, 1, 1)
        return grid

    def _build_pf_settings_panel(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.pf_log_check = Gtk.CheckButton(
            label=_('Enable PF packet logging daemon (pflog_enable="YES")')
        )
        box.pack_start(self.pf_log_check, False, False, 0)

        note = Gtk.Label(
            label=_(
                'PF rules are stored in /etc/pf.conf inside a FirewallMgr managed block. '
                'Every change is validated with "pfctl -nf" before being applied.'
            )
        )
        note.set_xalign(0.0)
        note.set_line_wrap(True)
        note.get_style_context().add_class('fwm-dim')
        box.pack_start(note, False, False, 0)

        save_btn = Gtk.Button(label=_('Apply PF Settings'))
        save_btn.get_style_context().add_class('suggested-action')
        save_btn.set_halign(Gtk.Align.END)
        save_btn.connect('clicked', self._on_save_pf_settings)
        box.pack_start(save_btn, False, False, 0)
        return box

    def _build_ipf_settings_panel(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        self.ipf_mon_check = Gtk.CheckButton(
            label=_('Enable IPFILTER log monitor daemon (ipmon_enable="YES")')
        )
        box.pack_start(self.ipf_mon_check, False, False, 0)

        note = Gtk.Label(
            label=_(
                'IPFILTER rules are stored in /etc/ipf.rules and reloaded atomically '
                'via "ipf -Fa -f /etc/ipf.rules" after syntax verification.'
            )
        )
        note.set_xalign(0.0)
        note.set_line_wrap(True)
        note.get_style_context().add_class('fwm-dim')
        box.pack_start(note, False, False, 0)

        save_btn = Gtk.Button(label=_('Apply IPFILTER Settings'))
        save_btn.get_style_context().add_class('suggested-action')
        save_btn.set_halign(Gtk.Align.END)
        save_btn.connect('clicked', self._on_save_ipf_settings)
        box.pack_start(save_btn, False, False, 0)
        return box

    # -------------------------------------------------------------------------
    # Tab 2: Common Services Wizard (Simple Mode)
    # -------------------------------------------------------------------------

    def _build_services_tab(self):
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        vbox.set_border_width(12)

        top_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        self.service_search = Gtk.SearchEntry()
        self.service_search.set_placeholder_text(_('Filter services (e.g. SSH, Samba, VNC)...'))
        self.service_search.connect('search-changed', self._filter_services)
        top_bar.pack_start(self.service_search, True, True, 0)

        scope_lbl = Gtk.Label(label=_('Allow from:'))
        self.preset_scope_combo = Gtk.ComboBoxText.new_with_entry()
        for scope_opt in ('any', '192.168.0.0/16', '192.168.1.0/24', '10.0.0.0/8', '172.16.0.0/12'):
            self.preset_scope_combo.append_text(scope_opt)
        self.preset_scope_entry = self.preset_scope_combo.get_child()
        self.preset_scope_entry.set_text('any')
        self.preset_scope_combo.set_tooltip_text(
            _('Source IP/CIDR applied when enabling a service preset')
        )
        top_bar.pack_start(scope_lbl, False, False, 0)
        top_bar.pack_start(self.preset_scope_combo, False, False, 0)
        vbox.pack_start(top_bar, False, False, 0)

        info_lbl = Gtk.Label(
            label=_(
                'Toggle common services with one click. Rules are translated automatically '
                'to the syntax of the active firewall engine (IPFW, PF, or IPFILTER).'
            )
        )
        info_lbl.set_xalign(0.0)
        info_lbl.set_line_wrap(True)
        info_lbl.get_style_context().add_class('fwm-dim')
        vbox.pack_start(info_lbl, False, False, 0)

        self.services_listbox = Gtk.ListBox()
        self.services_listbox.set_selection_mode(Gtk.SelectionMode.NONE)
        self.services_listbox.set_filter_func(self._service_row_filter)

        for preset in SERVICE_PRESETS:
            row = Gtk.ListBoxRow()
            row.preset = preset
            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=12)
            hbox.set_border_width(8)

            icon = Gtk.Image.new_from_icon_name(preset.icon_name, Gtk.IconSize.LARGE_TOOLBAR)
            hbox.pack_start(icon, False, False, 0)

            text_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            title_lbl = Gtk.Label()
            title_lbl.set_xalign(0.0)
            title_lbl.set_markup(
                f'<b>{GLib.markup_escape_text(preset.name)}</b>  '
                f'<span size="small" alpha="65%">[{GLib.markup_escape_text(preset.category)}]  '
                f'<tt>{GLib.markup_escape_text(preset.ports_summary)}</tt></span>'
            )
            desc_lbl = Gtk.Label(label=preset.description)
            desc_lbl.set_xalign(0.0)
            desc_lbl.set_line_wrap(True)
            desc_lbl.get_style_context().add_class('fwm-dim')
            text_box.pack_start(title_lbl, False, False, 0)
            text_box.pack_start(desc_lbl, False, False, 0)
            if preset.warning:
                warn_lbl = Gtk.Label()
                warn_lbl.set_xalign(0.0)
                warn_lbl.set_markup(
                    f'<span size="small" foreground="#c64600">'
                    f'{GLib.markup_escape_text(preset.warning)}</span>'
                )
                text_box.pack_start(warn_lbl, False, False, 0)
            hbox.pack_start(text_box, True, True, 0)

            sw = Gtk.Switch()
            sw.set_valign(Gtk.Align.CENTER)
            sw.connect('state-set', self._on_preset_switch_toggled, preset.preset_id)
            self._preset_switches[preset.preset_id] = sw
            hbox.pack_end(sw, False, False, 4)

            row.add(hbox)
            self.services_listbox.add(row)

        scroll = Gtk.ScrolledWindow()
        scroll.set_shadow_type(Gtk.ShadowType.IN)
        scroll.set_vexpand(True)
        scroll.add(self.services_listbox)
        vbox.pack_start(scroll, True, True, 0)
        return vbox

    def _filter_services(self, _entry):
        self.services_listbox.invalidate_filter()

    def _service_row_filter(self, row):
        query = self.service_search.get_text().strip().lower()
        if not query:
            return True
        preset = getattr(row, 'preset', None)
        if preset is None:
            return True
        haystack = f'{preset.name} {preset.description} {preset.category} {preset.ports_summary}'.lower()
        return query in haystack

    # -------------------------------------------------------------------------
    # Tab 3: Rules Manager
    # -------------------------------------------------------------------------

    def _build_rules_tab(self):
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        vbox.set_border_width(12)

        toolbar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)

        add_btn = Gtk.Button(label=_('Add'))
        add_btn.get_style_context().add_class('suggested-action')
        add_btn.connect('clicked', self._on_add_rule)
        self.edit_rule_btn = Gtk.Button(label=_('Edit'))
        self.edit_rule_btn.connect('clicked', self._on_edit_rule)
        self.delete_rule_btn = Gtk.Button(label=_('Remove'))
        self.delete_rule_btn.connect('clicked', self._on_delete_rule)
        self.up_rule_btn = Gtk.Button(label=_('Up'))
        self.up_rule_btn.connect('clicked', lambda _w: self._on_move_rule(-1))
        self.down_rule_btn = Gtk.Button(label=_('Down'))
        self.down_rule_btn.connect('clicked', lambda _w: self._on_move_rule(+1))

        for btn in (
            add_btn, self.edit_rule_btn, self.delete_rule_btn,
            self.up_rule_btn, self.down_rule_btn,
        ):
            toolbar.pack_start(btn, False, False, 0)

        self.show_live_check = Gtk.CheckButton(label=_('Show live kernel rules'))
        self.show_live_check.connect('toggled', lambda _w: self._refresh_rules())
        toolbar.pack_end(self.show_live_check, False, False, 4)

        self.rules_filter_entry = Gtk.SearchEntry()
        self.rules_filter_entry.set_placeholder_text(_('Filter rules...'))
        self.rules_filter_entry.set_width_chars(20)
        self.rules_filter_entry.connect('search-changed', lambda _w: self.rules_filter.refilter())
        toolbar.pack_end(self.rules_filter_entry, False, False, 4)

        vbox.pack_start(toolbar, False, False, 0)

        # Columns:
        # 0:rule_id 1:order 2:enabled 3:action_text 4:action_color 5:direction
        # 6:protocol 7:port 8:source 9:destination 10:interface 11:log
        # 12:comment 13:is_system
        self.rules_store = Gtk.ListStore(
            str, str, bool, str, str, str, str, str, str, str, str, str, str, bool
        )
        self.rules_filter = self.rules_store.filter_new()
        self.rules_filter.set_visible_func(self._rules_filter_func)

        self.rules_tree = Gtk.TreeView(model=self.rules_filter)
        self.rules_tree.set_headers_visible(True)
        self.rules_tree.set_rules_hint(True)
        self.rules_tree.connect('row-activated', lambda *_a: self._on_edit_rule(None))
        self.rules_tree.connect('key-press-event', self._on_rules_key_press)
        self.rules_tree.get_selection().connect('changed', self._update_rule_buttons)

        # # column
        self._append_text_col(self.rules_tree, '#', 1, min_width=45)

        # Active toggle column
        toggle_rend = Gtk.CellRendererToggle()
        toggle_rend.connect('toggled', self._on_rule_enabled_toggled)
        col_en = Gtk.TreeViewColumn(_('On'), toggle_rend, active=2)
        col_en.set_min_width(40)
        self.rules_tree.append_column(col_en)

        # Action column (color coded)
        act_rend = Gtk.CellRendererText()
        act_rend.set_property('weight', Pango.Weight.BOLD)
        col_act = Gtk.TreeViewColumn(_('Action'), act_rend, text=3, foreground=4)
        col_act.set_min_width(80)
        col_act.set_resizable(True)
        self.rules_tree.append_column(col_act)

        for title, idx, min_w in (
            (_('Direction'), 5, 65),
            (_('Protocol'), 6, 70),
            (_('Port / Service'), 7, 100),
            (_('Source'), 8, 115),
            (_('Destination'), 9, 115),
            (_('Interface'), 10, 75),
            (_('Log'), 11, 45),
            (_('Comment / Rule'), 12, 180),
        ):
            self._append_text_col(self.rules_tree, title, idx, min_width=min_w)

        scroll = Gtk.ScrolledWindow()
        scroll.set_shadow_type(Gtk.ShadowType.IN)
        scroll.set_vexpand(True)
        scroll.add(self.rules_tree)
        vbox.pack_start(scroll, True, True, 0)

        self._update_rule_buttons()
        return vbox

    @staticmethod
    def _append_text_col(tree, title, col_idx, min_width=70):
        rend = Gtk.CellRendererText()
        rend.set_property('ellipsize', Pango.EllipsizeMode.END)
        col = Gtk.TreeViewColumn(title, rend, text=col_idx)
        col.set_min_width(min_width)
        col.set_resizable(True)
        tree.append_column(col)

    def _rules_filter_func(self, model, tree_iter, _data):
        query = self.rules_filter_entry.get_text().strip().lower()
        if not query:
            return True
        fields = [str(model[tree_iter][i]).lower() for i in (3, 5, 6, 7, 8, 9, 10, 12)]
        return any(query in f for f in fields)

    def _selected_rule_info(self):
        sel = self.rules_tree.get_selection()
        model, tree_iter = sel.get_selected()
        if tree_iter is None:
            return None, True
        return model[tree_iter][0], bool(model[tree_iter][13])

    def _update_rule_buttons(self, *_args):
        rule_id, is_system = self._selected_rule_info()
        editable = rule_id is not None and not is_system
        self.edit_rule_btn.set_sensitive(editable)
        self.delete_rule_btn.set_sensitive(editable)
        self.up_rule_btn.set_sensitive(editable)
        self.down_rule_btn.set_sensitive(editable)

    def _on_rules_key_press(self, _widget, event):
        if event.keyval == Gdk.KEY_Delete and self.delete_rule_btn.get_sensitive():
            self._on_delete_rule(None)
            return True
        return False

    # -------------------------------------------------------------------------
    # Tab 4: Logs & Active Connections
    # -------------------------------------------------------------------------

    def _build_monitor_tab(self):
        inner = Gtk.Notebook()
        inner.set_border_width(8)

        # Sub-tab 1: Blocked / Logged packets
        logs_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        logs_box.set_border_width(8)

        logs_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.logs_auto_check = Gtk.CheckButton(label=_('Live auto-refresh (3s)'))
        self.logs_auto_check.set_active(True)
        logs_refresh_btn = Gtk.Button(label=_('Refresh Now'))
        logs_refresh_btn.connect('clicked', lambda _w: self._refresh_monitor_data())
        self.logs_filter_entry = Gtk.SearchEntry()
        self.logs_filter_entry.set_placeholder_text(_('Filter logs (IP, port, action)...'))
        self.logs_filter_entry.connect('search-changed', lambda _w: self.logs_filter.refilter())
        logs_bar.pack_start(self.logs_auto_check, False, False, 0)
        logs_bar.pack_start(logs_refresh_btn, False, False, 0)
        logs_bar.pack_end(self.logs_filter_entry, True, True, 0)
        logs_box.pack_start(logs_bar, False, False, 0)

        # 0:time 1:action 2:color 3:dir 4:proto 5:iface 6:src 7:dst 8:rule 9:raw
        self.logs_store = Gtk.ListStore(str, str, str, str, str, str, str, str, str, str)
        self.logs_filter = self.logs_store.filter_new()
        self.logs_filter.set_visible_func(self._logs_filter_func)
        logs_tree = Gtk.TreeView(model=self.logs_filter)
        logs_tree.set_headers_visible(True)

        self._append_text_col(logs_tree, _('Timestamp'), 0, min_width=125)
        log_act_rend = Gtk.CellRendererText()
        log_act_rend.set_property('weight', Pango.Weight.BOLD)
        col_la = Gtk.TreeViewColumn(_('Action'), log_act_rend, text=1, foreground=2)
        col_la.set_min_width(70)
        logs_tree.append_column(col_la)
        for title, idx, min_w in (
            (_('Dir'), 3, 45),
            (_('Proto'), 4, 60),
            (_('Interface'), 5, 75),
            (_('Source'), 6, 145),
            (_('Destination'), 7, 145),
            (_('Rule'), 8, 55),
            (_('Raw Log'), 9, 200),
        ):
            self._append_text_col(logs_tree, title, idx, min_width=min_w)

        logs_scroll = Gtk.ScrolledWindow()
        logs_scroll.set_shadow_type(Gtk.ShadowType.IN)
        logs_scroll.set_vexpand(True)
        logs_scroll.add(logs_tree)
        logs_box.pack_start(logs_scroll, True, True, 0)
        inner.append_page(logs_box, Gtk.Label(label=_('Blocked Packets Log')))

        # Sub-tab 2: Active Connections / States
        states_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        states_box.set_border_width(8)

        states_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        states_refresh_btn = Gtk.Button(label=_('Refresh States'))
        states_refresh_btn.connect('clicked', lambda _w: self._refresh_monitor_data())
        self.states_count_lbl = Gtk.Label(label=_('0 active connections'))
        self.states_filter_entry = Gtk.SearchEntry()
        self.states_filter_entry.set_placeholder_text(_('Filter connections (IP, port, state)...'))
        self.states_filter_entry.connect('search-changed', lambda _w: self.states_filter.refilter())
        states_bar.pack_start(states_refresh_btn, False, False, 0)
        states_bar.pack_start(self.states_count_lbl, False, False, 8)
        states_bar.pack_end(self.states_filter_entry, True, True, 0)
        states_box.pack_start(states_bar, False, False, 0)

        # 0:proto 1:dir 2:iface 3:src 4:dst 5:state 6:packets 7:bytes
        self.states_store = Gtk.ListStore(str, str, str, str, str, str, str, str)
        self.states_filter = self.states_store.filter_new()
        self.states_filter.set_visible_func(self._states_filter_func)
        states_tree = Gtk.TreeView(model=self.states_filter)
        states_tree.set_headers_visible(True)

        for title, idx, min_w in (
            (_('Protocol'), 0, 70),
            (_('Dir'), 1, 55),
            (_('Interface'), 2, 80),
            (_('Source'), 3, 175),
            (_('Destination'), 4, 175),
            (_('State / TTL'), 5, 160),
            (_('Packets'), 6, 75),
            (_('Bytes'), 7, 85),
        ):
            self._append_text_col(states_tree, title, idx, min_width=min_w)

        states_scroll = Gtk.ScrolledWindow()
        states_scroll.set_shadow_type(Gtk.ShadowType.IN)
        states_scroll.set_vexpand(True)
        states_scroll.add(states_tree)
        states_box.pack_start(states_scroll, True, True, 0)
        inner.append_page(states_box, Gtk.Label(label=_('Active Connections / States')))

        return inner

    def _logs_filter_func(self, model, tree_iter, _data):
        query = self.logs_filter_entry.get_text().strip().lower()
        if not query:
            return True
        return any(query in str(model[tree_iter][i]).lower() for i in range(10))

    def _states_filter_func(self, model, tree_iter, _data):
        query = self.states_filter_entry.get_text().strip().lower()
        if not query:
            return True
        return any(query in str(model[tree_iter][i]).lower() for i in range(8))

    # -------------------------------------------------------------------------
    # Data Refresh & Async Execution
    # -------------------------------------------------------------------------

    def _set_busy(self, busy, message=None):
        self._busy = busy
        if busy:
            self.spinner.start()
        else:
            self.spinner.stop()
        if message:
            self.footer_label.set_text(message)

    def _run_async(self, busy_msg, func, on_done=None):
        self._set_busy(True, busy_msg)

        def _worker():
            try:
                result = func()
                GLib.idle_add(self._on_async_success, result, on_done)
            except Exception as exc:  # pylint: disable=broad-exception-caught
                log_error('Firewall operation failed: %s', exc)
                GLib.idle_add(self._on_async_error, str(exc))

        threading.Thread(target=_worker, daemon=True).start()

    def _on_async_success(self, result, on_done):
        self._set_busy(False, _('Operation completed successfully.'))
        if on_done is not None:
            on_done(result)
        self.refresh_all()
        if self.on_status_changed is not None:
            self.on_status_changed()
        return False

    def _on_async_error(self, err_msg):
        self._set_busy(False, _('Operation failed.'))
        show_error_dialog(self, _('Firewall Operation Failed'), err_msg)
        self.refresh_all()
        return False

    def refresh_all(self):
        """Refresh status, backends, engine settings, presets, and rules."""
        def _load():
            status = self.manager.get_status()
            backends = self.manager.list_backends()
            drv = self.manager.get_backend(status.backend)
            rc_settings = drv.get_rc_settings() if hasattr(drv, 'get_rc_settings') else {}
            include_live = self.show_live_check.get_active()
            rules = self.manager.list_rules(include_live=include_live, backend_name=status.backend)
            preset_states = {
                p.preset_id: self.manager.is_preset_enabled(p.preset_id, backend_name=status.backend)
                for p in SERVICE_PRESETS
            }
            tray_autostart = is_tray_autostart_enabled()
            return status, backends, rc_settings, rules, preset_states, tray_autostart

        def _apply(payload):
            status, backends, rc_settings, rules, preset_states, tray_autostart = payload
            self._apply_ui_state(
                status, backends, rc_settings, rules, preset_states, tray_autostart
            )
            return False

        def _worker():
            try:
                data = _load()
                GLib.idle_add(_apply, data)
            except Exception as exc:  # pylint: disable=broad-exception-caught
                log_error('Failed to refresh FirewallMgr state: %s', exc)
                GLib.idle_add(self._set_busy, False, f'Error: {exc}')

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_ui_state(
        self, status, backends, rc_settings, rules, preset_states, tray_autostart=None
    ):
        self._suppress_signals = True
        try:
            self._status = status
            self._backends_info = backends
            self._rules_cache = rules

            # Header icon & labels
            if status.panic_active:
                icon = _resolve_icon('firewallmgr-panic', 'dialog-error')
                state_html = f'<span foreground="#e01b24"><b>{_("PANIC MODE")}</b></span>'
                self.panic_banner.show()
            elif status.running:
                icon = _resolve_icon('firewallmgr-active', 'security-high')
                state_html = f'<span foreground="#26a269"><b>{_("Active")}</b></span>'
                self.panic_banner.hide()
            else:
                icon = _resolve_icon('firewallmgr-inactive', 'security-low')
                state_html = f'<span foreground="#77767b"><b>{_("Inactive")}</b></span>'
                self.panic_banner.hide()

            self.header_icon.set_from_icon_name(icon, Gtk.IconSize.DIALOG)
            self.header_title.set_markup(
                f'<span size="large"><b>{GLib.markup_escape_text(status.display_name)}</b></span>'
                f'  —  {state_html}'
            )
            profile_str = status.profile or 'default'
            self.header_subtitle.set_text(
                _('Profile: %s  |  Rules: %d  |  Active States: %d') % (
                    profile_str, status.rule_count, status.state_count
                )
            )

            self.master_switch.set_active(status.running)
            self.master_switch.set_state(status.running)
            self.panic_btn.set_active(status.panic_active)
            self.panic_btn.set_label(
                _('Deactivate Panic Mode') if status.panic_active else _('Panic Mode')
            )

            # Summary labels
            self.summary_labels['backend'].set_text(status.display_name)
            self.summary_labels['running'].set_text(
                _('Running') if status.running else _('Stopped')
            )
            self.summary_labels['kernel'].set_text(
                _('Loaded') if status.kernel_loaded else _('Not loaded')
            )
            self.summary_labels['rc_conf'].set_text(
                _('Enabled (YES)') if status.enabled_rc else _('Disabled (NO)')
            )
            self.summary_labels['profile'].set_text(profile_str)
            self.summary_labels['counts'].set_text(
                f'{status.rule_count} / {status.state_count}'
            )
            self.summary_labels['config_path'].set_text(status.config_path or '—')

            # Engine-specific rc.conf settings panel
            self.engine_stack.set_visible_child_name(status.backend)
            if status.backend == 'ipfw':
                self.ipfw_type_combo.set_active_id(rc_settings.get('firewall_type', 'workstation'))
                self.ipfw_myservices_entry.set_text(rc_settings.get('firewall_myservices', ''))
                self.ipfw_allowservices_entry.set_text(
                    rc_settings.get('firewall_allowservices', 'any')
                )
                self.ipfw_trusted_entry.set_text(rc_settings.get('firewall_trusted', ''))
                self.ipfw_logging_check.set_active(bool(rc_settings.get('firewall_logging')))
                self.ipfw_logdeny_check.set_active(bool(rc_settings.get('firewall_logdeny')))
            elif status.backend == 'pf':
                self.pf_log_check.set_active(bool(rc_settings.get('pflog_enable')))
            elif status.backend == 'ipfilter':
                self.ipf_mon_check.set_active(bool(rc_settings.get('ipmon_enable')))

            # System tray autostart switch
            if tray_autostart is not None:
                self.tray_autostart_switch.set_active(tray_autostart)
                self.tray_autostart_switch.set_state(tray_autostart)

            # Preset switches
            for pid, is_on in preset_states.items():
                sw = self._preset_switches.get(pid)
                if sw is not None:
                    sw.set_active(is_on)
                    sw.set_state(is_on)

            # Rules table
            self._populate_rules_store(rules)
        finally:
            self._suppress_signals = False

    def _populate_rules_store(self, rules):
        self.rules_store.clear()
        managed_idx = 0
        for rule in rules:
            if rule.is_system:
                order_txt = f'sys:{rule.rule_number or ""}'
            else:
                managed_idx += 1
                order_txt = str(managed_idx)

            if rule.action == 'allow':
                act_txt, act_col = _('ALLOW'), '#26a269'
            elif rule.action == 'reject':
                act_txt, act_col = _('REJECT'), '#c64600'
            else:
                act_txt, act_col = _('DENY'), '#e01b24'

            if rule.is_system:
                act_col = '#77767b'

            self.rules_store.append([
                rule.rule_id,
                order_txt,
                bool(rule.enabled),
                act_txt,
                act_col,
                rule.direction.upper(),
                rule.protocol.upper(),
                rule.port or _('any'),
                rule.source,
                rule.destination,
                rule.interface,
                _('Yes') if rule.log else _('No'),
                rule.comment or rule.raw_line,
                bool(rule.is_system),
            ])
        self._update_rule_buttons()

    def _refresh_rules(self):
        if self._status is None:
            return
        include_live = self.show_live_check.get_active()
        bname = self._status.backend

        def _worker():
            rules = self.manager.list_rules(include_live=include_live, backend_name=bname)
            GLib.idle_add(self._apply_rules_only, rules)

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_rules_only(self, rules):
        self._rules_cache = rules
        self._populate_rules_store(rules)
        return False

    # -------------------------------------------------------------------------
    # Monitoring Auto-Refresh (Tab 4)
    # -------------------------------------------------------------------------

    def _on_tab_switched(self, _notebook, _page, page_num):
        if page_num == 3:
            self._refresh_monitor_data()
            if self._monitor_timer_id is None:
                self._monitor_timer_id = GLib.timeout_add(
                    self.MONITOR_INTERVAL_MS, self._on_monitor_tick
                )
        elif self._monitor_timer_id is not None:
            GLib.source_remove(self._monitor_timer_id)
            self._monitor_timer_id = None

    def _on_monitor_tick(self):
        if self.notebook.get_current_page() != 3:
            self._monitor_timer_id = None
            return False
        if self.logs_auto_check.get_active():
            self._refresh_monitor_data()
        return True

    def _refresh_monitor_data(self):
        bname = self._status.backend if self._status else None

        def _worker():
            try:
                logs = self.manager.read_logs(limit=200, backend_name=bname)
                states = self.manager.list_states(limit=300, backend_name=bname)
                GLib.idle_add(self._apply_monitor_data, logs, states)
            except Exception as exc:  # pylint: disable=broad-exception-caught
                log_error('Failed to refresh logs/states: %s', exc)

        threading.Thread(target=_worker, daemon=True).start()

    def _apply_monitor_data(self, logs, states):
        self.logs_store.clear()
        for entry in logs:
            act_u = (entry.action or '').upper()
            color = '#e01b24' if any(w in act_u for w in ('DENY', 'BLOCK', 'DROP')) else '#26a269'
            self.logs_store.append([
                entry.timestamp,
                act_u,
                color,
                entry.direction.upper(),
                entry.protocol,
                entry.interface,
                entry.source,
                entry.destination,
                entry.rule,
                entry.raw,
            ])

        self.states_store.clear()
        for st in states:
            self.states_store.append([
                st.protocol,
                st.direction,
                st.interface,
                st.source,
                st.destination,
                st.state,
                st.packets,
                st.bytes_count,
            ])
        self.states_count_lbl.set_text(_('%d active connections') % len(states))
        return False

    # -------------------------------------------------------------------------
    # User Event Handlers
    # -------------------------------------------------------------------------

    def _on_master_switch_toggled(self, switch, state):
        if self._suppress_signals:
            return False
        if state:
            self._run_async(_('Starting firewall...'), self.manager.enable_firewall)
        else:
            if not show_confirm_dialog(
                self,
                _('Disable Firewall?'),
                _(
                    'Disabling the system firewall leaves this machine unprotected '
                    'from incoming network connections.\n\nDo you want to continue?'
                ),
                destructive=True,
            ):
                self._suppress_signals = True
                switch.set_active(True)
                self._suppress_signals = False
                return True
            self._run_async(_('Stopping firewall...'), self.manager.disable_firewall)
        return True

    def _on_panic_toggled(self, btn):
        if self._suppress_signals:
            return
        activating = btn.get_active()
        if activating:
            ssh_ip = detect_ssh_session()
            ssh_warn = (
                _('\n\nWARNING: You are connected via SSH (%s) — Panic Mode will immediately sever your SSH session!')
                % ssh_ip
                if ssh_ip
                else ''
            )
            ok = show_confirm_dialog(
                self,
                _('Activate Panic Mode?'),
                _(
                    'Panic Mode will IMMEDIATELY block ALL inbound and outbound external '
                    'network traffic (only local loopback lo0 remains open so the desktop '
                    'stays responsive).'
                ) + ssh_warn,
                destructive=True,
            )
            if not ok:
                self._suppress_signals = True
                btn.set_active(False)
                self._suppress_signals = False
                return
            self._run_async(
                _('Activating Panic Mode...'),
                lambda: self.manager.set_panic_mode(True),
            )
        else:
            self._run_async(
                _('Deactivating Panic Mode and restoring rules...'),
                lambda: self.manager.set_panic_mode(False),
            )

    def _on_switch_backend_clicked(self, _btn):
        if not self._backends_info:
            self._backends_info = self.manager.list_backends()
        active_name = self._status.backend if self._status else self.manager.detect_active_backend()

        dlg = BackendSwitchDialog(
            parent=self,
            active_backend=active_name,
            backends_info=self._backends_info,
        )
        response = dlg.run()
        selected = dlg.get_selected_backend() if response == Gtk.ResponseType.OK else None
        migrate = dlg.get_migrate_rules()
        dlg.destroy()

        if not selected or selected == active_name:
            return
        ok = show_confirm_dialog(
            self,
            _('Switch Firewall Engine to %s?') % selected.upper(),
            _(
                'FirewallMgr will safely disable the current firewall, configure '
                '/etc/rc.conf via sysrc for %s, validate the ruleset, and start the '
                'new engine. If anything fails, your previous firewall will be restored.'
            ) % selected.upper(),
            destructive=False,
        )
        if not ok:
            return
        self._run_async(
            _('Switching firewall backend to %s...') % selected.upper(),
            lambda: self.manager.switch_backend(selected, migrate_rules=migrate),
        )

    def _on_save_ipfw_settings(self, _btn):
        fw_type = self.ipfw_type_combo.get_active_id() or 'workstation'
        my_svc = self.ipfw_myservices_entry.get_text()
        allow_svc = self.ipfw_allowservices_entry.get_text()
        trusted = self.ipfw_trusted_entry.get_text()
        logging_on = self.ipfw_logging_check.get_active()
        logdeny_on = self.ipfw_logdeny_check.get_active()
        try:
            validate.ipfw_type(fw_type)
            validate.ipfw_myservices(my_svc)
            validate.ipfw_address_list(allow_svc, field='Allowed Sources', allow_any=True)
            validate.ipfw_address_list(trusted, field='Trusted Hosts', allow_any=False)
        except ValueError as exc:
            show_error_dialog(self, _('Invalid IPFW Settings'), str(exc))
            return

        ipfw_drv = self.manager.get_backend('ipfw')
        self._run_async(
            _('Applying IPFW rc.conf settings...'),
            lambda: ipfw_drv.update_rc_settings(
                firewall_type=fw_type,
                myservices=my_svc,
                allowservices=allow_svc,
                trusted=trusted,
                logdeny=logdeny_on,
                logging_enabled=logging_on,
            ),
        )

    def _on_save_pf_settings(self, _btn):
        pflog_on = self.pf_log_check.get_active()
        pf_drv = self.manager.get_backend('pf')
        self._run_async(
            _('Applying PF settings...'),
            lambda: pf_drv.update_rc_settings(pflog_enable=pflog_on),
        )

    def _on_save_ipf_settings(self, _btn):
        ipmon_on = self.ipf_mon_check.get_active()
        ipf_drv = self.manager.get_backend('ipfilter')
        self._run_async(
            _('Applying IPFILTER settings...'),
            lambda: ipf_drv.update_rc_settings(ipmon_enable=ipmon_on),
        )

    def _on_tray_autostart_toggled(self, switch, state):
        if self._suppress_signals:
            return False
        desired = bool(state)
        try:
            set_tray_autostart(desired)
        except OSError as exc:
            log_error('Failed to update system tray autostart: %s', exc)
            show_error_dialog(self, _('System Tray Startup Error'), str(exc))
            self._suppress_signals = True
            switch.set_active(not desired)
            switch.set_state(not desired)
            self._suppress_signals = False
            return True

        switch.set_state(desired)
        self.footer_label.set_text(
            _('System tray autostart enabled.')
            if desired
            else _('System tray autostart disabled.')
        )
        if self.on_status_changed is not None:
            self.on_status_changed()
        return True

    def _on_validate_config_clicked(self, _btn):
        def _done(result):
            ok, msg = result
            if ok:
                show_info_dialog(self, _('Configuration Syntax Valid'), msg)
            else:
                show_error_dialog(self, _('Configuration Syntax Error'), msg)

        self._run_async(
            _('Validating configuration syntax...'),
            self.manager.validate_config,
            on_done=_done,
        )

    def _on_preview_config_clicked(self, _btn):
        bname = self._status.backend if self._status else None
        cfg_path = self._status.config_path if self._status else ''
        cfg_text = self.manager.read_config_text(backend_name=bname)
        dlg = ConfigPreviewDialog(
            parent=self,
            title=_('Native Firewall Configuration — %s') % (bname or '').upper(),
            config_path=cfg_path,
            config_text=cfg_text,
            on_validate=lambda txt: self.manager.validate_config(txt, backend_name=bname),
        )
        dlg.run()
        dlg.destroy()

    def _on_preset_switch_toggled(self, switch, state, preset_id):
        if self._suppress_signals:
            return False
        source_text = self.preset_scope_entry.get_text().strip() or 'any'
        try:
            norm_source = validate.address_or_cidr(source_text, field=_('Allow from'))
        except ValueError as exc:
            show_error_dialog(self, _('Invalid Source Scope'), str(exc))
            self._suppress_signals = True
            switch.set_active(not state)
            self._suppress_signals = False
            return True

        self._run_async(
            _('Updating service preset "%s"...') % preset_id,
            lambda: self.manager.set_preset_enabled(preset_id, state, source=norm_source),
        )
        return True

    def _on_add_rule(self, _btn):
        dlg = RuleEditorDialog(parent=self, interfaces=list_network_interfaces())
        resp = dlg.run()
        new_rule = dlg.get_rule() if resp == Gtk.ResponseType.OK else None
        dlg.destroy()
        if new_rule is not None:
            self._run_async(
                _('Adding firewall rule...'),
                lambda: self.manager.add_rule(new_rule),
            )

    def _on_edit_rule(self, _btn):
        rule_id, is_system = self._selected_rule_info()
        if not rule_id or is_system:
            return
        existing = next((r for r in self._rules_cache if r.rule_id == rule_id), None)
        if existing is None:
            return
        dlg = RuleEditorDialog(
            parent=self, rule=existing, interfaces=list_network_interfaces()
        )
        resp = dlg.run()
        updated = dlg.get_rule() if resp == Gtk.ResponseType.OK else None
        dlg.destroy()
        if updated is not None:
            self._run_async(
                _('Updating firewall rule...'),
                lambda: self.manager.update_rule(rule_id, updated),
            )

    def _on_delete_rule(self, _btn):
        rule_id, is_system = self._selected_rule_info()
        if not rule_id or is_system:
            return
        if not show_confirm_dialog(
            self,
            _('Remove Firewall Rule?'),
            _('The selected firewall rule will be removed and the ruleset reloaded.'),
            destructive=True,
        ):
            return
        self._run_async(
            _('Removing firewall rule...'),
            lambda: self.manager.delete_rule(rule_id),
        )

    def _on_move_rule(self, delta):
        rule_id, is_system = self._selected_rule_info()
        if not rule_id or is_system:
            return
        self._run_async(
            _('Reordering rules...'),
            lambda: self.manager.move_rule(rule_id, delta),
        )

    def _on_rule_enabled_toggled(self, _renderer, path):
        filter_iter = self.rules_filter.get_iter(path)
        child_iter = self.rules_filter.convert_iter_to_child_iter(filter_iter)
        rule_id = self.rules_store[child_iter][0]
        is_system = bool(self.rules_store[child_iter][13])
        if is_system:
            return
        existing = next((r for r in self._rules_cache if r.rule_id == rule_id), None)
        if existing is None:
            return
        toggled_rule = existing.validated()
        toggled_rule.enabled = not toggled_rule.enabled
        self._run_async(
            _('Toggling rule state...'),
            lambda: self.manager.update_rule(rule_id, toggled_rule),
        )

    def _on_destroy(self, _widget):
        if self._monitor_timer_id is not None:
            GLib.source_remove(self._monitor_timer_id)
            self._monitor_timer_id = None
        if self._instance_server is not None:
            self._instance_server.stop()
            self._instance_server = None


def open_firewall_manager(manager=None):
    """Launch the standalone FirewallMgr GTK3 window and run the main loop."""
    if try_activate_existing():
        return None
    win = FirewallMgrWindow(manager=manager)
    win.show_all()
    win.present()
    if Gtk.main_level() == 0:
        win.connect('destroy', Gtk.main_quit)
        Gtk.main()
    return win
