"""GTK3 dialogs for FirewallMgr.

Contains:
- ``RuleEditorDialog``: Add/Edit firewall rules with inline validation and
  SSH anti-lockout protection.
- ``ConfigPreviewDialog``: Read-only native configuration viewer with live
  syntax validation (``ipfw -n``, ``pfctl -nf``, ``ipf -n``).
- Helper confirmation, info, and error message dialogs.
"""

import gi

gi.require_version('Gtk', '3.0')

# pylint: disable=wrong-import-position
from gi.repository import GLib, Gtk, Pango

from FirewallMgr import validate
from FirewallMgr.fw_api import (
    detect_ssh_session,
    list_network_interfaces,
    rule_risks_ssh_lockout,
)
from FirewallMgr.i18n import _
from FirewallMgr.models import FirewallRule


def show_error_dialog(parent, title, message):
    """Display a modal GTK error dialog."""
    dlg = Gtk.MessageDialog(
        transient_for=parent,
        modal=True,
        message_type=Gtk.MessageType.ERROR,
        buttons=Gtk.ButtonsType.OK,
        text=title,
    )
    dlg.format_secondary_text(str(message))
    dlg.run()
    dlg.destroy()


def show_info_dialog(parent, title, message):
    """Display a modal GTK informational dialog."""
    dlg = Gtk.MessageDialog(
        transient_for=parent,
        modal=True,
        message_type=Gtk.MessageType.INFO,
        buttons=Gtk.ButtonsType.OK,
        text=title,
    )
    dlg.format_secondary_text(str(message))
    dlg.run()
    dlg.destroy()


def show_confirm_dialog(parent, title, message, destructive=False):
    """Display a modal Yes/No confirmation dialog and return True if confirmed."""
    msg_type = Gtk.MessageType.WARNING if destructive else Gtk.MessageType.QUESTION
    dlg = Gtk.MessageDialog(
        transient_for=parent,
        modal=True,
        message_type=msg_type,
        buttons=Gtk.ButtonsType.NONE,
        text=title,
    )
    dlg.format_secondary_text(str(message))
    dlg.add_button(_('Cancel'), Gtk.ResponseType.CANCEL)
    ok_btn = dlg.add_button(_('Confirm'), Gtk.ResponseType.OK)
    if destructive:
        ok_btn.get_style_context().add_class('destructive-action')
    response = dlg.run()
    dlg.destroy()
    return response == Gtk.ResponseType.OK


class RuleEditorDialog(Gtk.Dialog):
    """Modal dialog for creating or editing a ``FirewallRule``."""

    SOURCE_SUGGESTIONS = (
        'any',
        'me',
        '192.168.0.0/16',
        '192.168.1.0/24',
        '10.0.0.0/8',
        '172.16.0.0/12',
        'fe80::/10',
    )

    def __init__(self, parent=None, rule=None, interfaces=None):
        is_edit = rule is not None
        super().__init__(
            title=_('Edit Firewall Rule') if is_edit else _('Add Firewall Rule'),
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(490, 420)
        self.set_border_width(12)
        self._original_rule = rule
        self._result_rule = None

        self.add_button(_('Cancel'), Gtk.ResponseType.CANCEL)
        save_btn = self.add_button(
            _('Save Rule') if is_edit else _('Add Rule'),
            Gtk.ResponseType.OK,
        )
        save_btn.get_style_context().add_class('suggested-action')

        content = self.get_content_area()
        content.set_spacing(10)

        grid = Gtk.Grid(column_spacing=12, row_spacing=8)
        content.pack_start(grid, True, True, 0)

        row = 0

        # Action
        grid.attach(self._label(_('Action:')), 0, row, 1, 1)
        self.action_combo = Gtk.ComboBoxText()
        self.action_combo.append('allow', _('Allow (Pass)'))
        self.action_combo.append('deny', _('Deny (Silent Drop)'))
        self.action_combo.append('reject', _('Reject (Return Reset/ICMP)'))
        self.action_combo.set_hexpand(True)
        grid.attach(self.action_combo, 1, row, 1, 1)
        row += 1

        # Direction
        grid.attach(self._label(_('Direction:')), 0, row, 1, 1)
        self.direction_combo = Gtk.ComboBoxText()
        self.direction_combo.append('in', _('Inbound (in)'))
        self.direction_combo.append('out', _('Outbound (out)'))
        self.direction_combo.append('any', _('Both (in & out)'))
        self.direction_combo.set_hexpand(True)
        grid.attach(self.direction_combo, 1, row, 1, 1)
        row += 1

        # Protocol
        grid.attach(self._label(_('Protocol:')), 0, row, 1, 1)
        self.proto_combo = Gtk.ComboBoxText()
        for pid, label in (
            ('tcp', 'TCP'),
            ('udp', 'UDP'),
            ('tcp/udp', 'TCP + UDP'),
            ('icmp', 'ICMP (IPv4)'),
            ('icmp6', 'ICMPv6'),
            ('any', _('Any Protocol')),
        ):
            self.proto_combo.append(pid, label)
        self.proto_combo.connect('changed', self._on_proto_changed)
        grid.attach(self.proto_combo, 1, row, 1, 1)
        row += 1

        # Port / Service
        grid.attach(self._label(_('Port / Range:')), 0, row, 1, 1)
        self.port_entry = Gtk.Entry()
        self.port_entry.set_placeholder_text(_('e.g. 22, 80,443, 8000-8010 (blank = any)'))
        grid.attach(self.port_entry, 1, row, 1, 1)
        row += 1

        # Source
        grid.attach(self._label(_('Source IP / CIDR:')), 0, row, 1, 1)
        self.source_combo = Gtk.ComboBoxText.new_with_entry()
        for item in self.SOURCE_SUGGESTIONS:
            self.source_combo.append_text(item)
        self.source_entry = self.source_combo.get_child()
        grid.attach(self.source_combo, 1, row, 1, 1)
        row += 1

        # Destination
        grid.attach(self._label(_('Destination IP / CIDR:')), 0, row, 1, 1)
        self.dest_combo = Gtk.ComboBoxText.new_with_entry()
        for item in self.SOURCE_SUGGESTIONS:
            self.dest_combo.append_text(item)
        self.dest_entry = self.dest_combo.get_child()
        grid.attach(self.dest_combo, 1, row, 1, 1)
        row += 1

        # Interface
        grid.attach(self._label(_('Interface:')), 0, row, 1, 1)
        self.iface_combo = Gtk.ComboBoxText.new_with_entry()
        self.iface_combo.append_text('any')
        for iface in (interfaces or list_network_interfaces()):
            if iface != 'any':
                self.iface_combo.append_text(iface)
        self.iface_entry = self.iface_combo.get_child()
        grid.attach(self.iface_combo, 1, row, 1, 1)
        row += 1

        # Comment
        grid.attach(self._label(_('Comment:')), 0, row, 1, 1)
        self.comment_entry = Gtk.Entry()
        self.comment_entry.set_placeholder_text(_('Optional rule description'))
        grid.attach(self.comment_entry, 1, row, 1, 1)
        row += 1

        # Options checkboxes
        opts_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=16)
        self.enabled_check = Gtk.CheckButton(label=_('Rule Enabled'))
        self.log_check = Gtk.CheckButton(label=_('Log matched packets'))
        opts_box.pack_start(self.enabled_check, False, False, 0)
        opts_box.pack_start(self.log_check, False, False, 0)
        grid.attach(opts_box, 1, row, 1, 1)
        row += 1

        # Inline error label
        self.error_label = Gtk.Label()
        self.error_label.set_xalign(0.0)
        self.error_label.set_line_wrap(True)
        self.error_label.set_no_show_all(True)
        content.pack_start(self.error_label, False, False, 4)

        self._populate(rule or FirewallRule())
        self.connect('response', self._on_response)
        self.show_all()

    @staticmethod
    def _label(text):
        lbl = Gtk.Label(label=text)
        lbl.set_halign(Gtk.Align.END)
        return lbl

    def _populate(self, rule):
        self.action_combo.set_active_id(rule.action)
        self.direction_combo.set_active_id(rule.direction)
        self.proto_combo.set_active_id(rule.protocol)
        self.port_entry.set_text(rule.port or '')
        self.source_entry.set_text(rule.source or 'any')
        self.dest_entry.set_text(rule.destination or 'any')
        self.iface_entry.set_text(rule.interface or 'any')
        self.comment_entry.set_text(rule.comment or '')
        self.enabled_check.set_active(bool(rule.enabled))
        self.log_check.set_active(bool(rule.log))
        self._on_proto_changed(self.proto_combo)

    def _on_proto_changed(self, combo):
        proto = combo.get_active_id() or 'tcp'
        uses_port = proto in ('tcp', 'udp', 'tcp/udp')
        self.port_entry.set_sensitive(uses_port)
        if not uses_port:
            self.port_entry.set_text('')

    def _show_inline_error(self, message):
        safe_msg = GLib.markup_escape_text(str(message))
        safe_prefix = GLib.markup_escape_text(_('Validation error:'))
        self.error_label.set_markup(
            f'<span foreground="#e01b24"><b>{safe_prefix}</b> {safe_msg}</span>'
        )
        self.error_label.show()

    def _on_response(self, _dialog, response_id):
        if response_id != Gtk.ResponseType.OK:
            return
        try:
            proto = self.proto_combo.get_active_id() or 'tcp'
            candidate = FirewallRule(
                rule_id=(
                    self._original_rule.rule_id
                    if self._original_rule is not None
                    else ''
                ),
                preset_id=(
                    self._original_rule.preset_id
                    if self._original_rule is not None
                    else ''
                ),
                action=self.action_combo.get_active_id() or 'allow',
                direction=self.direction_combo.get_active_id() or 'in',
                protocol=proto,
                port=self.port_entry.get_text() if proto in ('tcp', 'udp', 'tcp/udp') else '',
                source=self.source_entry.get_text() or 'any',
                destination=self.dest_entry.get_text() or 'any',
                interface=self.iface_entry.get_text() or 'any',
                enabled=self.enabled_check.get_active(),
                log=self.log_check.get_active(),
                comment=self.comment_entry.get_text(),
            ).validated()
        except ValueError as exc:
            self._show_inline_error(str(exc))
            self.stop_emission_by_name('response')
            return

        # Anti-lockout check when running over SSH
        if rule_risks_ssh_lockout(candidate):
            ssh_ip = detect_ssh_session()
            proceed = show_confirm_dialog(
                self,
                _('Possible SSH Lockout Warning'),
                _(
                    'You appear to be connected via SSH (%s).\n'
                    'This rule may block inbound SSH (TCP port 22) and disconnect '
                    'your current session.\n\nApply this rule anyway?'
                ) % ssh_ip,
                destructive=True,
            )
            if not proceed:
                self.stop_emission_by_name('response')
                return

        self._result_rule = candidate

    def get_rule(self):
        """Return the validated ``FirewallRule`` after Dialog OK, else None."""
        return self._result_rule


class ConfigPreviewDialog(Gtk.Dialog):
    """Read-only native configuration viewer with live syntax check."""

    def __init__(self, parent, title, config_path, config_text, on_validate=None):
        super().__init__(
            title=title,
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(680, 480)
        self.set_border_width(12)
        self._on_validate = on_validate
        self._config_text = config_text

        if on_validate is not None:
            val_btn = self.add_button(_('Validate Syntax'), Gtk.ResponseType.APPLY)
            val_btn.connect('clicked', self._run_validation)
        self.add_button(_('Close'), Gtk.ResponseType.CLOSE)

        content = self.get_content_area()
        content.set_spacing(8)

        path_lbl = Gtk.Label()
        path_lbl.set_xalign(0.0)
        safe_hdr = GLib.markup_escape_text(_('Configuration File:'))
        safe_path = GLib.markup_escape_text(str(config_path))
        path_lbl.set_markup(f'<b>{safe_hdr}</b> <tt>{safe_path}</tt>')
        content.pack_start(path_lbl, False, False, 0)

        text_view = Gtk.TextView()
        text_view.set_editable(False)
        text_view.set_cursor_visible(False)
        text_view.set_monospace(True)
        text_view.get_buffer().set_text(
            config_text or _('# Configuration file is empty or has not been generated yet.')
        )

        scroll = Gtk.ScrolledWindow()
        scroll.set_shadow_type(Gtk.ShadowType.IN)
        scroll.set_vexpand(True)
        scroll.set_hexpand(True)
        scroll.add(text_view)
        content.pack_start(scroll, True, True, 0)

        self.result_label = Gtk.Label()
        self.result_label.set_xalign(0.0)
        self.result_label.set_line_wrap(True)
        self.result_label.modify_font(Pango.FontDescription('Monospace 9'))
        content.pack_start(self.result_label, False, False, 4)

        self.connect('response', self._on_response)
        self.show_all()

    def _on_response(self, _dialog, response_id):
        if response_id == Gtk.ResponseType.APPLY:
            self.stop_emission_by_name('response')

    def _run_validation(self, _btn):
        if self._on_validate is None:
            return
        ok, msg = self._on_validate(self._config_text)
        color = '#26a269' if ok else '#e01b24'
        prefix = GLib.markup_escape_text(_('Syntax OK:') if ok else _('Syntax Error:'))
        safe_msg = GLib.markup_escape_text(str(msg))
        self.result_label.set_markup(
            f'<span foreground="{color}"><b>{prefix}</b> {safe_msg}</span>'
        )


class BackendSwitchDialog(Gtk.Dialog):
    """Advanced modal dialog for switching the active firewall engine."""

    def __init__(self, parent, active_backend, backends_info):
        super().__init__(
            title=_('Switch Firewall Engine (Advanced)'),
            transient_for=parent,
            modal=True,
        )
        self.set_default_size(560, 340)
        self.set_border_width(12)
        self._active_backend = active_backend
        self._radios = {}

        self.add_button(_('Cancel'), Gtk.ResponseType.CANCEL)
        self.switch_btn = self.add_button(_('Switch Engine'), Gtk.ResponseType.OK)
        self.switch_btn.get_style_context().add_class('suggested-action')

        content = self.get_content_area()
        content.set_spacing(10)

        intro = Gtk.Label(
            label=_(
                'FirewallMgr automatically detects your active firewall engine. '
                'Use this advanced dialog only if you want to migrate /etc/rc.conf '
                'to a different FreeBSD packet filter (with automatic rollback on error).'
            )
        )
        intro.set_xalign(0.0)
        intro.set_line_wrap(True)
        content.pack_start(intro, False, False, 0)

        first_radio = None
        for info in backends_info:
            row_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
            avail_tag = _('Installed') if info.available else _('Not Installed')
            kld_tag = _('Kernel Loaded') if info.kernel_loaded else _('Kernel Unloaded')
            active_tag = f' — {_("Current")}' if info.name == active_backend else ''
            label = f'{info.display_name}  [{avail_tag}, {kld_tag}]{active_tag}'

            radio = Gtk.RadioButton.new_with_label_from_widget(first_radio, label)
            if first_radio is None:
                first_radio = radio
            radio.set_sensitive(info.available)
            if info.name == active_backend:
                radio.set_active(True)
            radio.connect('toggled', self._on_radio_toggled)

            desc_lbl = Gtk.Label(label=info.description)
            desc_lbl.set_xalign(0.0)
            desc_lbl.set_margin_start(24)
            desc_lbl.set_line_wrap(True)
            desc_lbl.get_style_context().add_class('fwm-dim')

            row_box.pack_start(radio, False, False, 0)
            row_box.pack_start(desc_lbl, False, False, 0)
            content.pack_start(row_box, False, False, 2)
            self._radios[info.name] = radio

        self.migrate_check = Gtk.CheckButton(
            label=_('Migrate FirewallMgr custom rules when switching')
        )
        self.migrate_check.set_active(True)
        content.pack_start(self.migrate_check, False, False, 6)

        self._update_switch_sensitivity()
        self.show_all()

    def _on_radio_toggled(self, _radio):
        self._update_switch_sensitivity()

    def _update_switch_sensitivity(self):
        selected = self.get_selected_backend()
        self.switch_btn.set_sensitive(
            selected is not None and selected != self._active_backend
        )

    def get_selected_backend(self):
        """Return the chosen backend identifier, or None."""
        for name, radio in self._radios.items():
            if radio.get_active():
                return name
        return None

    def get_migrate_rules(self):
        """Return True if custom FirewallMgr rules should be migrated."""
        return self.migrate_check.get_active()
