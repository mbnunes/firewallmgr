"""Unit tests for FirewallMgr.autostart XDG autostart management."""

import os
import tempfile
import unittest
from unittest import mock

from FirewallMgr import autostart


class AutostartTestCase(unittest.TestCase):
    """Verify per-user XDG autostart enable/disable and safety checks."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.user_dir = os.path.join(self.tmpdir.name, 'user_autostart')
        self.sys_dir = os.path.join(self.tmpdir.name, 'sys_autostart')
        os.makedirs(self.sys_dir, exist_ok=True)
        self.sys_desktop = os.path.join(self.sys_dir, autostart.DESKTOP_FILENAME)
        with open(self.sys_desktop, 'w', encoding='utf-8') as fh:
            fh.write(
                '[Desktop Entry]\n'
                'Name=FirewallMgr Tray\n'
                'Exec=firewallmgr-tray\n'
                'Icon=firewallmgr\n'
                'Type=Application\n'
                'NoDisplay=true\n'
            )

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_enabled_by_default_from_system_entry(self):
        self.assertTrue(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )
        )

    def test_disable_and_reenable_with_system_entry(self):
        result = autostart.set_tray_autostart(
            False,
            user_autostart_dir=self.user_dir,
            system_autostart_dirs=[self.sys_dir],
        )
        self.assertFalse(result)
        self.assertFalse(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )
        )

        user_file = os.path.join(self.user_dir, autostart.DESKTOP_FILENAME)
        self.assertTrue(os.path.isfile(user_file))
        with open(user_file, 'r', encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('Hidden=true', text)
        self.assertIn('X-MATE-Autostart-enabled=false', text)
        self.assertIn('X-GNOME-Autostart-enabled=false', text)
        self.assertIn('Exec=firewallmgr-tray', text)

        # Re-enabling removes the user override when system entry is active
        result = autostart.set_tray_autostart(
            True,
            user_autostart_dir=self.user_dir,
            system_autostart_dirs=[self.sys_dir],
        )
        self.assertTrue(result)
        self.assertFalse(os.path.exists(user_file))
        self.assertTrue(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )
        )

    def test_enable_without_system_entry_creates_user_file(self):
        empty_sys = os.path.join(self.tmpdir.name, 'empty_sys')
        os.makedirs(empty_sys, exist_ok=True)
        self.assertFalse(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[empty_sys],
            )
        )

        autostart.set_tray_autostart(
            True,
            user_autostart_dir=self.user_dir,
            system_autostart_dirs=[empty_sys],
        )
        self.assertTrue(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[empty_sys],
            )
        )
        user_file = os.path.join(self.user_dir, autostart.DESKTOP_FILENAME)
        with open(user_file, 'r', encoding='utf-8') as fh:
            text = fh.read()
        self.assertIn('Hidden=false', text)
        self.assertIn('X-MATE-Autostart-enabled=true', text)
        self.assertIn('Exec=firewallmgr-tray', text)

    def test_mate_and_gnome_disable_flags_are_respected(self):
        os.makedirs(self.user_dir, exist_ok=True)
        user_file = os.path.join(self.user_dir, autostart.DESKTOP_FILENAME)

        with open(user_file, 'w', encoding='utf-8') as fh:
            fh.write('[Desktop Entry]\nExec=firewallmgr-tray\nX-MATE-Autostart-enabled=false\n')
        self.assertFalse(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )
        )

        with open(user_file, 'w', encoding='utf-8') as fh:
            fh.write('[Desktop Entry]\nExec=firewallmgr-tray\nX-GNOME-Autostart-enabled=false\n')
        self.assertFalse(
            autostart.is_tray_autostart_enabled(
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )
        )

    def test_refuses_symlink_destination(self):
        os.makedirs(self.user_dir, exist_ok=True)
        target = os.path.join(self.tmpdir.name, 'target.txt')
        with open(target, 'w', encoding='utf-8') as fh:
            fh.write('original')
        link_path = os.path.join(self.user_dir, autostart.DESKTOP_FILENAME)
        os.symlink(target, link_path)

        with self.assertRaises(OSError):
            autostart.set_tray_autostart(
                False,
                user_autostart_dir=self.user_dir,
                system_autostart_dirs=[self.sys_dir],
            )

    def test_elevated_session_resolves_invoking_user_home(self):
        fake_pw = mock.Mock(pw_dir='/home/desktopuser', pw_gid=1001)
        with (
            mock.patch('FirewallMgr.autostart.get_session_uid_gid', return_value=(1001, 1001)),
            mock.patch('FirewallMgr.autostart.pwd.getpwuid', return_value=fake_pw),
            mock.patch('FirewallMgr.autostart.os.geteuid', return_value=0),
            mock.patch.dict(os.environ, {'XDG_CONFIG_HOME': '/root/.config'}, clear=False),
        ):
            self.assertEqual(
                autostart.get_user_autostart_dir(),
                '/home/desktopuser/.config/autostart',
            )


if __name__ == '__main__':
    unittest.main()
