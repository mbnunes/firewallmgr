"""Unit tests for FirewallManager detection, switching, rollback, and anti-lockout."""

import os
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from FirewallMgr.backends.base import FirewallError
from FirewallMgr.fw_api import FirewallManager, rule_risks_ssh_lockout
from FirewallMgr.models import FirewallRule, FirewallStatus


def _make_mock_backend(name, available=True, running=False, enabled_rc=False, kld=False):
    mock = MagicMock()
    mock.name = name
    mock.display_name = name.upper()
    mock.is_available.return_value = available
    mock.is_running.return_value = running
    mock.is_enabled_rc.return_value = enabled_rc
    mock.is_kernel_loaded.return_value = kld
    mock.load_managed_rules.return_value = []
    mock.get_status.return_value = FirewallStatus(
        backend=name,
        display_name=name.upper(),
        running=running,
        enabled_rc=enabled_rc,
        kernel_loaded=kld,
    )
    return mock


class FirewallApiTestCase(unittest.TestCase):
    """Verify backend auto-detection, safe switching with rollback, and SSH guard."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_detect_active_backend_priority(self):
        ipfw = _make_mock_backend('ipfw', running=False, enabled_rc=False, kld=True)
        pf = _make_mock_backend('pf', running=True, enabled_rc=True, kld=True)
        ipf = _make_mock_backend('ipfilter', running=False, enabled_rc=False, kld=False)
        mgr = FirewallManager(
            backends={'ipfw': ipfw, 'pf': pf, 'ipfilter': ipf},
            state_dir=self.tmpdir.name,
        )
        self.assertEqual(mgr.detect_active_backend(), 'pf')

    def test_switch_backend_rollback_on_failure(self):
        ipfw = _make_mock_backend('ipfw', running=True, enabled_rc=True, kld=True)
        pf = _make_mock_backend('pf', available=True, running=False, enabled_rc=False)
        ipf = _make_mock_backend('ipfilter', available=False)
        pf.enable_service.side_effect = FirewallError('pfctl failed')

        mgr = FirewallManager(
            backends={'ipfw': ipfw, 'pf': pf, 'ipfilter': ipf},
            state_dir=self.tmpdir.name,
        )
        with self.assertRaises(FirewallError):
            mgr.switch_backend('pf')

        ipfw.disable_service.assert_called_once()
        # Rollback must re-enable previous backend (ipfw)
        ipfw.enable_service.assert_called_once()

    def test_ssh_anti_lockout_detection(self):
        deny_ssh = FirewallRule(
            action='deny', direction='in', protocol='tcp', port='22'
        )
        deny_http = FirewallRule(
            action='deny', direction='in', protocol='tcp', port='80'
        )
        with patch.dict(os.environ, {'SSH_CONNECTION': '192.168.1.5 55000 192.168.1.10 22'}):
            self.assertTrue(rule_risks_ssh_lockout(deny_ssh))
            self.assertFalse(rule_risks_ssh_lockout(deny_http))

        with patch.dict(os.environ, {}, clear=True):
            self.assertFalse(rule_risks_ssh_lockout(deny_ssh))


if __name__ == '__main__':
    unittest.main()
