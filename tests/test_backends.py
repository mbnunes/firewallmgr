"""Unit tests for IPFW, PF, and IPFILTER backend drivers."""

import os
import tempfile
import unittest
from unittest.mock import patch

from FirewallMgr.backends.base import ConfigValidationError
from FirewallMgr.backends.ipfilter import IpfilterBackend
from FirewallMgr.backends.ipfw import IpfwBackend
from FirewallMgr.backends.pf import PfBackend
from FirewallMgr.models import FirewallRule


class BackendsTestCase(unittest.TestCase):
    """Verify rule rendering, parsing, config blocks, and validation safety."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.state_dir = os.path.join(self.tmpdir.name, 'state')
        self.backup_dir = os.path.join(self.tmpdir.name, 'backups')

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_ipfw_render_and_parse(self):
        drv = IpfwBackend(state_dir=self.state_dir, backup_dir=self.backup_dir)
        rule = FirewallRule(
            action='allow',
            direction='in',
            protocol='tcp/udp',
            port='53',
            source='192.168.1.0/24',
            destination='me',
            interface='em0',
            log=True,
            comment='DNS LAN',
        )
        lines = drv.render_rule(rule, index=0)
        self.assertEqual(len(lines), 2)
        self.assertIn(
            'add 30000 set 20 allow log tcp from 192.168.1.0/24 to me 53 in via em0 keep-state',
            lines[0],
        )
        self.assertIn(
            'add 30001 set 20 allow log udp from 192.168.1.0/24 to me 53 in via em0 keep-state',
            lines[1],
        )

        # Outbound deny rules go into set 20 right after loopback (510+) so they
        # run before workstation's pass-out rules without touching set 0.
        out_deny = FirewallRule(
            action='deny',
            direction='out',
            protocol='tcp',
            port='25',
            source='me',
            destination='any',
        )
        out_lines = drv.render_rule(out_deny, index=0)
        self.assertIn('add 510 set 20 deny tcp from me to any 25 out', out_lines[0])

        # Verify apply_managed_rules only deletes set 20 (never set 0 / rc.firewall)
        with patch.object(drv, 'validate_config', return_value=(True, 'OK')), \
             patch.object(drv, 'is_running', return_value=True), \
             patch('FirewallMgr.backends.ipfw.run_cmd') as mock_run:
            mock_run.return_value.returncode = 0
            drv.apply_managed_rules([rule])
            first_call_args = mock_run.call_args_list[0].args
            self.assertEqual(first_call_args[1:], ('-q', 'delete', 'set', '20'))

        sample_list = (
            '00100 120 8400 allow ip from any to any via lo0\n'
            '01000 5 320 allow log tcp from 192.168.1.0/24 to me 22 in via em0\n'
            '65535 12 960 deny ip from any to any\n'
        )
        parsed = drv.parse_ipfw_list_output(sample_list)
        self.assertEqual(len(parsed), 3)
        self.assertEqual(parsed[1].rule_number, 1000)
        self.assertEqual(parsed[1].protocol, 'tcp')
        self.assertEqual(parsed[1].port, '22')
        self.assertEqual(parsed[1].interface, 'em0')
        self.assertTrue(parsed[1].log)

        sample_states = (
            '00100 0 0 allow ip from any to any via lo0\n'
            '## Dynamic rules (1 128):\n'
            '00600 14 2048 (299s) STATE tcp 192.168.1.50 51234 <-> 93.184.216.34 443 :default\n'
        )
        states = drv.parse_ipfw_states_output(sample_states)
        self.assertEqual(len(states), 1)
        self.assertEqual(states[0].protocol, 'TCP')
        self.assertEqual(states[0].source, '192.168.1.50:51234')
        self.assertEqual(states[0].destination, '93.184.216.34:443')

        sample_log = [
            'Dec  6 14:30:01 ghostbsd kernel: ipfw: 65500 Deny TCP 203.0.113.5:44123 192.168.1.10:22 in via em0\n'
        ]
        logs = drv.parse_security_log(sample_log)
        self.assertEqual(len(logs), 1)
        self.assertEqual(logs[0].action, 'Deny')
        self.assertEqual(logs[0].interface, 'em0')

    def test_pf_render_managed_block_and_validation_guard(self):
        pf_conf = os.path.join(self.tmpdir.name, 'pf.conf')
        with open(pf_conf, 'w', encoding='utf-8') as fh:
            fh.write('ext_if = "em0"\nset skip on lo0\nblock in log all\n')

        drv = PfBackend(state_dir=self.state_dir, backup_dir=self.backup_dir, pf_conf=pf_conf)
        rule = FirewallRule(
            rule_id='r_web',
            action='allow',
            direction='in',
            protocol='tcp',
            port='80,443',
            source='192.168.1.0/24',
            destination='any',
            interface='em0',
            log=True,
            comment='Web',
        )
        rendered = drv.render_rule(rule)
        self.assertEqual(len(rendered), 1)
        self.assertIn(
            'pass in log quick on em0 proto tcp from 192.168.1.0/24 to any port { 80, 443 } flags S/SA keep state',
            rendered[0],
        )

        # Verify validation failure refuses to modify /etc/pf.conf
        with patch.object(drv, 'validate_config', return_value=(False, 'syntax error line 9')):
            with self.assertRaises(ConfigValidationError):
                drv.apply_managed_rules([rule])
        with open(pf_conf, 'r', encoding='utf-8') as fh:
            self.assertNotIn('FIREWALLMGR', fh.read())

        # Verify valid config writes managed block while keeping user lines
        with patch.object(drv, 'validate_config', return_value=(True, 'OK')), \
             patch.object(drv, 'is_running', return_value=False):
            drv.apply_managed_rules([rule])
        with open(pf_conf, 'r', encoding='utf-8') as fh:
            content = fh.read()
        self.assertIn('ext_if = "em0"', content)
        self.assertIn('BEGIN FIREWALLMGR MANAGED BLOCK', content)
        self.assertIn('port { 80, 443 }', content)

        # Parse pfctl -ss output
        pf_states = drv.parse_pf_states_output(
            'all tcp 192.168.1.10:50123 -> 1.1.1.1:443       ESTABLISHED:ESTABLISHED\n'
        )
        self.assertEqual(len(pf_states), 1)
        self.assertEqual(pf_states[0].direction, 'OUT')
        self.assertEqual(pf_states[0].protocol, 'TCP')

    def test_ipfilter_render_ranges_and_parse(self):
        ipf_rules = os.path.join(self.tmpdir.name, 'ipf.rules')
        drv = IpfilterBackend(
            state_dir=self.state_dir,
            backup_dir=self.backup_dir,
            ipf_rules=ipf_rules,
        )
        rule = FirewallRule(
            rule_id='r_vnc',
            action='allow',
            direction='in',
            protocol='tcp',
            port='5900-5910',
            source='192.168.1.0/24',
            destination='any',
            interface='em0',
            comment='VNC',
        )
        lines = drv.render_rule(rule)
        self.assertEqual(len(lines), 1)
        self.assertIn(
            'pass in quick on em0 proto tcp from 192.168.1.0/24 to any port 5899 >< 5911 flags S keep state',
            lines[0],
        )

        # Test preset toggling end-to-end with mocked validation/running
        with patch.object(drv, 'validate_config', return_value=(True, 'OK')), \
             patch.object(drv, 'is_running', return_value=False):
            drv.set_preset_enabled('ssh', True, source='192.168.1.0/24')
            self.assertTrue(drv.is_preset_enabled('ssh'))
            drv.set_preset_enabled('ssh', False)
            self.assertFalse(drv.is_preset_enabled('ssh'))


if __name__ == '__main__':
    unittest.main()
