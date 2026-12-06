"""Unit tests for FirewallMgr.validate."""

import unittest

from FirewallMgr import validate


class ValidateTestCase(unittest.TestCase):
    """Ensure strict validation prevents invalid data and shell injection."""

    def test_valid_backends(self):
        self.assertEqual(validate.backend_name('IPFW'), 'ipfw')
        self.assertEqual(validate.backend_name('pf'), 'pf')
        self.assertEqual(validate.backend_name('ipfilter'), 'ipfilter')
        with self.assertRaises(ValueError):
            validate.backend_name('iptables')

    def test_actions_and_aliases(self):
        self.assertEqual(validate.action('pass'), 'allow')
        self.assertEqual(validate.action('block'), 'deny')
        self.assertEqual(validate.action('reset'), 'reject')
        with self.assertRaises(ValueError):
            validate.action('exec')

    def test_address_or_cidr(self):
        self.assertEqual(validate.address_or_cidr('any'), 'any')
        self.assertEqual(validate.address_or_cidr('192.168.1.10'), '192.168.1.10')
        self.assertEqual(validate.address_or_cidr('192.168.1.5/24'), '192.168.1.0/24')
        self.assertEqual(validate.address_or_cidr('fe80::/10'), 'fe80::/10')
        with self.assertRaises(ValueError):
            validate.address_or_cidr('192.168.1.1; rm -rf /')
        with self.assertRaises(ValueError):
            validate.address_or_cidr('999.999.1.1')

    def test_port_spec(self):
        self.assertEqual(validate.port_spec('22', 'tcp'), '22')
        self.assertEqual(validate.port_spec('80, 443', 'tcp'), '80,443')
        self.assertEqual(validate.port_spec('8000:8010', 'udp'), '8000-8010')
        self.assertEqual(validate.port_spec('', 'icmp'), '')
        with self.assertRaises(ValueError):
            validate.port_spec('22', 'icmp')
        with self.assertRaises(ValueError):
            validate.port_spec('70000', 'tcp')
        with self.assertRaises(ValueError):
            validate.port_spec('8010-8000', 'tcp')

    def test_rc_conf_injection_blocked(self):
        self.assertEqual(validate.rc_conf_var('firewall_type', 'workstation'), ('firewall_type', 'workstation'))
        for bad in ('workstation"; id #', '$(reboot)', '`whoami`', 'a\nb'):
            with self.assertRaises(ValueError):
                validate.rc_conf_var('firewall_type', bad)

    def test_ipfw_myservices_validation(self):
        self.assertEqual(validate.ipfw_myservices('22/tcp 53/udp 80'), '22/tcp 53/udp 80/tcp')
        self.assertEqual(validate.ipfw_myservices('6881-6889/tcp'), '6881-6889/tcp')
        with self.assertRaises(ValueError):
            validate.ipfw_myservices('22/tcp;reboot')
        with self.assertRaises(ValueError):
            validate.ipfw_myservices('99999/tcp')

    def test_comment_and_rule_id_hardening(self):
        cleaned = validate.comment('Allow *web* // "test" $(id) `uname` #hack')
        for forbidden in ('*', '//', '"', '$', '`', '#'):
            self.assertNotIn(forbidden, cleaned)
        self.assertEqual(validate.rule_id('preset_ssh_0'), 'preset_ssh_0')
        for bad_id in ('bad\npass all', 'a;b', '../etc', ''):
            with self.assertRaises(ValueError):
                validate.rule_id(bad_id)


if __name__ == '__main__':
    unittest.main()
