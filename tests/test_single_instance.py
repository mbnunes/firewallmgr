"""Unit tests for FirewallMgr.single_instance IPC."""

import os
import tempfile
import threading
import unittest

from FirewallMgr.single_instance import (
    SingleInstanceServer,
    normalize_display,
    try_activate_existing,
)


class SingleInstanceTestCase(unittest.TestCase):
    """Verify display normalization, socket activation, and stale cleanup."""

    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()

    def tearDown(self):
        self.tmpdir.cleanup()

    def test_normalize_display(self):
        self.assertEqual(normalize_display(':0', ''), '0')
        self.assertEqual(normalize_display(':0.0', ''), '0')
        self.assertEqual(normalize_display('localhost:10.0', ''), '10')
        self.assertEqual(normalize_display('', 'wayland-0'), 'wl_wayland-0')
        self.assertEqual(normalize_display('', ''), 'default')

    def test_activate_existing_and_stop(self):
        self.assertFalse(try_activate_existing(base_dir=self.tmpdir.name))

        activated = threading.Event()
        server = SingleInstanceServer(
            on_activate=activated.set,
            base_dir=self.tmpdir.name,
        )
        sock_path = server.start()
        try:
            self.assertTrue(os.path.exists(sock_path))
            self.assertTrue(try_activate_existing(base_dir=self.tmpdir.name))
            self.assertTrue(activated.wait(timeout=1.0))
        finally:
            server.stop()

        self.assertFalse(os.path.exists(sock_path))
        self.assertFalse(try_activate_existing(base_dir=self.tmpdir.name))

    def test_stale_socket_is_ignored_and_replaced(self):
        stale_path = os.path.join(
            self.tmpdir.name,
            f'gui-{os.getuid()}-{normalize_display()}.sock',
        )
        with open(stale_path, 'w', encoding='utf-8') as fh:
            fh.write('stale')

        # Stale non-listening file must not block new launches
        self.assertFalse(try_activate_existing(base_dir=self.tmpdir.name))

        activated = threading.Event()
        server = SingleInstanceServer(
            on_activate=activated.set,
            base_dir=self.tmpdir.name,
        )
        server.start()
        try:
            self.assertTrue(try_activate_existing(base_dir=self.tmpdir.name))
            self.assertTrue(activated.wait(timeout=1.0))
        finally:
            server.stop()


if __name__ == '__main__':
    unittest.main()
