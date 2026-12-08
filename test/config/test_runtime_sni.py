"""Changing the explicit SNI file affects fresh ClientHellos without killing existing sockets."""
import os
from pathlib import Path
import signal
import socket
import struct
import subprocess
import tempfile
import time
import unittest


def exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise AssertionError('peer closed before completing ClientHello')
        data.extend(chunk)
    return bytes(data)


def hello_sni(sock):
    handshake = bytearray()
    while len(handshake) < 4 or len(handshake) < 4 + int.from_bytes(handshake[1:4], 'big'):
        header = exact(sock, 5)
        if header[0] != 22:
            raise AssertionError('expected TLS handshake record')
        handshake.extend(exact(sock, struct.unpack('!H', header[3:5])[0]))
    if handshake[0] != 1:
        raise AssertionError('expected ClientHello')
    pos = 4 + 2 + 32
    pos += 1 + handshake[pos]
    size = int.from_bytes(handshake[pos:pos + 2], 'big'); pos += 2 + size
    pos += 1 + handshake[pos]
    end = pos + 2 + int.from_bytes(handshake[pos:pos + 2], 'big'); pos += 2
    while pos < end:
        kind, size = struct.unpack('!HH', handshake[pos:pos + 4]); pos += 4
        if kind == 0:
            name_size = int.from_bytes(handshake[pos + 3:pos + 5], 'big')
            return handshake[pos + 5:pos + 5 + name_size].decode('ascii')
        pos += size
    raise AssertionError('ClientHello has no SNI extension')


class RuntimeSni(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(); self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        self.sni = self.root / 'sni'
        self.replace_sni('addons.mozilla.org')
        self.uuid = self.root / 'uuid'
        self.uuid.write_text('00000000-0000-4000-8000-000000000001\n')
        self.uuid.chmod(0o600)
        self.binary = str(Path(os.environ['LC_TUNNEL_HY0']).resolve())

    def replace_sni(self, name):
        temporary = self.root / 'sni.new'
        temporary.write_text(name + '\n'); temporary.chmod(0o600)
        temporary.replace(self.sni)

    def args(self, node_port=443, listen_port=19600):
        return [self.binary, 'package/files/fingerprint.fpt', '127.0.0.1', str(node_port),
                '@' + str(self.sni), '09' + '00' * 31, '0123abcd', '@' + str(self.uuid), str(listen_port)]

    def test_preflight_reads_file_and_refuses_unreadable_or_invalid_input(self):
        features = subprocess.check_output([self.binary, '--features'], text=True).splitlines()
        self.assertIn('runtime-sni-file', features)
        for contents, mode, code in [('addons.mozilla.org', 0o600, 0), ('', 0o600, 2),
                                      ('x' * 256, 0o600, 2), ('addons.mozilla.org', 0o644, 2)]:
            with self.subTest(contents=contents, mode=mode):
                self.sni.write_text(contents); self.sni.chmod(mode)
                result = subprocess.run(self.args() + ['--check-config'], capture_output=True, timeout=5)
                self.assertEqual(result.returncode, code, result.stderr)
        self.sni.unlink()
        os.mkfifo(self.sni, 0o600)
        self.assertEqual(subprocess.run(self.args() + ['--check-config'], capture_output=True, timeout=5).returncode, 2)

    def test_new_dials_use_new_name_and_previous_socket_stays_open_with_same_workers(self):
        self.exercise_rotation(workers=1)

    def test_all_workers_read_the_same_atomic_update(self):
        self.exercise_rotation(workers=4)

    def exercise_rotation(self, workers):
        node = socket.socket(); node.bind(('127.0.0.1', 0)); node.listen(32); node.settimeout(5)
        self.addCleanup(node.close)
        reservation = socket.socket(); reservation.bind(('127.0.0.1', 0))
        port = reservation.getsockname()[1]; reservation.close()
        log = open(self.root / 'log', 'w+'); self.addCleanup(log.close)
        process = subprocess.Popen(self.args(node.getsockname()[1], port) +
                                   ['-w', str(workers), '-P', '0', '-t', 'example.com:443'],
                                   stdout=log, stderr=log, start_new_session=True)
        def stop():
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=5)
        self.addCleanup(stop)
        deadline = time.monotonic() + 5
        while True:
            try:
                first = socket.create_connection(('127.0.0.1', port), timeout=1)
                break
            except OSError:
                if process.poll() is not None or time.monotonic() >= deadline:
                    log.flush(); log.seek(0)
                    self.fail(log.read())
                time.sleep(0.01)
        self.addCleanup(first.close)
        upstream, _ = node.accept(); self.addCleanup(upstream.close); upstream.settimeout(5)
        self.assertEqual(hello_sni(upstream), 'addons.mozilla.org')
        self.replace_sni('services.addons.mozilla.org')
        for _ in range(workers * 2):
            client = socket.create_connection(('127.0.0.1', port), timeout=2); self.addCleanup(client.close)
            fresh, _ = node.accept(); self.addCleanup(fresh.close); fresh.settimeout(5)
            self.assertEqual(hello_sni(fresh), 'services.addons.mozilla.org')
        upstream.settimeout(0.1)
        with self.assertRaises(socket.timeout):
            upstream.recv(1)
        self.assertIsNone(process.poll(), 'SNI update must not restart the process')
        self.sni.unlink()
        blocked = socket.create_connection(('127.0.0.1', port), timeout=2); self.addCleanup(blocked.close)
        node.settimeout(0.2)
        with self.assertRaises(socket.timeout):
            node.accept()
        with self.assertRaises(socket.timeout):
            upstream.recv(1)
        self.assertIsNone(process.poll(), 'invalid SNI must not kill existing sessions')


if __name__ == '__main__':
    unittest.main()
