"""The sshd package: its cryptography against known answers, and the SSH
engine and SFTP subsystem against the OpenSSH client on loopback."""
import hashlib
import os
from pathlib import Path
import shutil
import socket
import subprocess
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULE = ROOT / 'modules/sshd'
LIBRARY = MODULE / 'library'
CFLAGS = ['cc', '-std=gnu11', '-Wall', '-Wextra', '-Werror', '-g', '-O1', '-fsanitize=address,undefined',
          '-fno-omit-frame-pointer']
CLIENTS = ('ssh', 'sftp', 'scp', 'ssh-keygen')
KEX = ('curve25519-sha256', 'curve25519-sha256@libssh.org', 'ecdh-sha2-nistp256')
HOST_KEYS = ('ssh-ed25519', 'ecdsa-sha2-nistp256')
CIPHERS = ('aes128-ctr', 'aes256-ctr')
MACS = ('hmac-sha2-256-etm@openssh.com', 'hmac-sha2-512-etm@openssh.com', 'hmac-sha2-256', 'hmac-sha2-512')


def sources(*directories):
    return [str(path) for directory in directories for path in sorted((LIBRARY / directory).glob('*.c'))]


class SshdCryptoTest(unittest.TestCase):
    def test_primitives_match_published_vectors(self):
        with tempfile.TemporaryDirectory() as directory:
            for test in sorted((MODULE / 'tests').glob('test_*.c')):
                with self.subTest(test=test.stem):
                    binary = Path(directory) / test.stem
                    subprocess.run([*CFLAGS, '-I', str(LIBRARY / 'crypto'), '-I', str(MODULE / 'tests'), str(test),
                                    *sources('crypto'), '-o', str(binary)], check=True)
                    subprocess.run([str(binary)], check=True, timeout=120, stdout=subprocess.DEVNULL)


@unittest.skipUnless(all(shutil.which(tool) for tool in CLIENTS), 'needs the OpenSSH client tools')
class SshdInteropTest(unittest.TestCase):
    """One server for the whole class; every test opens its own connections."""

    @classmethod
    def setUpClass(cls):
        cls.stage = Path(tempfile.mkdtemp(prefix='sshd-test-'))
        cls.addClassCleanup(shutil.rmtree, cls.stage, ignore_errors=True)
        binary = cls.stage / 'host_sshd'
        subprocess.run([*CFLAGS, '-Wshadow', *(f'-I{LIBRARY / part}' for part in ('crypto', 'ssh', 'sftp')),
                        str(MODULE / 'tests/host_sshd.c'), *sources('ssh', 'sftp', 'crypto'), '-o', str(binary)],
                       check=True)
        cls.keys = {}
        for name, arguments in (('ed25519', ['-t', 'ed25519']), ('ecdsa', ['-t', 'ecdsa', '-b', '256']),
                                ('rsa', ['-t', 'rsa', '-b', '2048'])):
            cls.keys[name] = cls.stage / f'id_{name}'
            subprocess.run(['ssh-keygen', '-q', '-N', '', '-f', str(cls.keys[name]), *arguments], check=True)
        cls.stranger = cls.stage / 'id_stranger'
        subprocess.run(['ssh-keygen', '-q', '-N', '', '-t', 'ed25519', '-f', str(cls.stranger)], check=True)
        authorized = cls.stage / 'authorized_keys'
        authorized.write_text(''.join(Path(f'{key}.pub').read_text() for key in cls.keys.values()))
        cls.askpass = cls.stage / 'askpass.sh'
        cls.askpass.write_text('#!/bin/sh\necho "$SSHD_TEST_PASSWORD"\n')
        cls.askpass.chmod(0o700)
        cls.files = cls.stage / 'served'
        cls.files.mkdir()
        cls.binary, cls.authorized = binary, authorized
        cls.log = open(cls.stage / 'server.log', 'wb')
        cls.addClassCleanup(cls.log.close)
        cls.server, cls.port = cls.start_server()
        cls.addClassCleanup(cls.stop_server)

    @classmethod
    def start_server(cls, **environment):
        """Run the harness on a free port; returns the process and the port."""
        with socket.socket() as probe:
            probe.bind(('127.0.0.1', 0))
            port = probe.getsockname()[1]
        server = subprocess.Popen([str(cls.binary), str(port), str(cls.authorized), 'correct horse'],
                                  env=dict(os.environ, HOST_SSHD_ROOT=str(cls.files), **environment),
                                  stdout=cls.log, stderr=cls.log)
        deadline = time.monotonic() + 10
        while True:
            try:
                socket.create_connection(('127.0.0.1', port), timeout=1).close()
                return server, port
            except OSError:
                if time.monotonic() > deadline or server.poll() is not None:
                    server.kill()
                    raise RuntimeError('host_sshd did not start')
                time.sleep(0.05)

    @classmethod
    def stop_server(cls):
        cls.server.terminate()
        cls.server.wait(timeout=10)

    def tearDown(self):
        self.assertIsNone(self.server.poll(), 'the server died')
        self.log.flush()
        self.assertNotIn(b'Sanitizer', (self.stage / 'server.log').read_bytes())

    def options(self, key='ed25519', *extra, port=None):
        """Client options shared by ssh, sftp and scp; key None means no public key."""
        settings = [f'Port={port or self.port}', 'UserKnownHostsFile=/dev/null', 'StrictHostKeyChecking=no',
                    'LogLevel=ERROR', 'IdentitiesOnly=yes', 'ConnectTimeout=10', *extra]
        settings.append(f'IdentityFile={self.keys.get(key, key)}' if key else 'PubkeyAuthentication=no')
        options = ['-F', '/dev/null']
        for setting in settings:
            options += ['-o', setting]
        return options

    def ssh(self, command, key='ed25519', *extra, **run):
        run.setdefault('timeout', 60)
        run.setdefault('stdin', None if 'input' in run else subprocess.DEVNULL)
        return subprocess.run(['ssh', *self.options(key, *extra, 'BatchMode=yes'), 'user@127.0.0.1', command],
                              capture_output=True, **run)

    def test_every_key_exchange_and_host_key(self):
        for kex in KEX:
            for host_key in HOST_KEYS:
                with self.subTest(kex=kex, host_key=host_key):
                    result = self.ssh('echo ok', 'ed25519', f'KexAlgorithms={kex}', f'HostKeyAlgorithms={host_key}')
                    self.assertEqual((result.returncode, result.stdout), (0, b'ok\n'), result.stderr)

    def test_every_cipher_and_mac(self):
        suites = [('chacha20-poly1305@openssh.com', None)] + [(cipher, mac) for cipher in CIPHERS for mac in MACS]
        for cipher, mac in suites:
            with self.subTest(cipher=cipher, mac=mac):
                extra = [f'Ciphers={cipher}'] + ([f'MACs={mac}'] if mac else [])
                result = self.ssh('echo ok', 'ed25519', *extra)
                self.assertEqual((result.returncode, result.stdout), (0, b'ok\n'), result.stderr)

    def test_public_keys_passwords_and_refusals(self):
        for key in self.keys:
            with self.subTest(key=key):
                self.assertEqual(self.ssh('echo ok', key).stdout, b'ok\n')
        self.assertEqual(self.ssh('echo ok', 'rsa', 'PubkeyAcceptedAlgorithms=rsa-sha2-256').stdout, b'ok\n')
        self.assertEqual(self.ssh('echo ok', self.stranger).returncode, 255)
        for password, expected in (('correct horse', 0), ('wrong', 255)):
            with self.subTest(password=password):
                options = self.options(None, 'PreferredAuthentications=password', 'NumberOfPasswordPrompts=1')
                result = subprocess.run(['ssh', *options, 'user@127.0.0.1', 'echo ok'], capture_output=True,
                    stdin=subprocess.DEVNULL, timeout=60, env=dict(os.environ, SSH_ASKPASS=str(self.askpass),
                    SSH_ASKPASS_REQUIRE='force', SSHD_TEST_PASSWORD=password, DISPLAY='none'))
                self.assertEqual(result.returncode, expected, result.stderr)

    def test_exit_status_and_large_streams_across_rekeying(self):
        self.assertEqual(self.ssh('exit 7').returncode, 7)
        data = os.urandom(3 * 1024 * 1024)
        for cipher in ('chacha20-poly1305@openssh.com', 'aes128-ctr'):
            with self.subTest(cipher=cipher):
                result = self.ssh('cat', 'ed25519', f'Ciphers={cipher}', 'RekeyLimit=1M', input=data, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(hashlib.sha256(result.stdout).digest(), hashlib.sha256(data).digest())

    def test_channels_share_one_connection(self):
        control = ['ControlMaster=auto', f'ControlPath={self.stage}/mux', 'ControlPersist=20']
        self.assertEqual(self.ssh('echo first', 'ed25519', *control).stdout, b'first\n')
        running = [subprocess.Popen(['ssh', *self.options('ed25519', *control), 'user@127.0.0.1',
                                     f'sleep 1; echo {index}'], stdout=subprocess.PIPE) for index in range(3)]
        self.assertEqual([process.communicate(timeout=60)[0] for process in running], [b'0\n', b'1\n', b'2\n'])
        subprocess.run(['ssh', *self.options('ed25519', *control), '-O', 'exit', 'user@127.0.0.1'],
                       capture_output=True, timeout=30)

    def test_sftp_and_scp_transfer_files_and_trees(self):
        local = self.stage / 'local'
        (local / 'tree/inner').mkdir(parents=True)
        payload = os.urandom(2 * 1024 * 1024 + 123)
        (local / 'big.bin').write_bytes(payload)
        (local / 'tree/a.txt').write_text('a\n')
        (local / 'tree/inner/empty').write_bytes(b'')
        (local / 'tree/inner/b.bin').write_bytes(payload[:70001])
        batch = '\n'.join(['put big.bin', 'mkdir made', 'rename big.bin made/moved.bin', 'ls -l made',
                           'get made/moved.bin back.bin', 'rm made/moved.bin', 'rmdir made', 'ls -la']) + '\n'
        result = subprocess.run(['sftp', *self.options(), '-b', '-', 'user@127.0.0.1'], input=batch.encode(), cwd=local,
                                capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual((local / 'back.bin').read_bytes(), payload)
        self.assertEqual(sorted(path.name for path in self.files.iterdir()), [])
        scp = ['scp', *self.options()]
        subprocess.run([*scp, '-r', str(local / 'tree'), 'user@127.0.0.1:tree'], check=True, timeout=120)
        subprocess.run([*scp, '-r', 'user@127.0.0.1:tree', str(local / 'copy')], check=True, timeout=120)
        listing = lambda top: sorted((str(path.relative_to(top)), path.read_bytes() if path.is_file() else None)
                                     for path in top.rglob('*'))
        self.assertEqual(listing(local / 'copy'), listing(local / 'tree'))
        self.assertEqual(listing(self.files / 'tree'), listing(local / 'tree'))

    def test_slow_link_with_every_cipher_and_mac(self):
        """A link that takes a little at a time leaves the send buffer nearly
        full; no packet the server adds on its own may overflow it."""
        server, port = self.start_server(HOST_SSHD_TRICKLE='1440')
        self.addCleanup(server.wait, 10)
        self.addCleanup(server.terminate)
        payload = os.urandom(300000)
        (self.files / 'slow.bin').write_bytes(payload)
        self.addCleanup((self.files / 'slow.bin').unlink)
        suites = [('chacha20-poly1305@openssh.com', None)] + [(cipher, mac) for cipher in CIPHERS for mac in MACS]
        for cipher, mac in suites:
            with self.subTest(cipher=cipher, mac=mac):
                extra = [f'Ciphers={cipher}'] + ([f'MACs={mac}'] if mac else [])
                target = self.stage / 'slow-copy.bin'
                target.unlink(missing_ok=True)
                result = subprocess.run(['sftp', *self.options('ed25519', *extra, 'BatchMode=yes', port=port),
                                         f'user@127.0.0.1:/slow.bin', str(target)], capture_output=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(target.read_bytes(), payload)
                # A command's output, then the three packets that end its channel.
                result = subprocess.run(['ssh', *self.options('ed25519', *extra, 'BatchMode=yes', port=port),
                                         'user@127.0.0.1', 'head -c 100000 /dev/zero; exit 3'],
                                        capture_output=True, stdin=subprocess.DEVNULL, timeout=120)
                self.assertEqual((result.returncode, len(result.stdout)), (3, 100000), result.stderr)
        self.assertIsNone(server.poll(), 'the slow server died')


if __name__ == '__main__':
    unittest.main()
