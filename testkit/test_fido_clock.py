"""Offline regressions for fido_clock. The only SSH process here uses -G."""
import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import redirect_stdout, redirect_stderr
import hashlib
import io
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import fido_clock as clock
from correlate_owner_window import calibration


def field(value):
    return len(value).to_bytes(4, "big") + value


def fingerprint(blob):
    return "SHA256:" + base64.b64encode(hashlib.sha256(blob).digest()).decode().rstrip("=")


def fixture(directory):
    known = directory / "dedicated host keys"
    identity = directory / "security key.handle"
    host_blob = field(clock.HOST_KEY) + field(bytes(range(32)))
    sk_blob = field(clock.SK) + field(bytes(reversed(range(32)))) + field(b"ssh:offline-test")
    known.write_bytes(b"fixture.invalid " + clock.HOST_KEY + b" " + base64.b64encode(host_blob) + b"\n")
    identity.with_name(identity.name + ".pub").write_bytes(clock.SK + b" " + base64.b64encode(sk_blob) + b" test\n")
    # Only the public part of the OpenSSH envelope is examined. No real key material.
    envelope = (b"openssh-key-v1\0" + field(b"none") + field(b"none") + field(b"") +
                (1).to_bytes(4, "big") + field(sk_blob) + field(b"synthetic"))
    identity.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" + base64.b64encode(envelope) +
                         b"\n-----END OPENSSH PRIVATE KEY-----\n")
    return argparse.Namespace(host="192.0.2.1", host_key_alias="fixture.invalid", user="TestUser", port=2222,
                              known_hosts=known, identity=identity, host_fingerprint=fingerprint(host_blob),
                              fido_fingerprint=fingerprint(sk_blob))


PEER = """import sys,time
print("ready", flush=True)
for line in sys.stdin:
    if line.strip() != "sample":
        sys.exit(9)
    print(time.time_ns(), flush=True)
"""


def peer(source=PEER):
    return [sys.executable, "-IBSu", "-c", source]


def gate(directory, digest):
    stage = directory / "signal.new"
    stage.write_bytes(digest)
    stage.rename(directory / "clock-after.go")


class CommandTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        # Exercise path aliases even on hosts whose temporary directory has no 8.3 name.
        child = self.directory / "child"
        child.mkdir()
        self.opts = fixture(child / "..")

    def test_only_selected_identity_and_options(self):
        with mock.patch.dict(os.environ, dict.fromkeys(("SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_PKCS11_HELPER"), "discard")):
            args, env = clock.ssh_command(self.opts, "synthetic-ssh")
        self.assertEqual(args[1:6], ["-T", "-F", "none", "-i", str(self.opts.identity.resolve(strict=True))])
        self.assertEqual(args[-7:], ["-p", "2222", "-l", "TestUser", "--", "192.0.2.1", clock.REMOTE])
        self.assertEqual(args.count("-i"), 1)
        self.assertFalse({"SSH_AUTH_SOCK", "SSH_ASKPASS", "SSH_SK_PROVIDER", "SSH_SK_HELPER", "SSH_PKCS11_HELPER"} & env.keys())
        self.assertEqual(env["SSH_ASKPASS_REQUIRE"], "never")
        self.assertEqual(env["CLOCK_KNOWN_HOSTS"], str(self.opts.known_hosts.resolve(strict=True)))
        for value in ("ControlMaster=no", "IdentityAgent=none", "PasswordAuthentication=no", "ForwardAgent=no",
                      "CertificateFile=none", "PubkeyAcceptedAlgorithms=sk-ssh-ed25519@openssh.com"):
            self.assertIn(value, args)

    def test_pins_raw_public_fields_and_dedicated_files(self):
        for attr in ("host_fingerprint", "fido_fingerprint"):
            with self.subTest(attr=attr), mock.patch.object(self.opts, attr, fingerprint(b"other")):
                with self.assertRaisesRegex(clock.ClockError, "public-key-pin-mismatch"):
                    clock.ssh_command(self.opts, "unused")
        public_path = self.opts.identity.with_name(self.opts.identity.name + ".pub")
        fake = field(clock.HOST_KEY) + field(bytes(32))
        public_path.write_bytes(clock.SK + b" " + base64.b64encode(fake))
        with mock.patch.object(self.opts, "fido_fingerprint", fingerprint(fake)):
            with self.assertRaisesRegex(clock.ClockError, "invalid-public-key-blob"):
                clock.ssh_command(self.opts, "unused")
        self.opts = fixture(self.directory)
        self.opts.known_hosts.write_bytes(self.opts.known_hosts.read_bytes() * 2)
        with self.assertRaisesRegex(clock.ClockError, "public-key-record-mismatch"):
            clock.ssh_command(self.opts, "unused")

    def test_other_handle_and_ambiguous_options(self):
        for attr, value in (("host", "-V"), ("host_key_alias", "*"), ("user", "root"), ("port", 0), ("port", 65536)):
            with self.subTest(attr=attr), mock.patch.object(self.opts, attr, value), self.assertRaises(clock.ClockError):
                clock.ssh_command(self.opts, "unused")
        handle = self.opts.identity
        body = base64.b64decode(handle.read_bytes().splitlines()[1])
        handle.write_bytes(b"-----BEGIN OPENSSH PRIVATE KEY-----\n" +
                           base64.b64encode(body.replace(b"ssh:offline-test", b"ssh:another-test")) +
                           b"\n-----END OPENSSH PRIVATE KEY-----")
        with self.assertRaisesRegex(clock.ClockError, "fido-identity-mismatch"):
            clock.ssh_command(self.opts, "unused")

    @unittest.skipUnless(os.name == "nt", "requires Windows system OpenSSH")
    def test_windows_openssh_offline_effective_configuration(self):
        args, env = clock.ssh_command(self.opts, clock.system_ssh_path())
        result = subprocess.run([args[0], "-G", *args[1:-1]], env=env, stdin=subprocess.DEVNULL,
                                capture_output=True, check=True, timeout=8)
        entries = {}
        for line in result.stdout.decode().splitlines():
            key, _, value = line.partition(" ")
            entries.setdefault(key, []).append(value)
        wanted = {"hostkeyalias": self.opts.host_key_alias, "hostname": self.opts.host, "user": self.opts.user,
                  "port": "2222", "identitiesonly": "yes", "identityagent": "none", "controlmaster": "false",
                  "controlpersist": "no", "forwardagent": "no", "stricthostkeychecking": "true",
                  "hostkeyalgorithms": "ssh-ed25519", "pubkeyacceptedalgorithms": clock.SK.decode(),
                  "preferredauthentications": "publickey", "requesttty": "false", "globalknownhostsfile": "none",
                  "passwordauthentication": "no", "kbdinteractiveauthentication": "no"}
        for k, v in wanted.items():
            self.assertEqual(entries.get(k), [v], k)
        self.assertEqual([Path(v) for v in entries["identityfile"]], [self.opts.identity.resolve(strict=True)])
        self.assertEqual([Path(v) for v in entries["userknownhostsfile"]], [self.opts.known_hosts.resolve(strict=True)])

    @unittest.skipUnless(os.name == "nt", "requires Windows console API")
    def test_redirected_windows_stderr_has_no_interactive_console(self):
        # Only the console check runs in the child. No SSH command is constructed.
        code = ("import sys; sys.path.insert(0,sys.argv[1]); import fido_clock as f\n"
                "try: f.system_ssh()\n"
                "except f.ClockError as e: sys.exit(0 if str(e)=='windows-console-required' else 1)\n"
                "sys.exit(1)\n")
        result = subprocess.run([sys.executable, "-IBS", "-c", code, str(Path(__file__).resolve().parent)],
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0)

    def test_cli_fails_closed_without_a_trusted_console(self):
        args = ["--host", self.opts.host, "--user", self.opts.user, "--host-key-alias", self.opts.host_key_alias,
                "--known-hosts", str(self.opts.known_hosts), "--identity", str(self.opts.identity),
                "--host-fingerprint", self.opts.host_fingerprint, "--fido-fingerprint", self.opts.fido_fingerprint,
                "--run-dir", str(self.directory)]
        text = io.StringIO()
        with mock.patch.object(clock, "system_ssh", side_effect=clock.ClockError("windows-console-required")), \
                mock.patch.object(subprocess, "Popen", side_effect=AssertionError), redirect_stderr(text):
            self.assertEqual(clock.main(args), 1)
        self.assertIn("windows-console-required", text.getvalue())
        self.assertNotIn(self.opts.host, text.getvalue())
        self.assertNotIn(str(self.directory), text.getvalue())


class SessionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.before = self.directory / "clock-before.json"
        self.after = self.directory / "clock-after.json"
        quiet = redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def wait_before(self, future):
        deadline = time.monotonic() + 8
        while not self.before.exists():
            if future.done():
                future.result()
                self.fail("collector stopped before publishing")
            if time.monotonic() >= deadline:
                self.fail("before file not published")
            time.sleep(.01)
        return hashlib.sha256(self.before.read_bytes()).hexdigest().encode()

    def test_one_process_nine_pairs_and_exclusive_start(self):
        with ThreadPoolExecutor(1) as pool:
            future = pool.submit(clock.collect, self.directory, peer(), None, 12)
            digest = self.wait_before(future)
            with mock.patch.object(subprocess, "Popen", side_effect=AssertionError):
                with self.assertRaises((clock.ClockError, PermissionError)):
                    clock.collect(self.directory, [], None)
            gate(self.directory, digest + b"\r\n")
            future.result(timeout=8)
        first, last = (json.loads(path.read_bytes()) for path in (self.before, self.after))
        for report in (first, last):
            self.assertEqual(len(report["samples"]), 9)
            low, high, _, _ = calibration(report)
            self.assertLessEqual(low, 0)
            self.assertGreaterEqual(high, 0)
        self.assertLessEqual(calibration(first)[3], calibration(last)[2])
        self.assertFalse((self.directory / "clock-active.lock").exists())

    def test_immediate_valid_gate_at_actual_publication(self):
        link = os.link
        def at_link(source, destination):
            link(source, destination)
            if destination == self.before:
                gate(self.directory, hashlib.sha256(self.before.read_bytes()).hexdigest().encode())
        with mock.patch.object(os, "link", side_effect=at_link):
            clock.collect(self.directory, peer(), None, 8)
        self.assertTrue(self.after.is_file())

    def test_early_gate_and_stale_directory(self):
        (self.directory / "clock-after.go").write_bytes(b"")
        with mock.patch.object(subprocess, "Popen", side_effect=AssertionError):
            with self.assertRaisesRegex(clock.ClockError, "fresh-clock-run-required"):
                clock.collect(self.directory, [], None)
        (self.directory / "clock-after.go").unlink()
        link = os.link
        def early(source, destination):
            if destination == self.before:
                gate(self.directory, b"")
            link(source, destination)
        with mock.patch.object(os, "link", side_effect=early):
            with self.assertRaisesRegex(clock.ClockError, "after-gate-digest-mismatch"):
                clock.collect(self.directory, peer(), None, 8)
        self.assertFalse(self.after.exists())

    def test_foreign_signal_nonzero_exit_and_trailing_output(self):
        for source, signal, reason in ((PEER, b"0"*64, "after-gate-digest-mismatch"),
                                      (PEER + "\nsys.exit(17)", None, "ssh-clock-exit"),
                                      (PEER + '\nprint("extra")', None, "unexpected-clock-output")):
            with self.subTest(reason=reason), ThreadPoolExecutor(1) as pool:
                future = pool.submit(clock.collect, self.directory, peer(source), None, 10)
                digest = self.wait_before(future)
                gate(self.directory, digest if signal is None else signal)
                with self.assertRaisesRegex(clock.ClockError, reason):
                    future.result(timeout=8)
                self.assertFalse(self.after.exists())
                self.before.unlink()
                (self.directory / "clock-after.go").unlink()

    def test_missing_peer_ready_and_deadline(self):
        for source, duration, reason in (("pass", 8, "guest-clock-not-ready"),
                                        ("import time; time.sleep(20)", .15, "clock-reply-timeout")):
            with self.subTest(reason=reason), self.assertRaisesRegex(clock.ClockError, reason):
                clock.collect(self.directory, peer(source), None, duration)
            self.assertFalse(self.before.exists())


class ClockTests(unittest.TestCase):
    ORIGIN = 1_800_000_000_000_000_000

    def simulate(self, send, replies=None, previous=(0, 0), deltas=None):
        replies = send if replies is None else replies
        inbox = queue.Queue()
        for value in replies:
            inbox.put(str(self.ORIGIN + value).encode())
        values = [self.ORIGIN + value + edge for value in send for edge in (0, 5)]
        deltas = deltas if deltas is not None else [e for x in range(9) for e in (10*x,10*x+5)]
        with mock.patch.object(clock.time, "time_ns", side_effect=values), \
                mock.patch.object(clock.time, "monotonic_ns", side_effect=deltas):
            return clock.measure(argparse.Namespace(stdin=io.BytesIO()), inbox, time.monotonic()+2, *previous)

    def test_rtt_step_and_intersection(self):
        samples = list(range(0,90,10))
        self.assertEqual(calibration(self.simulate(samples))[:2], (-5, 0))
        with self.assertRaisesRegex(clock.ClockError, "clock-stepped-backwards"):
            self.simulate([0,2,*samples[2:]])
        with self.assertRaisesRegex(clock.ClockError, "clock-stepped-backwards"):
            self.simulate(samples, [0,-1,*samples[2:]])
        for previous in ((self.ORIGIN+2,0),(0,self.ORIGIN+2)):
            with self.assertRaisesRegex(clock.ClockError, "clock-stepped-backwards"):
                self.simulate(samples, previous=previous)
        with self.assertRaisesRegex(clock.ClockError, "invalid-clock-sample"):
            self.simulate(samples, deltas=[0,2_000_006])
        with self.assertRaisesRegex(clock.ClockError, "clock-offset-intervals-disagree"):
            self.simulate(samples, [*samples[:-1], samples[-1]+20])


if __name__ == "__main__":
    unittest.main()
