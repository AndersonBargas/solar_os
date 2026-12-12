from __future__ import annotations

import importlib.util
import socket
import time
import unittest
from pathlib import Path

CLIENT_PATH = Path(__file__).with_name("telnet_probe_client.py")
spec = importlib.util.spec_from_file_location("telnet_probe_client", CLIENT_PATH)
client_module = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(client_module)


class FakeSocket:
    def __init__(self, incoming: bytes = b""):
        self.incoming = bytearray(incoming)
        self.sent = bytearray()

    def recv(self, _size: int) -> bytes:
        if not self.incoming:
            return b""
        data = bytes(self.incoming)
        self.incoming.clear()
        return data

    def sendall(self, payload: bytes) -> None:
        self.sent.extend(payload)

    def shutdown(self, *_args) -> None:
        pass

    def close(self) -> None:
        pass


def make_client(ttype: str = "xterm", incoming: bytes = b"") -> client_module.TelnetProbeClient:
    client = client_module.TelnetProbeClient.__new__(client_module.TelnetProbeClient)
    client.sock = FakeSocket(incoming)
    client.ttype = ttype
    client.timeout = 1.0
    client.m = client_module.Metrics(ttype=ttype)
    client.iac = False
    client.verb = None
    client.sb = False
    client.sb_opt = None
    client.sb_data = bytearray()
    client.raw = bytearray()
    client.data = bytearray()
    client.replied = set()
    client.start = time.monotonic()
    return client


class TelnetProbeClientTest(unittest.TestCase):
    def test_fragmented_da_is_counted_once(self):
        c = make_client()
        c.feed(b"\x1b[")
        c.feed(b"c")
        c.answer_probes()
        self.assertEqual(c.m.da_received, 1)
        self.assertEqual(c.m.dsr_received, 0)
        self.assertEqual(c.m.da_replies, 1)
        self.assertEqual(bytes(c.sock.sent), client_module.DA_REPLY)

    def test_multiple_probes_in_one_packet(self):
        c = make_client()
        c.feed(b"\x1b[c\x1b[6n")
        c.answer_probes()
        self.assertEqual(c.m.da_received, 1)
        self.assertEqual(c.m.dsr_received, 1)
        self.assertEqual(c.m.da_replies, 1)
        self.assertEqual(c.m.dsr_replies, 1)
        self.assertEqual(bytes(c.sock.sent), client_module.DA_REPLY + client_module.DSR_REPLY)

    def test_raw_transcript_is_separate_from_parsed_data(self):
        incoming = b"\xff\xfb\x01user@sticky:/ "
        c = make_client(incoming=incoming)
        self.assertTrue(c.read_until(time.monotonic() + 1.0, 1))
        self.assertEqual(c.prompt_count(), 1)
        self.assertEqual(bytes(c.raw), incoming)
        self.assertEqual(bytes(c.data), b"user@sticky:/ ")
        self.assertNotEqual(bytes(c.raw), bytes(c.data))

    def test_early_ttype_is_announced_before_server_do(self):
        c = make_client()
        c.announce_ttype_early()
        expected = (bytes((client_module.IAC, client_module.WILL, client_module.OPT_TTYPE))
                    + bytes((client_module.IAC, client_module.SB, client_module.OPT_TTYPE,
                             client_module.TTYPE_IS)) + b"xterm"
                    + bytes((client_module.IAC, client_module.SE)))
        self.assertEqual(bytes(c.sock.sent), expected)
        self.assertTrue(c.m.ttype_sent)
        self.assertEqual(client_module.requested_profile("xterm"), "auto")
        self.assertEqual(client_module.requested_profile("vt100"), "vt100")
        self.assertEqual(client_module.requested_profile("dumb"), "dumb")

    def test_ttype_negotiation_fragmented_across_packets(self):
        c = make_client()
        c.feed(bytes((client_module.IAC, client_module.DO, client_module.OPT_TTYPE)))
        self.assertEqual(bytes(c.sock.sent), bytes((client_module.IAC, client_module.WILL, client_module.OPT_TTYPE)))
        c.sock.sent.clear()
        c.feed(bytes((client_module.IAC, client_module.SB, client_module.OPT_TTYPE)))
        c.feed(bytes((client_module.TTYPE_SEND, client_module.IAC, client_module.SE)))
        expected = (bytes((client_module.IAC, client_module.SB, client_module.OPT_TTYPE, client_module.TTYPE_IS))
                    + b"xterm" + bytes((client_module.IAC, client_module.SE)))
        self.assertEqual(bytes(c.sock.sent), expected)
        self.assertTrue(c.m.ttype_sent)

    def test_final_and_old_verdicts_are_distinct(self):
        final = client_module.Metrics(ttype="xterm", connected=True,
            da_received=1, da_replies=1, dsr_received=1, dsr_replies=1,
            prompt_seen=True, command_sent=True, command_prompt_seen=True)
        self.assertEqual(client_module.expected_failures(final, "xterm", "final"), [])
        old = client_module.Metrics(ttype="xterm", connected=True)
        self.assertEqual(client_module.expected_failures(
            old, "xterm", "old", "dumb", "auto"), [])
        self.assertIn("initial prompt not delivered",
                      client_module.expected_failures(old, "xterm", "final", "dumb", "auto"))
        self.assertTrue(any("server profile not confirmed" in f
                            for f in client_module.expected_failures(old, "xterm", "old")))
        self.assertTrue(any("does not match expected" in f
                            for f in client_module.expected_failures(
                                old, "vt100", "old", "dumb", "auto")))
        self.assertTrue(any("requested profile" in f
                            for f in client_module.expected_failures(
                                old, "xterm", "old", "dumb", "vt100")))


if __name__ == "__main__":
    unittest.main()
