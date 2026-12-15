import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pcaptools.cli import main
from tests import builders as b

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class CliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.cap = self.path("t.pcap")
        self.data = b.pcap(b.conversation(b"GET /secret.docx", b"200 OK password=hunter2"))
        with open(self.cap, "wb") as handle:
            handle.write(self.data)

    def path(self, name):
        return os.path.join(self.tmp, name)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def test_flows(self):
        code, out, _ = self.run_cli("flows", self.cap)
        self.assertEqual(code, 0)
        self.assertIn("10.0.0.1:50000 -> 10.0.0.2:80", out)

    def test_strings_text(self):
        code, out, _ = self.run_cli("strings", self.cap, "--port", "80")
        self.assertEqual(code, 0)
        self.assertIn("CLIENT -> SERVER: 16 bytes", out)
        self.assertIn("@0        GET /secret.docx", out)
        self.assertIn("password=hunter2", out)

    def test_grep_direction_json(self):
        code, out, _ = self.run_cli("strings", self.cap, "--grep", "password",
                                    "--direction", "s2c", "--json")
        self.assertEqual(code, 0)
        direction, = json.loads(out)["flows"][0]["directions"]
        self.assertEqual(direction["direction"], "s2c")
        self.assertEqual(direction["strings"], [
            {"offset": 0, "encoding": "ascii", "text": "200 OK password=hunter2"}])

    def test_filters_that_match_nothing(self):
        for args in (("--port", "9999"), ("--ip", "192.0.2.1")):
            code, _, err = self.run_cli("strings", self.cap, *args)
            self.assertEqual(code, 1)
            self.assertIn("No TCP flow matched", err)

    def test_bad_arguments(self):
        for args in (("--grep", "("), ("--min-len", "0"), ("--ip", "nonsense")):
            code, _, err = self.run_cli("strings", self.cap, *args)
            self.assertEqual(code, 2, args)
            self.assertNotIn("Traceback", err)

    def test_missing_file(self):
        code, _, err = self.run_cli("flows", self.path("nope.pcap"))
        self.assertEqual(code, 2)
        self.assertIn("nope.pcap", err)

    def test_out_file_and_refuses_to_overwrite_capture(self):
        code, _, _ = self.run_cli("strings", self.cap, "--out", self.path("o.txt"))
        self.assertEqual(code, 0)
        with open(self.path("o.txt"), encoding="utf-8") as handle:
            self.assertIn("hunter2", handle.read())
        code, _, _ = self.run_cli("strings", self.cap, "--out", self.cap)
        self.assertEqual(code, 2)
        with open(self.cap, "rb") as handle:
            self.assertEqual(handle.read(), self.data)

    def test_dump(self):
        out_dir = self.path("out")
        code, _, _ = self.run_cli("dump", self.cap, "--direction", "c2s", "--out-dir", out_dir)
        self.assertEqual(code, 0)
        name, = os.listdir(out_dir)
        self.assertEqual(name, "flow0001_10.0.0.1_50000-10.0.0.2_80_c2s.bin")
        with open(os.path.join(out_dir, name), "rb") as handle:
            self.assertEqual(handle.read(), b"GET /secret.docx")
        code, _, err = self.run_cli("dump", self.cap, "--direction", "c2s", "--out-dir", out_dir)
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        code, _, _ = self.run_cli("dump", self.cap, "--out-dir", out_dir, "--force")
        self.assertEqual(code, 0)

    def test_wrapper_and_module_entry_points(self):
        for command in (["stream_strings.py"], ["-m", "pcaptools", "strings"]):
            done = subprocess.run([sys.executable] + command + [self.cap], cwd=ROOT,
                                  capture_output=True, text=True)
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("hunter2", done.stdout)

    def test_utf16_le_and_be_cli_options(self):
        payload = (
            b"\x01" + "LittleEnd".encode("utf-16le")
            + b"\x02" + "BigEndian".encode("utf-16be")
        )
        utf16_cap = self.path("utf16.pcap")
        with open(utf16_cap, "wb") as handle:
            handle.write(b.pcap(b.conversation(payload, b"ok")))

        code, out, _ = self.run_cli("strings", utf16_cap, "--direction", "c2s",
                                    "--encoding", "utf16")
        self.assertEqual(code, 0)
        self.assertIn("[utf16le] LittleEnd", out)
        self.assertIn("[utf16be] BigEndian", out)

        code, out, _ = self.run_cli("strings", utf16_cap, "--direction", "c2s",
                                    "--encoding", "utf16be", "--min-len", "9", "--json")
        self.assertEqual(code, 0)
        strings = json.loads(out)["flows"][0]["directions"][0]["strings"]
        self.assertEqual(strings, [{"offset": 20, "encoding": "utf16be", "text": "BigEndian"}])

        code, out, _ = self.run_cli("strings", utf16_cap, "--direction", "c2s",
                                    "--encoding", "utf16le", "--min-len", "9", "--json")
        self.assertEqual(code, 0)
        strings = json.loads(out)["flows"][0]["directions"][0]["strings"]
        self.assertEqual(strings, [{"offset": 1, "encoding": "utf16le", "text": "LittleEnd"}])

    def test_flows_shows_signature_preview_and_entropy(self):
        c2 = ("10.0.0.1", 50001)
        s2 = ("10.0.0.2", 443)
        tls_blob = b"\x16\x03\x03\x01\x00" + bytes(range(256))
        frames = b.conversation(b"GET /secret.docx HTTP/1.1\r\n", b"HTTP/1.1 200 OK\r\n") + [
            b.frame(c2, s2, 100, b.SYN),
            b.frame(s2, c2, 200, b.SYN | b.ACK),
            b.frame(c2, s2, 101, b.ACK | b.PSH, tls_blob),
        ]
        cap = self.path("triage.pcap")
        with open(cap, "wb") as handle:
            handle.write(b.pcap(frames))

        code, out, _ = self.run_cli("flows", cap)
        self.assertEqual(code, 0)
        self.assertIn('[HTTP] "GET /secret.docx HTTP/1.1"', out)
        self.assertIn("[TLS, high-entropy", out)

    def test_flow_selector_preserves_numbers_across_empty_flows(self):
        c1, s1 = ("10.0.0.1", 50001), ("10.0.0.2", 80)
        c2, s2 = ("10.0.0.1", 50002), ("10.0.0.2", 80)
        c3, s3 = ("10.0.0.1", 50003), ("10.0.0.2", 80)
        frames = [
            b.frame(c1, s1, 100, b.SYN),
            b.frame(c1, s1, 101, b.ACK | b.PSH, b"first-flow-data"),
            b.frame(c2, s2, 200, b.SYN),  # FLOW 2: handshake only, no payload
            b.frame(c3, s3, 300, b.SYN),
            b.frame(c3, s3, 301, b.ACK | b.PSH, b"third-flow-data"),
        ]
        cap = self.path("multi.pcap")
        with open(cap, "wb") as handle:
            handle.write(b.pcap(frames))

        code, out, _ = self.run_cli("strings", cap, "--flow", "3")
        self.assertEqual(code, 0)
        self.assertIn("FLOW 3", out)
        self.assertIn("third-flow-data", out)
        self.assertNotIn("first-flow-data", out)

        code, out, _ = self.run_cli("strings", cap, "--flow", "1,3")
        self.assertEqual(code, 0)
        self.assertIn("first-flow-data", out)
        self.assertIn("third-flow-data", out)

        out_dir = self.path("dump_f3")
        code, _, _ = self.run_cli("dump", cap, "--flow", "3", "--out-dir", out_dir)
        self.assertEqual(code, 0)
        name, = os.listdir(out_dir)
        self.assertTrue(name.startswith("flow0003_"))

        for bad in ("0", "3-1", "abc", ""):
            code, _, err = self.run_cli("strings", cap, "--flow", bad)
            self.assertEqual(code, 2, bad)
            self.assertNotIn("Traceback", err)

    def test_interleave_conversation_order_text_and_json(self):
        c, s = b.CLIENT, ("10.0.0.2", 21)
        frames = [
            b.frame(c, s, 1000, b.SYN),
            b.frame(s, c, 5000, b.SYN | b.ACK),
            b.frame(c, s, 1001, b.ACK | b.PSH, b"USER "),
            b.frame(c, s, 1006, b.ACK | b.PSH, b"admin\r\n"),
            b.frame(s, c, 5001, b.ACK | b.PSH, b"331 Password required\r\n"),
            b.frame(c, s, 1013, b.ACK | b.PSH, b"PASS hunter2\r\n"),
            b.frame(s, c, 5024, b.ACK | b.PSH, b"230 Login ok\r\n"),
        ]
        cap = self.path("ftp.pcap")
        with open(cap, "wb") as handle:
            handle.write(b.pcap(frames))

        code, out, _ = self.run_cli("strings", cap, "--interleave")
        self.assertEqual(code, 0)
        self.assertIn("CONVERSATION", out)
        lines = [line.strip() for line in out.splitlines() if line.strip().startswith((">>>", "<<<"))]
        self.assertEqual(lines, [
            ">>> @0        USER admin",
            "<<< @0        331 Password required",
            ">>> @12       PASS hunter2",
            "<<< @23       230 Login ok",
        ])

        code, out, _ = self.run_cli("strings", cap, "--interleave", "--json")
        self.assertEqual(code, 0)
        flow_json = json.loads(out)["flows"][0]
        self.assertEqual(flow_json["interleaved"], [
            {"direction": "c2s", "offset": 0, "encoding": "ascii", "text": "USER admin"},
            {"direction": "s2c", "offset": 0, "encoding": "ascii", "text": "331 Password required"},
            {"direction": "c2s", "offset": 12, "encoding": "ascii", "text": "PASS hunter2"},
            {"direction": "s2c", "offset": 23, "encoding": "ascii", "text": "230 Login ok"},
        ])

    def test_bundled_demo_pcap_walkthrough(self):
        demo = os.path.join(ROOT, "samples", "demo.pcap")
        self.assertTrue(os.path.isfile(demo))

        code, out, _ = self.run_cli("flows", demo)
        self.assertEqual(code, 0)
        self.assertIn('[HTTP] "GET /reports/q4-budget.docx HTTP/1.1"', out)
        self.assertIn("[TLS, high-entropy", out)

        code, out, _ = self.run_cli("strings", demo, "--flow", "3")
        self.assertEqual(code, 0)
        self.assertIn(r"[utf16le] C:\Users\analyst\secret.kdbx", out)
        self.assertIn("[utf16be] cmd:exfil-stage2", out)
        self.assertIn("8 bytes missing from capture, zero-filled", out)

        code, out, _ = self.run_cli("strings", demo, "--flow", "2", "--interleave")
        self.assertEqual(code, 0)
        self.assertIn("<<< @0        220 demo-ftp ready", out)
        self.assertIn(">>> @0        USER analyst", out)
        self.assertIn(">>> @14       PASS hunter2", out)

    def test_ip_and_port_filters_preserve_global_flow_numbers(self):
        demo = os.path.join(ROOT, "samples", "demo.pcap")

        code, out, _ = self.run_cli("flows", demo, "--port", "4444")
        self.assertEqual(code, 0)
        self.assertIn("FLOW 3 ", out)
        self.assertNotIn("FLOW 1 ", out)

        code, out, _ = self.run_cli("strings", demo, "--port", "21", "--flow", "2", "--interleave")
        self.assertEqual(code, 0)
        self.assertIn("FLOW 2 ", out)
        self.assertIn("USER analyst", out)

        code, out, _ = self.run_cli("strings", demo, "--ip", "10.0.0.30", "--json")
        self.assertEqual(code, 0)
        flows_json = json.loads(out)["flows"]
        self.assertEqual(len(flows_json), 1)
        self.assertEqual(flows_json[0]["flow"], 3)

        out_dir = self.path("dump_global")
        code, _, _ = self.run_cli("dump", demo, "--port", "4444", "--direction", "c2s", "--out-dir", out_dir)
        self.assertEqual(code, 0)
        name, = os.listdir(out_dir)
        self.assertTrue(name.startswith("flow0003_"), name)


if __name__ == "__main__":
    unittest.main()
