"""Unit tests for RedLine C2 stream grouping and CLI integration."""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest

from pcaptools.cli import ANSI_BOLD_RED, ANSI_RESET, _red_badge, _use_color, main
from pcaptools.redline import (
    analyze_streams,
    detect_input_kind,
    format_report,
    looks_like_redline,
)
from tests import builders as b

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _nbfx_str(text, tag=b"F\x19"):
    """Encode a string in a synthetic MC-NBFX Chars8TextWithEndElement frame."""
    encoded = text.encode("ascii")
    return tag + bytes([0x99, len(encoded)]) + encoded


def _synthetic_redline_c2s():
    """Build a synthetic RedLine client-to-server binary upload stream."""
    parts = [
        b"\x00\x01\x02net.tcp://198.51.100.25:12432/\x00",
        b"http://tempuri.org/Contract/MSValue1\x00",
        _nbfx_str("Authorization", b"E\x01"),
        _nbfx_str("0123456789abcdef0123456789abcdef", b"E\x02"),
        b"http://tempuri.org/Contract/MSValue2\x00",
        b"http://tempuri.org/Contract/MSValue3\x00",
        _nbfx_str("AABBCCDDEEFF00112233445566778899", b"E\x03"),
        _nbfx_str("(UTC) Coordinated Universal Time", b"E\x04"),
        b"\x89PNG\r\n\x1a\nIHDR\x00\x00IDATx^\x01\x02IEND",
        _nbfx_str("C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\RegSvcs.exe", b"E\x1f"),
        _nbfx_str("analyst", b"E\x21"),
        b"E#\x99" + bytes([len("Windows 10 Pro x64")]) + b"Windows 10 Pro x64",
        _nbfx_str("English (United States)", b"E\x25"),
        _nbfx_str("{Width=1920, Height=1080}", b"E\x27"),
        _nbfx_str("Windows Defender", b"E\x29"),
        _nbfx_str("ID: 100, Name: explorer.exe, CommandLine: C:\\Windows\\Explorer.EXE"),
        _nbfx_str(
            "ID: 404, Name: powershell.exe, CommandLine: "
            "powershell.exe -Command \"& 'C:\\Users\\analyst\\Documents\\loader.ps1'\""
        ),
        _nbfx_str("Total of RAM", b"E\x05"),
        _nbfx_str("16384.00 MB or 17179869184", b"E\x06"),
        _nbfx_str("Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz", b"E\x07"),
        _nbfx_str("Microsoft_[Edge]", b"E\x11"),
        _nbfx_str("Default", b"E\x12"),
        _nbfx_str("https://portal.example.test/login", b"E\x13"),
        _nbfx_str("analyst@example.test", b"E\x14"),
        _nbfx_str("DemoPass!2026", b"E\x15"),
        b"E9E\x05\x99\x07FirefoxE\x0b\x99\x0fdefault-releaseE\x0fEAE\x05\x99\x14https://app.test.netE\x0b\x99\x07analystE\x0f\x99\x08Pass2026\x01",
        b"E9E\x05\x99\x10Microsoft_[Edge]E\x0b\x99\x0fDefault Network"
        b"E;E\x05\x99\x0bexample.comE\x0b\x85E\x0f\x99\x01/E)\x85E+\x8d"
        b"E;E\x05\x99\x0bexample.orgE\x0b\x87E\x0f\x99\x04/appE)\x85E+\x8d",
        _nbfx_str("notes.docx", b"E\x16"),
        _nbfx_str("C:\\Users\\analyst\\Documents\\notes.docx", b"E\x17"),
        b"PK\x03\x04\x14\x00word/document.xml_rels/.rels",
    ]
    return b"".join(parts)


def _synthetic_redline_s2c():
    """Build a synthetic RedLine server-to-client binary C2 config stream."""
    parts = [
        b"http://tempuri.org/Contract/MSValue1Response\x00",
        b"http://tempuri.org/Contract/MSValue2Response\x00",
        _nbfx_str("ScanBrowsers", b"E\x01"),
        _nbfx_str("ScanFilesPaths", b"E\x02"),
        _nbfx_str("%userprofile%\\Desktop|*.txt,*.docx,*seed*|0"),
        _nbfx_str("%userprofile%\\Documents|*.kdbx,*.pdf|1"),
        _nbfx_str("%USERPROFILE%\\AppData\\Local\\Google\\Chrome\\User Data"),
        _nbfx_str("%USERPROFILE%\\AppData\\Local\\Microsoft\\Edge\\User Data"),
        _nbfx_str("%USERPROFILE%\\AppData\\Roaming\\Mozilla\\Firefox"),
        _nbfx_str("%USERPROFILE%\\AppData\\Roaming\\Moonchild Productions\\Pale Moon"),
        _nbfx_str("%USERPROFILE%\\AppData\\Local\\Steam"),
        _nbfx_str("Armory", b"E#"),
        _nbfx_str("%appdata%", b"E%"),
        _nbfx_str("Armory", b"E#"),
        _nbfx_str("*.wallet", b"E%"),
        _nbfx_str("Electrum", b"E#"),
        _nbfx_str("%appdata%", b"E%"),
        _nbfx_str("Electrum\\wallets", b"E#"),
        _nbfx_str("nkbihfbeogaeaoehlefnkodbefgpgknn|Metamask"),
        _nbfx_str("bfnaelmomeimhlpmgjnjophhpkkoljpa|Phantom"),
        _nbfx_str("AWS_ACCESS_KEY_ID"),
        _nbfx_str("AWS_SECRET_ACCESS_KEY"),
        _nbfx_str("GH_TOKEN"),
        _nbfx_str("STRIPE_API_KEY"),
        b"\x01\x01http://tempuri.org/Contract/MSValue3Response\x00",
    ]
    return b"".join(parts)


def _to_wireshark_ascii(data):
    """Simulate Wireshark's ASCII Follow TCP Stream export (non-printables -> '.')."""
    return bytes(byte if 0x20 <= byte <= 0x7E else ord(".") for byte in data)


class RedLineUnitTest(unittest.TestCase):
    def test_analyze_raw_binary_streams(self):
        c2s = _synthetic_redline_c2s()
        s2c = _synthetic_redline_s2c()
        self.assertTrue(looks_like_redline(c2s_bytes=c2s, s2c_bytes=s2c))

        report = analyze_streams(c2s_bytes=c2s, s2c_bytes=s2c)

        # C2 channel
        self.assertEqual(report["c2"]["endpoint"], "198.51.100.25:12432")
        self.assertEqual(report["c2"]["rpc_calls"], ["MSValue1", "MSValue2", "MSValue3"])
        self.assertEqual(report["c2"]["authorization"], "0123456789abcdef0123456789abcdef")
        self.assertIn("ScanBrowsers", report["c2"]["config_tags"])
        self.assertIn("ScanFilesPaths", report["c2"]["config_tags"])

        # Victim fingerprint
        v = report["victim"]
        self.assertEqual(v["hardware_id"], "AABBCCDDEEFF00112233445566778899")
        self.assertEqual(v["timezone"], "(UTC) Coordinated Universal Time")
        self.assertEqual(v["os"], "Windows 10 Pro x64")
        self.assertEqual(v["screen"], "{Width=1920, Height=1080}")
        self.assertEqual(v["cpu"], "Intel(R) Core(TM) i7-10700 CPU @ 2.90GHz")
        self.assertEqual(v["ram"], "16384.00 MB")
        self.assertIn("Windows Defender", v["antivirus"])
        self.assertEqual(v["user_field"], "analyst")
        self.assertEqual(
            v["file_location"],
            "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\RegSvcs.exe",
        )
        self.assertTrue(v["screenshot_present"])
        self.assertIsNone(v["hostname"])

        # Exfiltration targets
        t = report["targets"]
        self.assertEqual(len(t["file_grabber"]), 2)
        self.assertEqual(t["file_grabber"][0]["directory"], "%userprofile%\\Desktop")
        self.assertEqual(t["file_grabber"][0]["patterns"], ["*.txt", "*.docx", "*seed*"])
        self.assertEqual(t["chromium_browsers"], ["Google\\Chrome", "Microsoft\\Edge"])
        self.assertEqual(t["gecko_browsers"], ["Mozilla\\Firefox", "Moonchild Productions\\Pale Moon"])
        self.assertEqual(t["other_apps"], ["Steam"])
        self.assertEqual(t["desktop_wallets"], ["Armory", "Electrum"])
        self.assertIn("*.wallet", t["target_file_patterns"])
        self.assertEqual(t["unique_wallet_extension_ids"], 2)
        self.assertEqual([e["name"] for e in t["browser_wallet_extensions"]], ["Metamask", "Phantom"])
        self.assertEqual(
            t["env_vars"],
            ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN", "STRIPE_API_KEY"],
        )

        # Victim upload
        u = report["upload"]
        self.assertEqual(u["process_count"], 2)
        self.assertEqual(len(u["suspicious_processes"]), 1)
        self.assertEqual(u["suspicious_processes"][0]["name"], "powershell.exe")
        self.assertEqual(len(u["credentials"]), 2)
        self.assertEqual(u["credentials"][0], {
            "browser": "Microsoft_[Edge]",
            "profile": "Default",
            "url": "https://portal.example.test/login",
            "username": "analyst@example.test",
            "password": "DemoPass!2026",
        })
        self.assertEqual(u["credentials"][1], {
            "browser": "Firefox",
            "profile": "default-release",
            "url": "https://app.test.net",
            "username": "analyst",
            "password": "Pass2026",
        })
        self.assertEqual(u["stolen_cookies"], {"Microsoft_[Edge] (Default Network)": 2})
        self.assertEqual(u["stolen_files"], ["C:\\Users\\analyst\\Documents\\notes.docx"])
        self.assertIn("ZIP/OOXML Word document (word/document.xml)", u["embedded_files"])

        text = format_report(report)
        self.assertIn("198.51.100.25:12432", text)
        self.assertIn("Google\\Chrome; Microsoft\\Edge", text)
        self.assertIn("Metamask, Phantom", text)

    def test_analyze_wireshark_ascii_export(self):
        combined = _to_wireshark_ascii(_synthetic_redline_c2s() + _synthetic_redline_s2c())
        report = analyze_streams(c2s_bytes=combined, is_ascii_export=True)
        self.assertEqual(report["c2"]["endpoint"], "198.51.100.25:12432")
        self.assertEqual(report["victim"]["ram"], "16384.00 MB")
        self.assertEqual(report["targets"]["chromium_browsers"], ["Google\\Chrome", "Microsoft\\Edge"])
        self.assertEqual(report["targets"]["other_apps"], ["Steam"])
        self.assertEqual(report["targets"]["desktop_wallets"], ["Armory", "Electrum"])
        self.assertEqual(
            report["targets"]["env_vars"],
            ["AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GH_TOKEN", "STRIPE_API_KEY"],
        )
        self.assertEqual(report["upload"]["stolen_files"], ["C:\\Users\\analyst\\Documents\\notes.docx"])

    def test_non_redline_not_detected(self):
        self.assertFalse(looks_like_redline(
            c2s_bytes=b"GET /index.html HTTP/1.1\r\nHost: example.com\r\n\r\n",
            s2c_bytes=b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi",
        ))

    def test_benign_wcf_and_http_get_blog_not_flagged(self):
        # Legitimate internal .NET WCF service over net.tcp with tempuri.org
        self.assertFalse(looks_like_redline(
            c2s_bytes=b"net.tcp://erp.corp.local:808/OrderService http://tempuri.org/IOrderService/GetOrder",
            s2c_bytes=b"http://tempuri.org/IOrderService/GetOrderResponse <OrderId>1042</OrderId>",
        ))
        # Plaintext HTTP GET downloading an article that mentions RedLine keywords
        self.assertFalse(looks_like_redline(
            c2s_bytes=b"GET /blog/redline-analysis.html HTTP/1.1\r\nHost: blog.example\r\n\r\n",
            s2c_bytes=(
                b"HTTP/1.1 200 OK\r\n\r\n"
                b"RedLine uses http://tempuri.org/ with ScanBrowsers, ScanWallets, "
                b"ScanFilesPaths and %USERPROFILE%\\AppData\\Local\\Google\\Chrome\\User Data."
            ),
        ))

    def test_analyze_http_soap_xml_variant(self):
        c2s = (
            b"POST / HTTP/1.1\r\n"
            b"SOAPAction: \"http://tempuri.org/Endpoint/CheckConnect\"\r\n"
            b"Host: 203.0.113.50:55123\r\n\r\n"
            b"POST / HTTP/1.1\r\n"
            b"SOAPAction: \"http://tempuri.org/Endpoint/SetEnvironment\"\r\n"
            b"Host: 203.0.113.50:55123\r\n\r\n"
            b"<s:Envelope><s:Body><SetEnvironment>"
            b"<a:Hardware>11223344556677889900AABBCCDDEEFF</a:Hardware>"
            b"<a:IPv4>198.51.100.77</a:IPv4>"
            b"<a:Country>US</a:Country>"
            b"<a:ZipCode>10001</a:ZipCode>"
            b"<a:ReleaseID>build42</a:ReleaseID>"
            b"<a:FileLocation>C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\RegSvcs.exe</a:FileLocation>"
            b"<a:Language>English (United States)</a:Language>"
            b"<a:MachineName>victim1</a:MachineName>"
            b"<a:Monitor>iVBORw0KGgoAAAANSUhEUgAAAAEAAAABAVGFAKEBASE64</a:Monitor>"
            b"<a:OSVersion>Windows 10 Enterprise x64</a:OSVersion>"
            b"<a:ScreenSize>{Width=1920, Height=1080}</a:ScreenSize>"
            b"<a:TimeZone>(UTC) Coordinated Universal Time</a:TimeZone>"
            b"<a:InstalledBrowsers><a:BrowserVersion>"
            b"<a:PathOfFile>C:\\Program Files\\Mozilla Firefox\\firefox.exe</a:PathOfFile>"
            b"</a:BrowserVersion></a:InstalledBrowsers>"
            b"<a:Processes>"
            b"<b:string>ID: 100, Name: explorer.exe, CommandLine: C:\\Windows\\Explorer.EXE</b:string>"
            b"<b:string>ID: 200, Name: cmd.exe, CommandLine: cmd.exe /c run.bat</b:string>"
            b"</a:Processes>"
            b"<a:Browsers><a:ScannedBrowser>"
            b"<a:BrowserName>Firefox</a:BrowserName>"
            b"<a:BrowserProfile>abc.default</a:BrowserProfile>"
            b"<a:Cookies><a:ScannedCookie><a:Host>.example.com</a:Host></a:ScannedCookie></a:Cookies>"
            b"<a:Logins><a:LoginPair><a:Host>https://mail.example.test/</a:Host>"
            b"<a:Login>victim1</a:Login><a:Password>Secret99</a:Password></a:LoginPair></a:Logins>"
            b"</a:ScannedBrowser></a:Browsers>"
            b"<a:ScannedFiles><a:ScannedFile>"
            b"<a:Body>UEsDBBQAAAAI</a:Body>"
            b"<a:PathOfFile>C:\\Users\\victim1\\Documents\\report.docx</a:PathOfFile>"
            b"</a:ScannedFile></a:ScannedFiles>"
            b"<a:SecurityUtils><b:string>Windows Defender</b:string></a:SecurityUtils>"
            b"<a:SystemHardwares><a:SystemHardware>"
            b"<a:Counter>16383.05 MB or 17178873856</a:Counter><a:Name>Total of RAM</a:Name>"
            b"</a:SystemHardware><a:SystemHardware>"
            b"<a:Counter>1</a:Counter><a:Name>Intel(R) Core(TM) i7-14700K CPU @ 5.60GHz</a:Name>"
            b"</a:SystemHardware></a:SystemHardwares>"
            b"</SetEnvironment></s:Body></s:Envelope>"
        )
        s2c = (
            b"HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n"
            b"<s:Envelope><s:Body><EnvironmentSettingsResponse><EnvironmentSettingsResult>"
            b"<a:ScanBrowsers>true</a:ScanBrowsers><a:ScanWallets>true</a:ScanWallets>"
            b"<a:ScanChromeBrowsersPaths>"
            b"<b:string>%USERPROFILE%\\AppData\\Local\\Google\\Chrome\\User Data</b:string>"
            b"<b:string>%USERPROFILE%\\AppData\\Local\\Steam</b:string>"
            b"</a:ScanChromeBrowsersPaths>"
            b"<a:ScanFilesPaths>"
            b"<b:string>%userprofile%\\Desktop|*.txt,*.doc*|0</b:string>"
            b"</a:ScanFilesPaths>"
            b"<a:ScanGeckoBrowsersPaths>"
            b"<b:string>%USERPROFILE%\\AppData\\Roaming\\Mozilla\\Firefox</b:string>"
            b"</a:ScanGeckoBrowsersPaths>"
            b"</EnvironmentSettingsResult></EnvironmentSettingsResponse></s:Body></s:Envelope>"
        )
        self.assertTrue(looks_like_redline(c2s_bytes=c2s, s2c_bytes=s2c))
        report = analyze_streams(c2s_bytes=c2s, s2c_bytes=s2c)

        self.assertEqual(report["c2"]["transport"], "HTTP SOAP/XML")
        self.assertEqual(report["c2"]["endpoint"], "203.0.113.50:55123")
        self.assertEqual(report["c2"]["rpc_calls"], ["CheckConnect", "SetEnvironment"])
        self.assertEqual(report["c2"]["enabled_modules"], ["ScanBrowsers", "ScanWallets"])
        self.assertEqual(report["victim"]["hardware_id"], "11223344556677889900AABBCCDDEEFF")
        self.assertEqual(report["victim"]["external_ip"], "198.51.100.77")
        self.assertEqual(report["victim"]["country"], "US")
        self.assertEqual(report["victim"]["zip_code"], "10001")
        self.assertEqual(report["victim"]["release_id"], "build42")
        self.assertEqual(
            report["victim"]["file_location"],
            "C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\RegSvcs.exe",
        )
        self.assertEqual(report["victim"]["ram"], "16383.05 MB")
        self.assertEqual(report["victim"]["antivirus"], ["Windows Defender"])
        self.assertTrue(report["victim"]["screenshot_present"])
        self.assertEqual(report["targets"]["chromium_browsers"], ["Google\\Chrome"])
        self.assertEqual(report["targets"]["gecko_browsers"], ["Mozilla\\Firefox"])
        self.assertEqual(report["targets"]["other_apps"], ["Steam"])
        self.assertEqual(report["upload"]["process_count"], 2)
        self.assertEqual(report["upload"]["stolen_cookies"], {"Firefox (abc.default)": 1})
        self.assertEqual(report["upload"]["credentials"][0]["password"], "Secret99")
        self.assertEqual(
            report["upload"]["stolen_files"],
            ["C:\\Users\\victim1\\Documents\\report.docx"],
        )
        self.assertIn("Base64-encoded ZIP/OOXML archive (UEsDB...)", report["upload"]["embedded_files"])


class RedLineCliTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.cap = self.path("redline.pcap")
        noise = b.conversation(b"GET / HTTP/1.1\r\nHost: example.com", b"HTTP/1.1 200 OK")
        redline_frames = [
            b.frame(("10.0.0.10", 51000), ("198.51.100.25", 12432), 1000, b.SYN),
            b.frame(("198.51.100.25", 12432), ("10.0.0.10", 51000), 5000, b.SYN | b.ACK),
            b.frame(("10.0.0.10", 51000), ("198.51.100.25", 12432), 1001, b.ACK | b.PSH,
                    _synthetic_redline_c2s()),
            b.frame(("198.51.100.25", 12432), ("10.0.0.10", 51000), 5001, b.ACK | b.PSH,
                    _synthetic_redline_s2c()),
        ]
        with open(self.cap, "wb") as handle:
            handle.write(b.pcap(noise + redline_frames))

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

    def test_auto_detects_redline_flow_in_pcap_and_outputs_json(self):
        code, out, err = self.run_cli("redline", self.cap, "--json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["input_kind"], "capture")
        self.assertEqual(len(data["reports"]), 1)
        report = data["reports"][0]
        self.assertEqual(report["source"]["flow"], 2)
        self.assertEqual(report["c2"]["endpoint"], "198.51.100.25:12432")
        self.assertEqual(report["targets"]["chromium_browsers"], ["Google\\Chrome", "Microsoft\\Edge"])

    def test_reads_strings_json_input(self):
        strings_json = self.path("strings.json")
        code, _, err = self.run_cli("strings", self.cap, "--json", "--out", strings_json)
        self.assertEqual(code, 0, err)
        self.assertEqual(detect_input_kind(strings_json), "json")

        code, out, err = self.run_cli("redline", strings_json, "--json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(data["input_kind"], "json")
        self.assertEqual(len(data["reports"]), 1)
        report = data["reports"][0]
        self.assertEqual(report["c2"]["endpoint"], "198.51.100.25:12432")
        self.assertEqual(report["targets"]["desktop_wallets"], ["Armory", "Electrum"])
        self.assertEqual(report["upload"]["credentials"][0]["password"], "DemoPass!2026")

    def test_reads_ascii_stream_export(self):
        ascii_path = self.path("follow_stream.txt")
        with open(ascii_path, "wb") as handle:
            handle.write(_to_wireshark_ascii(_synthetic_redline_c2s() + _synthetic_redline_s2c()))
        self.assertEqual(detect_input_kind(ascii_path), "ascii_stream")

        code, out, err = self.run_cli("redline", ascii_path)
        self.assertEqual(code, 0, err)
        self.assertIn("198.51.100.25:12432", out)
        self.assertIn("Google\\Chrome; Microsoft\\Edge", out)

    def test_no_redline_flow_returns_exit_1(self):
        plain_cap = self.path("plain.pcap")
        with open(plain_cap, "wb") as handle:
            handle.write(b.pcap(b.conversation(b"GET / HTTP/1.1", b"HTTP/1.1 200 OK")))
        code, _, err = self.run_cli("redline", plain_cap)
        self.assertEqual(code, 1)
        self.assertIn("No RedLine C2 flow detected", err)

    def test_out_refuses_to_overwrite_input(self):
        code, _, err = self.run_cli("redline", self.cap, "--out", self.cap)
        self.assertEqual(code, 2)
        self.assertIn("must not be the input file", err)

    def test_wrapper_script_and_module_entrypoint(self):
        for cmd in (["redline_stream_extract.py"], ["-m", "pcaptools", "redline"]):
            done = subprocess.run(
                [sys.executable] + cmd + [self.cap],
                cwd=ROOT,
                capture_output=True,
                text=True,
            )
            self.assertEqual(done.returncode, 0, done.stderr)
            self.assertIn("198.51.100.25:12432", done.stdout)
            self.assertIn("Metamask, Phantom", done.stdout)

    def test_bundled_demo_redline_pcap(self):
        demo = os.path.join(ROOT, "samples", "demo_redline.pcap")
        self.assertTrue(os.path.isfile(demo))

        code, out, err = self.run_cli("redline", demo, "--json")
        self.assertEqual(code, 0, err)
        data = json.loads(out)
        self.assertEqual(len(data["reports"]), 2)

        nbfx_rep, soap_rep = data["reports"]
        self.assertEqual(nbfx_rep["source"]["flow"], 2)
        self.assertEqual(nbfx_rep["c2"]["transport"], "net.tcp (MC-NBFX)")
        self.assertEqual(nbfx_rep["c2"]["endpoint"], "198.51.100.25:12432")
        self.assertEqual(nbfx_rep["victim"]["hostname"], "DESKTOP-DEMO01")
        self.assertEqual(nbfx_rep["targets"]["desktop_wallets"], ["Armory", "Electrum", "Exodus"])
        self.assertEqual(nbfx_rep["upload"]["stolen_files"], [r"C:\Users\analyst\Documents\q4-budget.docx"])

        self.assertEqual(soap_rep["source"]["flow"], 3)
        self.assertEqual(soap_rep["c2"]["transport"], "HTTP SOAP/XML")
        self.assertEqual(soap_rep["c2"]["endpoint"], "203.0.113.50:55123")
        self.assertEqual(soap_rep["targets"]["file_grabber"][0]["directory"], r"%userprofile%\Desktop")
        self.assertEqual(soap_rep["upload"]["stolen_cookies"], {"Firefox (demo.default-release)": 2})
        self.assertEqual(soap_rep["upload"]["stolen_files"], [r"C:\Users\demo_user\Documents\invoice-demo.docx"])

    def test_flows_marks_suspected_redline_without_ansi_on_non_tty(self):
        demo = os.path.join(ROOT, "samples", "demo_redline.pcap")
        code, out, err = self.run_cli("flows", demo)
        self.assertEqual(code, 0, err)
        flow_lines = [line for line in out.splitlines() if line.startswith("FLOW ")]
        self.assertEqual(len(flow_lines), 3)
        self.assertNotIn("[SUSPECTED REDLINE]", flow_lines[0])
        self.assertIn("[SUSPECTED REDLINE]", flow_lines[1])
        self.assertIn("[SUSPECTED REDLINE]", flow_lines[2])
        self.assertNotIn("\033[", out)

    def test_auto_color_respects_tty_and_no_color(self):
        class FakeTty:
            def isatty(self):
                return True

        old_no_color = os.environ.pop("NO_COLOR", None)
        try:
            self.assertTrue(_use_color(FakeTty()))
            self.assertFalse(_use_color(io.StringIO()))
            self.assertEqual(
                _red_badge("[SUSPECTED REDLINE]", True),
                ANSI_BOLD_RED + "[SUSPECTED REDLINE]" + ANSI_RESET,
            )
            self.assertEqual(_red_badge("[SUSPECTED REDLINE]", False), "[SUSPECTED REDLINE]")

            os.environ["NO_COLOR"] = "1"
            self.assertFalse(_use_color(FakeTty()))
        finally:
            if old_no_color is None:
                os.environ.pop("NO_COLOR", None)
            else:
                os.environ["NO_COLOR"] = old_no_color


if __name__ == "__main__":
    unittest.main()
