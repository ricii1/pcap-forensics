"""Tests for file carving (pcaptools.carve) and the carve / triage commands."""
import collections
import contextlib
import hashlib
import io
import json
import logging
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib

from pcaptools.capture import CaptureError, read_packets
from pcaptools.carve import INCOMPLETE, INVALID, OK, DAMAGED, carve, document_text
from pcaptools.cli import main
from pcaptools.packet import decode
from pcaptools.reassembly import build_flows
from tests import builders as b

logger = logging.getLogger(__name__)

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DOC_TEXT = "Quarterly numbers: do not share.\nSecond line."


def _sha256(data):
    return hashlib.sha256(data).hexdigest()


def _canonical_png(data):
    """Return PNG structure with decompressed IDAT scanlines (independent of zlib version)."""
    try:
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            raise ValueError("invalid PNG signature")
        pos, chunks, idat_parts = 8, [], []
        while pos < len(data):
            length, kind = struct.unpack(">I4s", data[pos:pos + 8])
            body = data[pos + 8:pos + 8 + length]
            stored_crc, = struct.unpack(">I", data[pos + 8 + length:pos + 12 + length])
            if (zlib.crc32(kind + body) & 0xFFFFFFFF) != stored_crc:
                raise ValueError("CRC mismatch in PNG chunk %r" % kind)
            if kind == b"IDAT":
                idat_parts.append(body)
            else:
                chunks.append((kind, body))
            pos += 12 + length
        return (chunks, zlib.decompress(b"".join(idat_parts)))
    except (struct.error, zlib.error, ValueError) as error:
        logger.error("Failed to canonicalize PNG payload: %s", error)
        raise


def _canonical_zip(data):
    """Return ZIP member metadata and uncompressed contents (independent of zlib version)."""
    try:
        with zipfile.ZipFile(io.BytesIO(data), "r") as archive:
            return [(info.filename, info.date_time, archive.read(info.filename))
                    for info in archive.infolist()]
    except (zipfile.BadZipFile, OSError, KeyError) as error:
        logger.error("Failed to canonicalize ZIP payload: %s", error)
        raise


def _canonical_stream(data):
    """Separate a TCP stream into its non-carved skeleton and zlib-normalized carved files."""
    items = carve(data, text=True)
    skeleton = bytearray()
    cursor = 0
    canonical_items = []
    for index, item in enumerate(items):
        span_start = item.records[0][0] if item.framing == "nbfx" and item.records else item.offset
        skeleton += data[cursor:span_start]
        skeleton += b"<CARVED:%d>" % index
        cursor = item.end
        if item.kind == "png":
            payload = _canonical_png(item.content)
        elif item.kind in ("zip", "docx", "xlsx", "pptx"):
            payload = _canonical_zip(item.content)
        else:
            payload = item.content
        canonical_items.append((
            item.kind,
            item.status,
            item.framing,
            item.name_hint,
            item.details,
            [record for _, record, _ in item.records],
            item.text,
            payload,
        ))
    skeleton += data[cursor:]
    return bytes(skeleton), canonical_items


def _capture_signature(path):
    """Reassemble a capture and return a zlib-independent canonical signature of all flows."""
    stats = collections.Counter()
    try:
        segments = []
        for timestamp, linktype, frame in read_packets(path, stats):
            segment = decode(linktype, frame, stats)
            if segment is not None:
                segments.append((timestamp, segment))
        flows = build_flows(segments)
    except (CaptureError, OSError) as error:
        logger.error("Failed to read capture %s: %s", path, error)
        raise
    signature = []
    for flow in flows:
        c2s = flow.directions["c2s"].assemble().data
        s2c = flow.directions["s2c"].assemble().data
        signature.append((
            flow.number,
            flow.client,
            flow.server,
            flow.guessed,
            _canonical_stream(c2s),
            _canonical_stream(s2c),
        ))
    return dict(stats), signature


class CarveRawTest(unittest.TestCase):
    def test_docx_between_junk(self):
        document = b.docx(DOC_TEXT)
        found = carve(b"\x00junk before" + document + b"junk after\xff", text=True)
        self.assertEqual(len(found), 1)
        item = found[0]
        self.assertEqual((item.kind, item.status, item.framing), ("docx", OK, "raw"))
        self.assertEqual(item.offset, 12)
        self.assertEqual(item.end, 12 + len(document))
        self.assertEqual(item.content, document)
        self.assertEqual(item.sha256, _sha256(document))
        self.assertIn("word/document.xml", item.members)
        self.assertEqual(item.text, ["Quarterly numbers: do not share.", "Second line."])

    def test_zip_members_are_not_reported_again(self):
        found = carve(b.docx(extra_members=5))
        self.assertEqual([item.kind for item in found], ["docx"])

    def test_every_format_in_one_stream(self):
        parts = [b.pdf(), b.png(), b.jpeg(), b.docx()]
        data = b"\x00\x01".join(parts)
        found = carve(data)
        self.assertEqual([item.kind for item in found], ["pdf", "png", "jpeg", "docx"])
        self.assertEqual([item.content for item in found], parts)
        self.assertTrue(all(item.status == OK for item in found))

    def test_two_zips_in_one_stream(self):
        first, second = b.docx("one"), b.docx("two")
        found = carve(first + b"--" + second, text=True)
        self.assertEqual([item.text for item in found], [["one"], ["two"]])
        self.assertEqual(found[1].offset, len(first) + 2)

    def test_types_filter(self):
        data = b.png() + b.pdf()
        self.assertEqual([item.kind for item in carve(data, kinds=("pdf",))], ["pdf"])

    def test_truncated_files_are_incomplete(self):
        document, image = b.docx(), b.png()
        zip_item, = carve(document[:-30])
        self.assertEqual(zip_item.status, INCOMPLETE)
        png_item, = carve(image[:-15])
        self.assertEqual(png_item.status, INCOMPLETE)
        self.assertTrue(png_item.writable)

    def test_png_crc_error_is_damaged(self):
        image = bytearray(b.png())
        image[45] ^= 0xFF                                   # inside the IDAT data
        item, = carve(bytes(image))
        self.assertEqual(item.status, DAMAGED)
        self.assertIn("CRC error", item.details)

    def test_false_jpeg_signature_is_not_written(self):
        item, = carve(b"abc\xff\xd8\xff\x00\x00not a jpeg")
        self.assertEqual(item.status, INVALID)
        self.assertFalse(item.writable)

    def test_name_hint_from_preceding_path(self):
        data = (b"\x99\x2aC:\\Users\\victim\\Documents\\salary list.docx" + b"\x00" * 3
                + b.docx())
        item, = carve(data)
        self.assertEqual(item.name_hint, "salary list.docx")
        self.assertEqual(item.file_name("flow0001_c2s_"),
                         "flow0001_c2s_off%08d_salary list.docx" % item.offset)

    def test_name_hint_needs_matching_extension(self):
        item, = carve(b"see invoice.pdf now " + b.docx())
        self.assertIsNone(item.name_hint)
        self.assertEqual(item.file_name(), "off%08d.docx" % item.offset)

    def test_document_text_xlsx_and_pptx(self):
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("xl/workbook.xml", "<workbook/>")
            archive.writestr("xl/sharedStrings.xml",
                             '<sst xmlns="urn:x"><si><t>alpha</t></si><si><t>beta</t></si></sst>')
        self.assertEqual(document_text(buffer.getvalue(), "xlsx"), ["alpha", "beta"])
        buffer = io.BytesIO()
        with zipfile.ZipFile(buffer, "w") as archive:
            archive.writestr("ppt/presentation.xml", "<p/>")
            for number, word in ((10, "ten"), (2, "two")):
                archive.writestr("ppt/slides/slide%d.xml" % number,
                                 '<s xmlns:a="urn:a"><a:p><a:r><a:t>%s</a:t></a:r></a:p></s>' % word)
        item, = carve(buffer.getvalue(), text=True)
        self.assertEqual((item.kind, item.text), ("pptx", ["two", "ten"]))


class CarveNbfxTest(unittest.TestCase):
    """Files sent as .NET binary XML byte records, split like RedLine does."""

    def test_split_docx_is_rebuilt_exactly(self):
        document = b.docx(DOC_TEXT)
        data = b"E\x0f" + b.nbfx_bytes(document, split=len(document) - 2) + b"\x01\x01"
        item, = carve(data)
        self.assertEqual(item.framing, "nbfx")
        self.assertEqual(item.content, document)
        self.assertEqual(item.offset, 5)                    # after 'E\x0f' + A0 + 2-byte length
        self.assertEqual(item.end, len(data) - 2)
        self.assertEqual([record for _, record, _ in item.records], [0xA0, 0x9F])
        self.assertIn("joined 2 MC-NBFX byte records", item.notes[0])

    def test_without_nbfx_the_framing_stays_in_the_zip(self):
        document = b.docx()
        data = b.nbfx_bytes(document, split=len(document) - 2) + b"\x01" * 3
        item, = carve(data, nbfx=False)
        self.assertEqual(item.framing, "raw")
        self.assertEqual(item.size, len(document))
        self.assertNotEqual(item.content, document)
        self.assertEqual(item.content[-2:], b"\x9f\x02")    # record header where comment length was
        self.assertIn("671-byte comment", item.notes[0])

    def test_split_png_crc_needs_the_join(self):
        image = b.png(16, 16)
        data = b"\xa2" + len(image[:-1]).to_bytes(4, "little") + image[:-1] + b"\x9f\x01" + image[-1:]
        joined, = carve(data)
        self.assertEqual((joined.status, joined.content), (OK, image))
        raw, = carve(data, nbfx=False)
        self.assertEqual(raw.status, DAMAGED)

    def test_lookalike_header_does_not_spoil_a_plain_file(self):
        document = b.docx()
        item, = carve(b"\x9e\x10" + document)        # looks like a 16-byte Bytes8Text record
        self.assertEqual((item.framing, item.status, item.content), ("raw", OK, document))

    def test_single_record(self):
        image = b.png()
        item, = carve(b"\x9e" + bytes([len(image)]) + image + b"\x01")
        self.assertEqual((item.framing, item.content, len(item.records)), ("nbfx", image, 1))


class CarveCommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.document = b.docx(DOC_TEXT)
        upload = (b.nbfx_text("C:\\Users\\victim\\Documents\\plan.docx")
                  + b"E\x0f" + b.nbfx_bytes(self.document, split=len(self.document) - 2))
        self.cap = self.path("t.pcap")
        with open(self.cap, "wb") as handle:
            handle.write(b.pcap(b.stream_frames(upload)))

    def path(self, *names):
        return os.path.join(self.tmp, *names)

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def test_carve_capture_and_save(self):
        code, out, err = self.run_cli("carve", self.cap, "--direction", "c2s",
                                      "--out-dir", self.path("out"), "--text")
        self.assertEqual(code, 0, err)
        self.assertIn("DOCX", out)
        self.assertIn("name   : plan.docx", out)
        self.assertIn("Quarterly numbers: do not share.", out)
        saved = os.listdir(self.path("out"))
        self.assertEqual(len(saved), 1)
        self.assertTrue(saved[0].startswith("flow0001_c2s_off"))
        self.assertTrue(saved[0].endswith("_plan.docx"))
        with open(self.path("out", saved[0]), "rb") as handle:
            self.assertEqual(handle.read(), self.document)

    def test_refuses_to_overwrite_without_force(self):
        args = ("carve", self.cap, "--out-dir", self.path("out"))
        self.assertEqual(self.run_cli(*args)[0], 0)
        code, _, err = self.run_cli(*args)
        self.assertEqual(code, 2)
        self.assertIn("--force", err)
        self.assertEqual(self.run_cli(*(args + ("--force",)))[0], 0)

    def test_list_only_and_json(self):
        code, out, _ = self.run_cli("carve", self.cap, "--json")
        self.assertEqual(code, 0)
        report = json.loads(out)
        self.assertEqual(report["input_kind"], "capture")
        stream, = [entry for entry in report["streams"] if entry["files"]]
        item, = stream["files"]
        self.assertEqual((stream["flow"], stream["direction"]), (1, "c2s"))
        self.assertEqual(item["type"], "docx")
        self.assertEqual(item["sha256"], _sha256(self.document))
        self.assertIsNone(item["path"])
        self.assertEqual([r["record"] for r in item["nbfx_records"]],
                         ["Bytes16Text", "Bytes8TextWithEndElement"])

    def test_raw_stream_file(self):
        raw = self.path("c2_upload.bin")
        with open(raw, "wb") as handle:
            handle.write(b"head" + self.document + b"tail")
        code, out, err = self.run_cli("carve", raw, "--out-dir", self.path("out"))
        self.assertEqual(code, 0, err)
        self.assertIn("STREAM  c2_upload.bin", out)
        self.assertEqual(os.listdir(self.path("out")), ["off00000004.docx"])

    def test_raw_flag_on_a_capture(self):
        code, out, _ = self.run_cli("carve", self.cap, "--raw", "--json")
        self.assertEqual(code, 0)              # the small DOCX fits in one packet of the file
        report = json.loads(out)
        self.assertEqual(report["input_kind"], "raw")
        item, = report["streams"][0]["files"]
        self.assertGreater(item["offset"], 54)  # file offset in the pcap, past the packet headers

    def test_nothing_found_and_bad_types(self):
        empty = self.path("e.pcap")
        with open(empty, "wb") as handle:
            handle.write(b.pcap(b.conversation(b"hello there", b"general")))
        code, _, err = self.run_cli("carve", empty)
        self.assertEqual(code, 1)
        self.assertIn("No complete or partial file", err)
        code, _, err = self.run_cli("carve", self.cap, "--types", "zip,exe")
        self.assertEqual(code, 2)
        self.assertIn("unknown type", err)

    def test_legacy_wrapper(self):
        raw = self.path("c2_upload.bin")
        with open(raw, "wb") as handle:
            handle.write(b.png() + self.document)
        done = subprocess.run([sys.executable, "carve_docx.py", raw, "--text"], cwd=ROOT,
                              capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertIn("DOCX", done.stdout)
        self.assertNotIn("PNG", done.stdout)


class TriageCommandTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        self.demo = os.path.join(ROOT, "samples", "demo_carve.pcap")

    def run_cli(self, *args):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            try:
                code = main(list(args))
            except SystemExit as exit_:
                code = exit_.code
        return code, out.getvalue(), err.getvalue()

    def test_demo_sample_is_reproducible(self):
        sys.path.insert(0, os.path.join(ROOT, "samples"))
        try:
            import make_demo_carve
        finally:
            sys.path.pop(0)
        frames = make_demo_carve.http_flow() + b.stream_frames(
            make_demo_carve.c2_upload(), make_demo_carve.C2_CLIENT, make_demo_carve.C2_SERVER,
            isn_c=70000, isn_s=90000, response=make_demo_carve.c2_config())
        rebuilt = os.path.join(self.tmp, "rebuilt_demo_carve.pcap")
        with open(rebuilt, "wb") as handle:
            handle.write(b.pcap(frames))
        # Compare canonicalized flows and decompressed PNG/DOCX payloads because
        # zlib DEFLATE output can differ by a few bytes across zlib versions.
        self.assertEqual(_capture_signature(self.demo), _capture_signature(rebuilt))

    def test_triage_demo(self):
        out_dir = os.path.join(self.tmp, "case")
        code, out, err = self.run_cli("triage", self.demo, "--out-dir", out_dir)
        self.assertEqual(code, 0, err)
        for step in ("[1/5] flows", "[2/5] dump", "[3/5] strings", "[4/5] redline", "[5/5] carve"):
            self.assertIn(step, out)
        self.assertIn("198.51.100.77:12432", out)
        self.assertIn("Demo plan for Q3.", out)

        names = sorted(os.listdir(out_dir))
        self.assertEqual(names, [
            "SHA256SUMS", "carved", "flow0002_c2s.bin", "flow0002_redline.json",
            "flow0002_redline.txt", "flow0002_s2c.bin", "flow0002_strings.txt",
            "flows.txt", "triage.json"])
        carved = sorted(os.listdir(os.path.join(out_dir, "carved")))
        self.assertEqual(len(carved), 2)
        self.assertTrue(carved[1].endswith("_q3-plan.docx"))

        with open(os.path.join(out_dir, "SHA256SUMS"), encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        self.assertEqual(len(lines), 9)
        for line in lines:
            digest, name = line.split("  ", 1)
            with open(os.path.join(out_dir, name), "rb") as handle:
                self.assertEqual(_sha256(handle.read()), digest, name)

        with open(os.path.join(out_dir, "triage.json"), encoding="utf-8") as handle:
            summary = json.load(handle)
        with open(self.demo, "rb") as handle:
            self.assertEqual(summary["capture_sha256"], _sha256(handle.read()))
        flow, = summary["flows"]
        self.assertEqual(flow["flow"], 2)
        self.assertEqual([item["type"] for item in flow["carved"]], ["png", "docx"])
        self.assertEqual(flow["redline"]["c2"]["endpoint"], "198.51.100.77:12432")

        code, _, err = self.run_cli("triage", self.demo, "--out-dir", out_dir)
        self.assertEqual(code, 2)
        self.assertIn("--force", err)

    def test_triage_all_flows_and_no_redline(self):
        out_dir = os.path.join(self.tmp, "all")
        code, out, err = self.run_cli("triage", self.demo, "--out-dir", out_dir, "--all-flows")
        self.assertEqual(code, 0, err)
        self.assertIn("flow0001_s2c.bin", out)
        self.assertTrue(any(name.endswith(".pdf")
                            for name in os.listdir(os.path.join(out_dir, "carved"))))

        code, _, err = self.run_cli("triage", self.demo, "--out-dir",
                                    os.path.join(self.tmp, "none"), "--port", "80")
        self.assertEqual(code, 1)
        self.assertIn("No RedLine C2 flow detected", err)


if __name__ == "__main__":
    unittest.main()
