"""Command line: ``flows``, ``strings`` and ``dump``."""
import argparse
import collections
import datetime
import ipaddress
import json
import logging
import os
import re
import sys

from . import __version__
from .capture import CaptureError, read_packets
from .extract import VALID_ENCODINGS, find_strings
from .inspect import describe_stream, format_profile
from .packet import decode
from .reassembly import DEFAULT_MAX_GAP, arrival_order, build_flows
from .redline import (
    analyze_streams,
    detect_input_kind,
    format_report,
    load_json_reports,
    looks_like_redline,
)

logger = logging.getLogger(__name__)
LABELS = {"c2s": "CLIENT -> SERVER", "s2c": "SERVER -> CLIENT"}
ARROWS = {"c2s": ">>>", "s2c": "<<<"}


def _positive(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError("must be at least 1")
    return number


def _address(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        raise argparse.ArgumentTypeError("not an IP address: %r" % value)


def _regex(value):
    try:
        return re.compile(value)
    except re.error as error:
        raise argparse.ArgumentTypeError("bad regular expression: %s" % error)


def _flow_spec(value):
    """Parse a 1-based flow selector such as '3', '1,3,5', or '2-4'."""
    selected = set()
    try:
        for part in value.split(","):
            part = part.strip()
            if not part:
                raise ValueError("empty flow selector")
            if "-" in part:
                start_text, end_text = part.split("-", 1)
                start, end = int(start_text), int(end_text)
                if start < 1 or end < start:
                    raise ValueError("invalid range %r" % part)
                selected.update(range(start, end + 1))
            else:
                number = int(part)
                if number < 1:
                    raise ValueError("flow number must be at least 1")
                selected.add(number)
    except ValueError as error:
        raise argparse.ArgumentTypeError("invalid --flow value %r: %s" % (value, error))
    return selected


def build_parser():
    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("capture", help="pcap or pcapng file")
    common.add_argument("--ip", type=_address, help="only flows with this IP address")
    common.add_argument("--port", type=int, help="only flows with this TCP port")
    common.add_argument("--flow", type=_flow_spec, action="append",
                        help="only these 1-based flow number(s), e.g. 2 or 1,3-5")

    streams = argparse.ArgumentParser(add_help=False)
    streams.add_argument("--direction", choices=("c2s", "s2c", "both"), default="both",
                         help="client-to-server, server-to-client or both (default)")
    streams.add_argument("--max-gap-mb", type=_positive, default=DEFAULT_MAX_GAP >> 20,
                         help="most missing data to zero-fill per stream (default %(default)s)")

    parser = argparse.ArgumentParser(
        prog="pcaptools",
        description="Rebuild TCP streams from a capture and read what is in them.")
    parser.add_argument("--version", action="version", version=__version__)
    commands = parser.add_subparsers(dest="command", required=True)

    commands.add_parser("flows", parents=[common], help="list TCP connections")

    strings = commands.add_parser("strings", parents=[common, streams],
                                  help="print readable text with byte offsets")
    strings.add_argument("--min-len", type=_positive, default=6,
                         help="shortest string to print (default %(default)s)")
    strings.add_argument("--grep", type=_regex, help="only strings matching this regex")
    strings.add_argument("--encoding", choices=VALID_ENCODINGS, default="both",
                         help="ascii, utf16le, utf16be, utf16 (auto LE/BE), or both (default)")
    strings.add_argument("--no-trim", action="store_true",
                         help="keep a leading length byte that looks like a character")
    strings.add_argument("--interleave", action="store_true",
                         help="merge c2s (>>>) and s2c (<<<) in packet arrival order")
    strings.add_argument("--json", action="store_true", help="JSON output")
    strings.add_argument("--out", help="write to this file instead of the screen")

    dump = commands.add_parser("dump", parents=[common, streams],
                               help="save each rebuilt stream to a file")
    dump.add_argument("--out-dir", required=True, help="folder for the .bin files")
    dump.add_argument("--force", action="store_true", help="overwrite existing files")

    redline = commands.add_parser(
        "redline", parents=[common],
        help="group extracted stream strings to identify RedLine C2 exfiltration targets")
    redline.add_argument("--max-gap-mb", type=_positive, default=DEFAULT_MAX_GAP >> 20,
                         help="most missing data to zero-fill per stream (default %(default)s)")
    redline.add_argument("--all-flows", action="store_true",
                         help="analyze all matched flows even if RedLine markers are absent")
    redline.add_argument("--json", action="store_true", help="JSON output")
    redline.add_argument("--out", help="write to this file instead of the screen")
    return parser


def load_flows(args, stats):
    def segments():
        for timestamp, linktype, frame in read_packets(args.capture, stats):
            segment = decode(linktype, frame, stats)
            if segment is None:
                continue
            yield timestamp, segment

    def keep(segment):
        if args.ip and args.ip not in (segment.src, segment.dst):
            return False
        if args.port is not None and args.port not in (segment.sport, segment.dport):
            return False
        return True

    predicate = keep if (args.ip or args.port is not None) else None
    return build_flows(segments(), keep=predicate)


def _select_flows(flows, args):
    """Preserve global 1-based flow numbers and apply --flow / non-empty filtering."""
    numbered = [
        (flow.number if flow.number is not None else index, flow)
        for index, flow in enumerate(flows, 1)
    ]
    selected_ids = set().union(*args.flow) if args.flow else None
    if selected_ids is not None:
        numbered = [(num, flow) for num, flow in numbered if num in selected_ids]
    elif args.command != "flows":
        numbered = [
            (num, flow) for num, flow in numbered
            if any(d.has_data for d in flow.directions.values())
        ]
    return numbered


def _endpoint(endpoint):
    address, port = endpoint
    return ("[%s]:%d" if ":" in address else "%s:%d") % (address, port)


def _clock(timestamp):
    if timestamp is None:
        return "?"
    try:
        moment = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
    except (OverflowError, OSError, ValueError):
        return "?"
    return moment.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3]


def _title(number, flow):
    note = "   (no handshake: direction guessed)" if flow.guessed else ""
    return "FLOW %d  %s -> %s   %s .. %s UTC%s" % (
        number, _endpoint(flow.client), _endpoint(flow.server),
        _clock(flow.first), _clock(flow.last), note)


def _streams(flow, args):
    names = ("c2s", "s2c") if args.direction == "both" else (args.direction,)
    for name in names:
        yield name, flow.directions[name].assemble(args.max_gap_mb << 20)


def _summary(stream):
    text = "%d bytes" % len(stream.data)
    if stream.gaps:
        missing = sum(length for _, length in stream.gaps)
        text += " (%d bytes missing from capture, zero-filled)" % missing
    if stream.skipped:
        text += " (%d bytes skipped: beyond --max-gap-mb)" % stream.skipped
    return text


ANSI_BOLD_RED = "\033[1;31m"
ANSI_RESET = "\033[0m"


def _use_color(stream):
    """Return True when ``stream`` is an interactive TTY and NO_COLOR is unset."""
    if os.environ.get("NO_COLOR"):
        return False
    try:
        return bool(stream.isatty())
    except (AttributeError, OSError, ValueError):
        return False


def _red_badge(label, use_color):
    return "%s%s%s" % (ANSI_BOLD_RED, label, ANSI_RESET) if use_color else label


def run_flows(numbered_flows, args):
    use_color = _use_color(sys.stdout)
    for number, flow in numbered_flows:
        assembled = {name: flow.directions[name].assemble() for name in ("c2s", "s2c")}
        badge = ""
        if looks_like_redline(c2s_bytes=assembled["c2s"].data, s2c_bytes=assembled["s2c"].data):
            badge = "   " + _red_badge("[SUSPECTED REDLINE]", use_color)
        print(_title(number, flow) + badge)
        for name in ("c2s", "s2c"):
            stream = assembled[name]
            details = format_profile(describe_stream(stream.data))
            suffix = "   " + details if details else ""
            print("    %s: %s%s" % (LABELS[name], _summary(stream), suffix))


def _extract_for_stream(stream, args):
    found = find_strings(stream.data, args.min_len, args.encoding, not args.no_trim)
    if args.grep:
        found = [item for item in found if args.grep.search(item[2])]
    return found


def _collect(flow, args):
    for name, stream in _streams(flow, args):
        yield name, stream, _extract_for_stream(stream, args)


def _collect_interleaved(flow, args):
    streams = list(_streams(flow, args))
    entries = []
    for name, stream in streams:
        dir_rank = 0 if name == "c2s" else 1
        for offset, encoding, text in _extract_for_stream(stream, args):
            order = arrival_order(stream, offset)
            entries.append((order, dir_rank, offset, name, encoding, text))
    entries.sort(key=lambda item: (item[0], item[1], item[2]))
    merged = [(name, offset, encoding, text) for _, _, offset, name, encoding, text in entries]
    return streams, merged


def _write_text_split(numbered_flows, args, out):
    for number, flow in numbered_flows:
        out.write("=" * 78 + "\n" + _title(number, flow) + "\n")
        for name, stream, found in _collect(flow, args):
            out.write("-" * 78 + "\n%s: %s\n" % (LABELS[name], _summary(stream)))
            for offset, encoding, text in found:
                marker = "[%s] " % encoding if encoding != "ascii" else ""
                out.write("  @%-8d %s%s\n" % (offset, marker, text))
            out.write("  (%d strings of >= %d characters%s)\n" % (
                len(found), args.min_len, " matching --grep" if args.grep else ""))


def _write_text_interleaved(numbered_flows, args, out):
    for number, flow in numbered_flows:
        out.write("=" * 78 + "\n" + _title(number, flow) + "\n")
        streams, merged = _collect_interleaved(flow, args)
        summary_parts = ["%s: %s" % (name, _summary(stream)) for name, stream in streams]
        out.write("-" * 78 + "\nCONVERSATION  %s\n" % " | ".join(summary_parts))
        for name, offset, encoding, text in merged:
            marker = "[%s] " % encoding if encoding != "ascii" else ""
            out.write("  %s @%-8d %s%s\n" % (ARROWS[name], offset, marker, text))
        out.write("  (%d strings of >= %d characters%s)\n" % (
            len(merged), args.min_len, " matching --grep" if args.grep else ""))


def _write_text(numbered_flows, args, out):
    if args.interleave:
        _write_text_interleaved(numbered_flows, args, out)
    else:
        _write_text_split(numbered_flows, args, out)


def _write_json(numbered_flows, args, out):
    report = {"capture": os.path.basename(args.capture), "flows": []}
    for number, flow in numbered_flows:
        entry = {
            "flow": number,
            "client": {"ip": flow.client[0], "port": flow.client[1]},
            "server": {"ip": flow.server[0], "port": flow.server[1]},
            "direction_guessed": flow.guessed,
            "first_seen": flow.first,
            "last_seen": flow.last,
        }
        if args.interleave:
            streams, merged = _collect_interleaved(flow, args)
            entry["directions"] = [{
                "direction": name,
                "bytes": len(stream.data),
                "gaps": [list(gap) for gap in stream.gaps],
                "skipped": stream.skipped,
            } for name, stream in streams]
            entry["interleaved"] = [
                {"direction": name, "offset": o, "encoding": e, "text": t}
                for name, o, e, t in merged
            ]
        else:
            entry["directions"] = [{
                "direction": name,
                "bytes": len(stream.data),
                "gaps": [list(gap) for gap in stream.gaps],
                "skipped": stream.skipped,
                "strings": [{"offset": o, "encoding": e, "text": t} for o, e, t in found],
            } for name, stream, found in _collect(flow, args)]
        report["flows"].append(entry)
    json.dump(report, out, indent=2)
    out.write("\n")


def run_strings(numbered_flows, args):
    write = _write_json if args.json else _write_text
    if not args.out:
        write(numbered_flows, args, sys.stdout)
        return
    if os.path.exists(args.out) and os.path.samefile(args.out, args.capture):
        raise CaptureError("--out must not be the capture file")
    with open(args.out, "w", encoding="utf-8") as handle:
        write(numbered_flows, args, handle)
    print("wrote %s (%d flow(s))" % (args.out, len(numbered_flows)))


def run_dump(numbered_flows, args):
    os.makedirs(args.out_dir, exist_ok=True)
    written = 0
    for number, flow in numbered_flows:
        for name, stream in _streams(flow, args):
            if not stream.data:
                continue
            file_name = "flow%04d_%s_%d-%s_%d_%s.bin" % (
                number, flow.client[0].replace(":", "."), flow.client[1],
                flow.server[0].replace(":", "."), flow.server[1], name)
            path = os.path.join(args.out_dir, file_name)
            try:
                with open(path, "wb" if args.force else "xb") as handle:
                    handle.write(stream.data)
            except FileExistsError:
                raise CaptureError("%s exists; use --force to overwrite" % path)
            written += 1
            print("%s: %s" % (path, _summary(stream)))
    print("wrote %d file(s)" % written)


def _redline_reports_from_capture(args, stats):
    flows = load_flows(args, stats)
    for reason, count in sorted(stats.items()):
        print("warning: %s: %d" % (reason, count), file=sys.stderr)
    numbered = _select_flows(flows, args)
    if not numbered:
        return [], "No TCP flow matched. Check --ip / --port / --flow, or run the 'flows' command."

    max_gap = args.max_gap_mb << 20
    reports = []
    for number, flow in numbered:
        c2s = flow.directions["c2s"].assemble(max_gap)
        s2c = flow.directions["s2c"].assemble(max_gap)
        if not args.all_flows and not args.flow:
            if not looks_like_redline(c2s_bytes=c2s.data, s2c_bytes=s2c.data):
                continue
        metadata = {
            "flow": number,
            "title": _title(number, flow),
            "client": {"ip": flow.client[0], "port": flow.client[1]},
            "server": {"ip": flow.server[0], "port": flow.server[1]},
            "c2s_bytes": len(c2s.data),
            "s2c_bytes": len(s2c.data),
        }
        reports.append(analyze_streams(c2s_bytes=c2s.data, s2c_bytes=s2c.data, metadata=metadata))
    if not reports:
        return [], (
            "No RedLine C2 flow detected. Pass --flow, --port, or --all-flows to inspect "
            "specific streams."
        )
    return reports, None


def _redline_reports_from_json(args):
    entries = load_json_reports(args.capture)
    selected_ids = set().union(*args.flow) if args.flow else None
    reports = []
    for index, entry in enumerate(entries, 1):
        flow_num = entry.get("flow") or index
        if selected_ids is not None and flow_num not in selected_ids:
            continue
        client = entry.get("client") or {}
        server = entry.get("server") or {}
        if args.ip and args.ip not in (client.get("ip"), server.get("ip")):
            continue
        if args.port is not None and args.port not in (client.get("port"), server.get("port")):
            continue
        c2s_strings = entry["c2s_strings"]
        s2c_strings = entry["s2c_strings"]
        if not args.all_flows and not args.flow:
            c2s_texts = [s["text"] for s in c2s_strings if isinstance(s, dict) and "text" in s]
            s2c_texts = [s["text"] for s in s2c_strings if isinstance(s, dict) and "text" in s]
            if not looks_like_redline(c2s_tokens=c2s_texts, s2c_tokens=s2c_texts):
                continue
        title = None
        if client.get("ip") and server.get("ip"):
            title = "FLOW %d  %s -> %s" % (
                flow_num,
                _endpoint((client["ip"], client.get("port", 0))),
                _endpoint((server["ip"], server.get("port", 0))),
            )
        metadata = {
            "flow": flow_num,
            "title": title,
            "client": client,
            "server": server,
        }
        reports.append(analyze_streams(
            c2s_strings=c2s_strings, s2c_strings=s2c_strings, metadata=metadata,
        ))
    if not reports:
        return [], "No RedLine C2 flow matched in JSON report. Pass --flow or --all-flows."
    return reports, None


def _redline_reports_from_stream_file(args, kind):
    with open(args.capture, "rb") as handle:
        raw = handle.read()
    metadata = {
        "file": os.path.basename(args.capture),
        "title": "STREAM  %s (%d bytes)" % (os.path.basename(args.capture), len(raw)),
    }
    report = analyze_streams(
        c2s_bytes=raw,
        metadata=metadata,
        is_ascii_export=(kind == "ascii_stream"),
    )
    return [report], None


def _write_redline(reports, kind, args, out):
    if args.json:
        payload = {
            "source": os.path.basename(args.capture),
            "input_kind": kind,
            "reports": reports,
        }
        json.dump(payload, out, indent=2)
        out.write("\n")
    else:
        for report in reports:
            out.write(format_report(report))


def run_redline(args, stats):
    kind = detect_input_kind(args.capture)
    if kind == "capture":
        reports, empty_msg = _redline_reports_from_capture(args, stats)
    elif kind == "json":
        reports, empty_msg = _redline_reports_from_json(args)
    else:
        reports, empty_msg = _redline_reports_from_stream_file(args, kind)

    if empty_msg:
        print(empty_msg, file=sys.stderr)
        return 1

    if not args.out:
        _write_redline(reports, kind, args, sys.stdout)
        return 0

    if os.path.exists(args.out) and os.path.samefile(args.out, args.capture):
        raise CaptureError("--out must not be the input file")
    with open(args.out, "w", encoding="utf-8") as handle:
        _write_redline(reports, kind, args, handle)
    print("wrote %s (%d report(s))" % (args.out, len(reports)))
    return 0


COMMANDS = {"flows": run_flows, "strings": run_strings, "dump": run_dump}


def main(argv=None):
    args = build_parser().parse_args(argv)
    stats = collections.Counter()
    try:
        if args.command == "redline":
            code = run_redline(args, stats)
            sys.stdout.flush()
            return code
        flows = load_flows(args, stats)
        for reason, count in sorted(stats.items()):
            print("warning: %s: %d" % (reason, count), file=sys.stderr)
        numbered = _select_flows(flows, args)
        if not numbered:
            print("No TCP flow matched. Check --ip / --port / --flow, or run the 'flows' command.",
                  file=sys.stderr)
            return 1
        COMMANDS[args.command](numbered, args)
        sys.stdout.flush()
    except BrokenPipeError:               # output piped into head, less, ...
        devnull = os.open(os.devnull, os.O_WRONLY)
        os.dup2(devnull, sys.stdout.fileno())
        return 0
    except (CaptureError, OSError, ValueError) as error:
        logger.error("Command %s failed: %s", args.command, error)
        print("error: %s" % error, file=sys.stderr)
        return 2
    return 0
