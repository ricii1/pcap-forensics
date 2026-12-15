# pcap-forensics

One command-line tool, `pcaptools`, for network forensics on packet captures. It
rebuilds the TCP streams of a pcap/pcapng file, then lets you read them, group RedLine
Stealer C2 data, and carve out the files that travelled inside them. Think of the
`strings` part as `strings`, run on properly reassembled streams.

Python 3.8 or newer. Standard library only, nothing to install.

It combines the three helper scripts of the RedLine Stealer case (Unit 42 quiz capture,
July 2023) into one CLI with subcommands and command-line arguments. The old script
names still work.

| Old script | What it did | Now |
|---|---|---|
| `stream_strings.py` | rebuild TCP streams per direction, print ASCII/UTF-16 strings with byte offsets | `pcaptools strings` |
| `redline_stream_extract.py` | group the stream strings into RedLine exfiltration targets | `pcaptools redline` |
| carving one-liner | cut the DOCX (`PK` signature) out of the uploaded data, `c2_upload.bin` | `pcaptools carve` (`carve_docx.py` = `carve --types zip`) |
| (none) | run all of it on a capture in one go, with SHA-256 of every output | `pcaptools triage` |

`flows` (list connections) and `dump` (save a raw stream) complete the set.

## Why not `strings` or Wireshark's ASCII export?

- `strings capture.pcap` reads raw packets: text is cut at packet boundaries, mixed
  with headers, repeated on retransmissions and out of order.
- An ASCII "Follow TCP Stream" export shows every unreadable byte as a dot.
- This tool rebuilds each direction of each connection first, then prints only the
  readable runs (ASCII and UTF-16LE/BE) and where they sit in the stream.

The core commands (`flows`, `strings`, `dump`) do not decode any protocol, so they
work on whatever travels in clear text: HTTP, FTP, SMTP, TLS handshake names, custom
command-and-control protocols. On top of that engine, `redline`
(`redline_stream_extract.py`) provides a heuristic case-study extractor that groups
RedLine Stealer C2 streams into targets and exfiltrated data, and `carve` cuts complete
files (DOCX/XLSX/PPTX/ZIP, PNG, JPEG, PDF) out of any stream.

## Get it

```sh
git clone https://github.com/ricii1/pcap-forensics.git
cd pcap-forensics
python3 -m pcaptools --help
```

Optional, to get a `pcaptools` command: `pip install .`

## Sample data

The repository includes three small synthetic captures—all addresses (`10.0.0.x`,
`198.51.100.x`, `203.0.113.x`) and payloads are fictional, and no real traffic or
malware is stored in the repository:

- `samples/demo.pcap` (~3 KB) — general TCP reassembly, UTF-16LE/BE, lost segments,
  interleaved conversation, and TLS triage:
- `samples/demo_redline.pcap` (~6 KB) — RedLine Stealer C2 walkthrough with benign
  HTTP noise (`FLOW 1`), a synthetic `net.tcp (MC-NBFX)` C2 session (`FLOW 2`), and
  a synthetic `HTTP SOAP/XML` C2 session (`FLOW 3`).
- `samples/demo_carve.pcap` (~7 KB) — file carving: an HTTP download of a PDF
  (`FLOW 1`) and a RedLine-style `net.tcp` upload (`FLOW 2`) of a screenshot PNG and a
  DOCX, each split over two MC-NBFX byte records like the real malware does.
  `python3 samples/make_demo_carve.py` rebuilds it byte for byte.

Flows in `samples/demo.pcap`:

| Flow | Endpoints | What it demonstrates |
|---|---|---|
| `FLOW 1` | `10.0.0.10:51200 -> 10.0.0.20:80` | HTTP request split across two TCP segments + retransmission + response token |
| `FLOW 2` | `10.0.0.10:51201 -> 10.0.0.21:21` | Interactive FTP login & transfer (for `--interleave` conversation view) |
| `FLOW 3` | `10.0.0.10:51202 -> 10.0.0.30:4444` | Out-of-order UTF-16LE & UTF-16BE strings + an 8-byte missing segment (`zero-filled`) |
| `FLOW 4` | `10.0.0.10:51203 -> 10.0.0.40:443` | TLS handshake + high-entropy payload (`[TLS, high-entropy]` triage tag) |

### Seeing the difference on `samples/demo.pcap`

**1. Raw `strings -n 6 samples/demo.pcap`:**

```console
$ strings -n 6 samples/demo.pcap
GET /reports/q4-budget.docx HTTP/1.1
Host: intranet.example
GET /reports/q4-budget.docx HTTP/1.1      <-- duplicated by TCP retransmission
Host: intranet.example
Authorization: Basic YWRtaW46c2VjcmV0
HTTP/1.1 200 OK
Content-Type: text/plain
Export token=demo-token-42
220 demo-ftp ready
analyst                                   <-- "USER " lost across packet split
331 Password required
PASS hunter2
230 Login successful
RETR backup-2026.zip
150 Opening BINARY mode data connection
ACK-READY                                 <-- no warning of 8 lost bytes
STATUS=QUEUED                             <-- all UTF-16LE/BE strings missing!
```

**2. Wireshark *Follow TCP Stream (ASCII)* on Flow 3:**

```text
..C.:.\.U.s.e.r.s.\.a.n.a.l.y.s.t.\.s.e.c.r.e.t...k.d.b.x......c.m.d.:.e.x.f.i.l.-.s.t.a.g.e.2..
```

Every null byte (`0x00`) and binary framing byte renders as a dot `.`, breaking UTF-16 text into dotted noise.

**3. With this tool (`stream_strings.py`):**

| Issue in `samples/demo.pcap` | `strings` | Wireshark ASCII | `stream_strings.py` |
|---|---|---|---|
| Retransmitted HTTP packet (Flow 1) | Printed twice | Clean per stream | Deduplicated, shown once with `@0` offset |
| `"USER "` + `"analyst"` split across packets (Flow 2) | `"USER "` dropped | Clean per stream | Reassembled into `>>> @0 USER analyst` |
| Out-of-order UTF-16LE & UTF-16BE (Flow 3) | Completely missed | Dotted (`C.:.\.U.s.e.r.s...`) | Decoded cleanly as `[utf16le]` & `[utf16be]` with offsets |
| 8-byte lost segment (Flow 3) | Silent | Silent in ASCII view | Explicitly flagged: `8 bytes missing from capture, zero-filled` |
| Encrypted TLS traffic (Flow 4) | Mixed in blindly | Random symbols & dots | Tagged `[TLS, high-entropy 7.51]` in `flows` |

## How to use

A usual session: `flows` to find the connection, `strings` to read it, `dump` to keep
its bytes, `redline` to group RedLine C2 data, and `carve` to get the files out.
`triage` does all of that in one run. Every subcommand has `--help`.

```console
$ python3 -m pcaptools --help
usage: pcaptools [-h] [--version]
                 {flows,strings,dump,redline,carve,triage} ...
```

### 1. Find the connection: `flows`

```console
$ python3 -m pcaptools flows samples/demo.pcap
FLOW 1  10.0.0.10:51200 -> 10.0.0.20:80   1970-01-01 00:16:40.500 .. 1970-01-01 00:16:45.500 UTC
    CLIENT -> SERVER: 103 bytes   [HTTP] "GET /reports/q4-budget.docx HTTP/1.1"
    SERVER -> CLIENT: 73 bytes   [HTTP] "HTTP/1.1 200 OK"
FLOW 2  10.0.0.10:51201 -> 10.0.0.21:21   1970-01-01 00:16:46.500 .. 1970-01-01 00:16:55.500 UTC
    CLIENT -> SERVER: 50 bytes   "USER analyst"
    SERVER -> CLIENT: 106 bytes   "220 demo-ftp ready"
FLOW 3  10.0.0.10:51202 -> 10.0.0.30:4444   1970-01-01 00:16:56.500 .. 1970-01-01 00:17:01.500 UTC
    CLIENT -> SERVER: 96 bytes   "C:\Users\analyst\secret.kdbx"
    SERVER -> CLIENT: 33 bytes (8 bytes missing from capture, zero-filled)   "ACK-READY"
FLOW 4  10.0.0.10:51203 -> 10.0.0.40:443   1970-01-01 00:17:02.500 .. 1970-01-01 00:17:05.500 UTC
    CLIENT -> SERVER: 261 bytes   [TLS]
    SERVER -> CLIENT: 389 bytes   [TLS, high-entropy 7.51]
```

`flows` flags common signatures (`HTTP`, `TLS`, `SSH`, `SMB`, `ZIP`, `GZIP`,
`JPEG`, `PNG`, `PDF`, `ELF`, `PE`), high-entropy streams, a short plaintext preview,
and a bold red `[SUSPECTED REDLINE]` badge (auto-colored on TTYs; disabled when piped
or when `NO_COLOR` is set) when a flow matches RedLine-family C2 heuristics.

### 2. Read it: `strings`

Inspect a single flow by number (`--flow 3` shows out-of-order UTF-16LE/BE reassembly
and a missing segment gap):

```console
$ python3 stream_strings.py samples/demo.pcap --flow 3
==============================================================================
FLOW 3  10.0.0.10:51202 -> 10.0.0.30:4444   1970-01-01 00:16:56.500 .. 1970-01-01 00:17:01.500 UTC
------------------------------------------------------------------------------
CLIENT -> SERVER: 96 bytes
  @2        [utf16le] C:\Users\analyst\secret.kdbx
  @62       [utf16be] cmd:exfil-stage2
  (2 strings of >= 6 characters)
------------------------------------------------------------------------------
SERVER -> CLIENT: 33 bytes (8 bytes missing from capture, zero-filled)
  @1        ACK-READY
  @19       STATUS=QUEUED
  (2 strings of >= 6 characters)
```

For interactive protocols like FTP, SMTP, or C2 shells, add `--interleave` to read the
conversation chronologically (`>>>` = client to server, `<<<` = server to client) while
keeping the true per-direction byte offsets:

```console
$ python3 stream_strings.py samples/demo.pcap --flow 2 --interleave
==============================================================================
FLOW 2  10.0.0.10:51201 -> 10.0.0.21:21   1970-01-01 00:16:46.500 .. 1970-01-01 00:16:55.500 UTC
------------------------------------------------------------------------------
CONVERSATION  c2s: 50 bytes | s2c: 106 bytes
  <<< @0        220 demo-ftp ready
  >>> @0        USER analyst
  <<< @20       331 Password required
  >>> @14       PASS hunter2
  <<< @43       230 Login successful
  >>> @28       RETR backup-2026.zip
  <<< @65       150 Opening BINARY mode data connection
  (7 strings of >= 6 characters)
```

`@N` is the position of the string inside that direction's rebuilt stream.
`[utf16le]` and `[utf16be]` mark UTF-16LE and UTF-16BE text.

`python3 -m pcaptools strings ...` and `python3 stream_strings.py ...` are equivalent.

| Option | Meaning |
|---|---|
| `--ip A`, `--port N` | only connections with this IPv4/IPv6 address or TCP port |
| `--flow SPEC` | only these 1-based flow number(s) from `flows` (e.g. `2`, `1,3-5`) |
| `--direction c2s\|s2c\|both` | client-to-server, server-to-client or both (default) |
| `--min-len N` | shortest string to print (default 6) |
| `--encoding ascii\|utf16le\|utf16be\|utf16\|both` | which text to look for; `utf16` auto-detects LE/BE (default `both`) |
| `--grep REGEX` | only matching strings; start with `(?i)` to ignore case |
| `--no-trim` | keep a leading length byte (see below) |
| `--interleave` | merge `c2s` (`>>>`) and `s2c` (`<<<`) in packet arrival order |
| `--json` | machine-readable output for other scripts |
| `--out FILE` | write to a file |
| `--max-gap-mb N` | most missing data to zero-fill per stream (default 64) |

Examples:

```sh
python3 -m pcaptools strings samples/demo.pcap --grep '(?i)pass|token|secret'
python3 -m pcaptools strings samples/demo.pcap --flow 2 --interleave
python3 -m pcaptools strings samples/demo.pcap --flow 3 --encoding utf16
python3 -m pcaptools strings samples/demo.pcap --ip 10.0.0.20 --json --out result.json
```

### 3. Keep the bytes: `dump`

Saves each rebuilt stream unchanged, for other tools or later analysis (`carve` can
read these files directly).

```console
$ python3 -m pcaptools dump samples/demo.pcap --flow 1 --direction c2s --out-dir out
out/flow0001_10.0.0.10_51200-10.0.0.20_80_c2s.bin: 103 bytes
wrote 1 file(s)
```

Existing files are kept unless you add `--force`. Flow numbers stay globally consistent
across the capture even when filtered with `--ip` or `--port`.

### 4. Group RedLine C2 exfiltration targets: `redline`

Automatically locates RedLine Stealer C2 streams in a capture—or reads a
`pcaptools strings --json` report or Wireshark *Follow TCP Stream* (ASCII/raw)
export—and groups extracted strings into four sections:

1. **C2 channel** — transport (`net.tcp (MC-NBFX)` or `HTTP SOAP/XML`), C2 endpoint,
   ordered WCF RPC calls, authorization token, and enabled `Scan*` modules.
2. **Victim fingerprint** — hardware ID, timezone, OS, screen size, CPU, RAM,
   antivirus, username, hostname, hollowed execution path (`FileLocation`), external
   IP/location, release ID, and screenshot presence (raw or base64 PNG).
3. **Exfiltration targets sent by C2** — file-grabber rules & patterns, Chromium
   browser profiles, Gecko/other browsers, non-browser apps, desktop crypto wallets,
   browser wallet extensions (with unique extension ID counts), and targeted
   environment variables / API keys.
4. **Victim upload / exfiltrated data** — running process count & suspicious command
   lines (e.g., PowerShell / `cmd.exe` loaders), saved browser credentials, stolen
   cookie counts per browser/profile, URLs/emails, stolen file paths, and embedded
   ZIP/OOXML or PDF content markers.

```sh
python3 -m pcaptools redline samples/demo_redline.pcap
python3 redline_stream_extract.py samples/demo_redline.pcap --json --out report.json
python3 redline_stream_extract.py strings_report.json
python3 redline_stream_extract.py wireshark_follow_stream.txt
```

`python3 -m pcaptools redline ...` and `python3 redline_stream_extract.py ...` are equivalent.

| Option | Meaning |
|---|---|
| `--ip A`, `--port N` | only connections with this IPv4/IPv6 address or TCP port |
| `--flow SPEC` | only these 1-based flow number(s) from `flows` (e.g. `72`, `1,3-5`) |
| `--all-flows` | analyze all matched flows even if RedLine auto-detection does not trigger |
| `--max-gap-mb N` | most missing data to zero-fill per stream (default 64) |
| `--json` | machine-readable JSON output |
| `--out FILE` | write report to a file (refuses to overwrite the input file) |

#### Validation across public RedLine captures

Tested against four public real-world RedLine Stealer captures spanning 2023–2024
(Unit 42 and [Malware-Traffic-Analysis.net](https://www.malware-traffic-analysis.net/)),
plus three non-RedLine malware captures as negative controls. None of these malware
captures are stored in this repository.

| Public capture | Transport | Auto-detected C2 flow | Key extracted targets & uploads |
|---|---|---|---|
| Unit 42 Wireshark Quiz (Jul 2023) | `net.tcp (MC-NBFX)` | `FLOW 72` (`194.26.135.119:12432`, `MSValue1..3`) | 2 file-grabber rules, 36 Chromium, 8 Gecko, 4 apps, 10 desktop wallets, 32 extensions (31 unique), 77 env vars; 25 processes (PowerShell loader), Edge credentials, stolen `.docx` (OOXML), PNG; `carve`: the 1,991-byte DOCX and the full 1536x864 PNG screenshot, both with valid structure |
| MTA `2023-03-02` (Rig EK -> RedLine) | `net.tcp (MC-NBFX)` | `FLOW 4` (`62.204.41.175:44271`, `MSValue1..3`) | 2 file-grabber rules, 36 Chromium, 8 Gecko, 4 apps, 32 extensions, 77 env vars; Win 7 Pro x64, 12 processes (`cmd.exe` loaders), PNG |
| MTA `2024-10-07` (RedLine post-infection) | `net.tcp (MC-NBFX)` | `FLOW 1` (`204.10.160.224:27667`, `Field1..3`) | 2 file-grabber rules, 54 Chromium, 24 Gecko/other browsers, 5 apps, 22 desktop wallets, 277 extensions, 77 env vars; `RegSvcs.exe`, `DESKTOP-WIN10PC`, Firefox credentials, 49 Edge cookies, PNG |
| MTA `2024-10-23` (RedLine infection) | `HTTP SOAP/XML` | `FLOW 1` (`188.190.10.10:55123`, `CheckConnect`..`GetUpdates`) | 9 enabled `Scan*` modules, 2 file-grabber rules, 36 Chromium, 8 Gecko, 4 apps; `RegSvcs.exe`, external IP/location, `ReleaseID`, 38 processes, Firefox/Thunderbird cookies, stolen `.txt` & `.docx` (base64 OOXML), base64 PNG |
| MTA `2024-10-07` negative controls (Formbook, Astaroth/Guildma, unidentified) | — | **0 / 3 false positives** (exit code 1) | Correctly rejected as non-RedLine traffic |

> Note: `redline` is a heuristic string, MC-NBFX, and SOAP/XML extractor—not a full
> WCF decoder. Confirm critical findings against the raw stream before reporting.

### 5. Carve files: `carve`

Finds files inside the rebuilt streams by their signature and cuts each one out where
it really ends, found by walking the format's own structure:

| Type | Starts with | End found from |
|---|---|---|
| ZIP, DOCX/XLSX/PPTX, ODT/ODS/ODP, JAR, APK | `PK\x03\x04` | end-of-central-directory record whose offsets point back to the start |
| PNG | `\x89PNG\r\n\x1a\n` | chunk walk up to `IEND` |
| JPEG | `FF D8 FF` | marker walk up to `FF D9` |
| PDF | `%PDF-` | last `%%EOF` before the next PDF |

Several files in one stream are fine. Signatures inside a file already carved (the
other members of a ZIP, for example) are not reported again.

Each file is then checked and listed with its stream offsets, size, SHA-256, MD5 and a
status:

- `OK`: the end was found and the checks pass (every ZIP member's CRC via `testzip`,
  every PNG chunk CRC and the decoded image size).
- `DAMAGED`: the end was found but a check fails, e.g. a CRC error.
- `INCOMPLETE`: the stream ends before the file does. What is there is saved.
- signature hits that are not real files are listed and skipped.

ZIP files are typed from their members (`word/document.xml` makes a DOCX, `xl/` an
XLSX, `ppt/` a PPTX), and the name of the file is taken from the stream when it appears
just before the data (`C:\Users\...\report.docx` gives `report.docx`). `--text` prints
the text of DOCX/XLSX/PPTX/ODF documents.

**Files sent inside .NET binary XML.** RedLine, like other WCF `net.tcp` programs,
uploads a stolen file as a `byte[]` in .NET binary XML (MC-NBFX). Each piece of the
array has a record type byte and a length in front of it, and a long array is split
over several records. In the real case the DOCX is a 1,989-byte `Bytes16Text` record
(`A0 C5 07`) followed by a 2-byte `Bytes8TextWithEndElement` record (`9F 02`).
Cutting from `PK\x03\x04` to the end record leaves `9F 02` inside the ZIP, exactly
where the comment length belongs, so that copy claims a 671-byte comment that does
not exist. The screenshot PNG has the same problem inside its last CRC. `carve` sees
the record header in front of the signature, joins the records first, and so writes
the file exactly as it was sent. `--no-nbfx` turns this off and cuts the raw bytes, as
the old one-liner did.

```console
$ python3 -m pcaptools carve samples/demo_carve.pcap --flow 2 --direction c2s --text --out-dir out
==============================================================================
FLOW 2  10.0.0.10:51100 -> 198.51.100.77:12432   1970-01-01 00:16:44.500 .. 1970-01-01 00:16:50.500 UTC
------------------------------------------------------------------------------
CLIENT -> SERVER: 5210 bytes, 2 file(s) carved
  #1  PNG   @152..4147  3993 bytes  OK  [MC-NBFX framed]
       details: 96x64 8-bit RGB, 3 chunks, image data complete, all CRCs OK
       note   : joined 2 MC-NBFX byte records; dropped 2 framing byte(s) between them
       sha256 : 13b64045a3434fcb5778df8b404bc03e516c753d7e50be9ee09c822cd99415f4
       md5    : d9bc4a355882ef0a0b3af4fe01d6c62a
       saved  : out/flow0002_c2s_off00000152.png
  #2  DOCX  @4344..5207  861 bytes  OK  [MC-NBFX framed]
       name   : q3-plan.docx (seen in stream before the file)
       details: 5 member(s), 366 bytes uncompressed, all CRCs OK
       members: [Content_Types].xml, _rels/.rels, word/document.xml, word/media/extra0.xml, word/media/extra1.xml
       note   : joined 2 MC-NBFX byte records; dropped 2 framing byte(s) between them
       sha256 : aad064da3d3d4ff8ec5e560e30815c16b1683a43ab4e46c829b1cb525044d457
       md5    : 1cbca45f09c2f0dad84f880100b792cf
       text   : Demo plan for Q3.
                 This file is synthetic test data.
       saved  : out/flow0002_c2s_off00004344_q3-plan.docx
2 file(s) carved into out
```

The input is a capture or a raw stream file, e.g. one saved by `dump` or by
Wireshark's *Follow TCP Stream > Show as Raw > Save as*:

```sh
# list what is in a capture, without saving anything
python3 -m pcaptools carve samples/demo_carve.pcap

# the RedLine upload: client-to-server side of the C2 port
python3 -m pcaptools carve CAPTURE.pcap --port 12432 --direction c2s --text --out-dir out

# a raw stream file, as in the old workflow (c2_upload.bin)
python3 -m pcaptools carve c2_upload.bin --types zip --text --out-dir out
python3 carve_docx.py c2_upload.bin --text --out-dir out        # same thing
```

| Option | Meaning |
|---|---|
| `--ip A`, `--port N`, `--flow SPEC` | which connections to carve (captures only) |
| `--direction c2s\|s2c\|both` | which side of each connection (default both) |
| `--raw` | read the input as raw stream bytes even if it starts like a capture |
| `--types LIST` | `zip,png,jpeg,pdf` (default all; `docx`/`xlsx`/`pptx` mean `zip`) |
| `--out-dir DIR` | save the files here; without it they are only listed |
| `--force` | overwrite files that already exist |
| `--text` | print the text of carved documents |
| `--no-nbfx` | do not join MC-NBFX byte records |
| `--max-size-mb N` | most bytes kept for a file whose end is missing (default 64) |
| `--json` | machine-readable output |

Saved files are named `flowNNNN_DIR_offOFFSET_NAME`, e.g.
`flow0072_c2s_off00540329_Top_secret_ducment.docx`, so each one can be traced back to
its flow, direction and byte offset. The exit status is 1 when nothing was found.

### 6. Everything at once: `triage`

`triage` finds the suspected RedLine C2 flows and, for each one, saves the rebuilt
streams, the strings, the grouped RedLine report and the carved files in one folder.
It starts by printing the SHA-256 of the capture and ends with a `SHA256SUMS` file
covering everything it wrote, so the results can be verified later with
`sha256sum -c`.

```console
$ python3 -m pcaptools triage samples/demo_carve.pcap --out-dir case
Evidence  samples/demo_carve.pcap
  sha256  7ecb56e2bde693dca860b7c2847d287e48c112c4f00c558e86e41166b86e2f2b

[1/5] flows    2 TCP flow(s), 1 suspected RedLine C2 -> case/flows.txt

==============================================================================
FLOW 2  10.0.0.10:51100 -> 198.51.100.77:12432   1970-01-01 00:16:44.500 .. 1970-01-01 00:16:50.500 UTC
[2/5] dump     c2s: 5210 bytes -> case/flow0002_c2s.bin
[2/5] dump     s2c: 334 bytes -> case/flow0002_s2c.bin
[3/5] strings  >= 6 characters, both directions -> case/flow0002_strings.txt
[4/5] redline  grouped C2 config and stolen data -> case/flow0002_redline.txt (+ .json)
               C2 endpoint      : 198.51.100.77:12432 (net.tcp (MC-NBFX))
               RPC calls        : MSValue3
               Victim           : user demo, HWID 0DE40123456789ABCDEF0123456789AB, Windows 10 Pro x64
               Targets from C2  : 1 Chromium profiles, 1 Gecko/other browsers, 0 other apps, 1 desktop wallets, 1 wallet extensions, 2 env variables
               Stolen data      : 1 saved credential(s), 0 process(es) (0 suspicious), 1 stolen file path(s)
                 credential     : Microsoft_[Edge]: https://shop.example.test/ | demo@example.test | Demo-Pass-123
                 stolen file    : C:\Users\demo\Documents\q3-plan.docx
[5/5] carve    2 file(s) -> case/carved
               #1  PNG   @152..4147  3993 bytes  OK  [MC-NBFX framed]
               ...
               #2  DOCX  @4344..5207  861 bytes  OK  [MC-NBFX framed]
               ...

SHA-256 of 9 output file(s) -> case/SHA256SUMS  (check: cd case && sha256sum -c SHA256SUMS)
```

```text
case/
├── flows.txt                 every flow, suspected RedLine flows marked
├── flow0002_c2s.bin          rebuilt client-to-server stream (the upload)
├── flow0002_s2c.bin          rebuilt server-to-client stream (the C2 config)
├── flow0002_strings.txt      strings of both directions with offsets
├── flow0002_redline.txt      grouped RedLine report (.json too)
├── carved/                   carved files
├── triage.json               everything above in one JSON, with the capture's SHA-256
└── SHA256SUMS                hashes of all output files
```

Options: `--ip`, `--port`, `--flow` to narrow the capture; `--all-flows` to process
every flow with data, not only suspected RedLine ones; `--min-len`, `--types`,
`--no-nbfx`, `--max-gap-mb`, `--max-size-mb` as in the other commands; `--force` to
overwrite an earlier run. The exit status is 1 when no RedLine flow is found.

## Wireshark and this CLI on the same capture

The task: find what was downloaded on TCP port 3200 and save the file. The capture is
`http_with_jpegs.cap.gz` from the Wireshark
[SampleCaptures wiki](https://wiki.wireshark.org/SampleCaptures) (unpack it first). It
is not part of this repository.

### In Wireshark

The filter `tcp.port==3200` still leaves 209 of the 483 packets. The request is visible
in packet 278, but the answer is spread over many `[TCP segment of a reassembled PDU]`
rows. To read it you use *Follow > TCP Stream*, and to save the picture you use
*File > Export Objects > HTTP*.

### With this CLI

```console
$ python3 -m pcaptools strings http_with_jpegs.cap --port 3200 \
    --grep '^(GET|Host:|HTTP/|Content-Type|Content-Length)'
warning: IP fragment: 19
==============================================================================
FLOW 19  10.1.1.101:3200 -> 10.1.1.1:80   2004-11-19 22:29:24.987 .. 2004-11-19 22:29:25.542 UTC
------------------------------------------------------------------------------
CLIENT -> SERVER: 637 bytes
  @0        GET /Websidan/2004-07-SeaWorld/fullsize/DSC07858.JPG HTTP/1.1
  @144      Host: 10.1.1.1
  (2 strings of >= 6 characters matching --grep)
------------------------------------------------------------------------------
SERVER -> CLIENT: 191777 bytes
  @0        HTTP/1.1 200 OK
  @191      Content-Length: 191515
  @234      Content-Type: image/jpeg
  (3 strings of >= 6 characters matching --grep)
```

Request and response, each as one stream, on one screen. To save the picture, carve it
from the server side:

```console
$ python3 -m pcaptools carve http_with_jpegs.cap --port 3200 --direction s2c --out-dir out
...
SERVER -> CLIENT: 191777 bytes, 1 file(s) carved
  #1  JPEG  @262..191777  191515 bytes  OK  [raw]
       details: 960x1280
       sha256 : 2e79767d8e87877225e7bc798b93001e0d90f6ab1c62238d55efd77e6daaca54
       md5    : 74da406ca3055d0e56080b796c670ee3
       saved  : out/flow0019_s2c_off00000262.jpg
```

The JPEG is 960x1280 and 191515 bytes, the same size as `Content-Length`. Without
`--port`, `carve` finds all five JPEGs in the capture.

### When each one helps

- The CLI helps when you want the answer as text: to repeat it, pipe it, run it over
  many captures, or work on a machine without a desktop.
- Wireshark is better for inspecting single packets and protocol fields. Its
  *Export Objects* also decodes HTTP `chunked`/`gzip` bodies, which `carve` does not,
  and it reassembles IP fragments, which this tool does not (hence the warning above).

## More examples on public captures

These runs also use captures from the SampleCaptures wiki, so you can repeat
them. The files are not part of this repository. Output is shortened to the relevant
lines; addresses of people and login data are masked here, the tool prints them in full.

### Email: who logged in and what was sent (`smtp.pcap`)

```console
$ python3 -m pcaptools strings smtp.pcap --direction c2s \
    --grep '^(EHLO|AUTH|MAIL|RCPT|Subject:|Z3V|cHV)|filename='
CLIENT -> SERVER: 14705 bytes
  @0        EHLO GP
  @9        AUTH LOGIN
  @21       <base64 user name, masked>
  @51       <base64 password, masked>
  @69       MAIL FROM: <****@patriots.in>
  @105      RCPT TO: <****@yahoo.co.in>
  @233      Subject: SMTP
  @3626     	filename="NEWS.txt"
```

One command shows that the login crossed the network unprotected (`AUTH LOGIN` is only
base64 encoded), who the mail went to, and the name of the attachment.

### IPv6 web traffic (`v6-http.cap`)

```console
$ python3 -m pcaptools strings v6-http.cap --grep '^(GET|Host|User-Agent|HTTP|Server)'
CLIENT -> SERVER: 240 bytes
  @0        GET / HTTP/1.0
  @16       Host: cl-1985.ham-01.de.sixxs.net
  @166      User-Agent: Lynx/2.8.6rel.2 libwww-FM/2.14 SSL-MM/1.4.1 OpenSSL/0.9.8b
SERVER -> CLIENT: 2259 bytes
  @0        HTTP/1.1 200 OK
  @54       Server: Apache
```

### VLAN-tagged capture with lost packets (`vlan.cap.gz`, unpack first)

```console
$ python3 -m pcaptools flows vlan.cap
FLOW 1  131.151.32.21:6000 -> 131.151.32.129:1162   ...   (no handshake: direction guessed)
    CLIENT -> SERVER: 6944 bytes (32 bytes missing from capture, zero-filled)
    SERVER -> CLIENT: 56780 bytes (3552 bytes missing from capture, zero-filled)
FLOW 2  131.151.32.21:6000 -> 131.151.32.129:1173   ...   (no handshake: direction guessed)
    CLIENT -> SERVER: 736 bytes
    SERVER -> CLIENT: 10204 bytes
```

The tool states what is missing instead of silently joining the pieces.

## What it handles

- pcap (both byte orders, microsecond and nanosecond) and pcapng
- Ethernet (including VLAN tags), Linux cooked capture v1 and v2, raw IP
- IPv4 and IPv6
- out-of-order and retransmitted segments; for overlaps the first copy captured wins
- sequence number wraparound, and a port pair reused by a new connection
- RedLine Stealer C2 grouping for both `net.tcp://` (MC-NBFX) and `HTTP SOAP/XML`
  variants, from `.pcap`/`.pcapng`, `strings --json`, or Wireshark ASCII/raw exports
- carving ZIP/OOXML/ODF, PNG, JPEG and PDF files from captures or raw stream files,
  including files split over MC-NBFX byte records

## Reading the results honestly

- **"bytes missing from capture, zero-filled"**: segments were lost. Offsets stay
  correct, but anything in the hole is unknown, and files cut from that stream may be
  damaged.
- **"bytes skipped"**: data lay too far past a hole (see `--max-gap-mb`).
- **"direction guessed"**: no handshake was captured, so the higher port is assumed
  to be the client. Data lost before the first captured byte cannot be detected,
  and neither can data lost after the last one.
- **Warnings** on standard error count truncated packets, IP fragments, unsupported
  link types and a cut-off file.
- A first character whose code equals the length of the rest is treated as a
  length prefix and removed. Use `--no-trim` if that removes real text.
- **Byte counts next to Wireshark**: a stream here counts each byte once. Wireshark's
  per-packet `tcp.len` total can be larger, because it counts retransmitted bytes and
  TCP zero-window probes again. In the Unit 42 capture the upload is 542,385 bytes
  (the same as *Follow TCP Stream*); the `tcp.len` total is 542,386 because frame
  2055 is a 1-byte zero-window probe that frame 2058 sends again.
- **Carved files**: `OK` means the structure is complete and its checksums match, not
  that the content is harmless. A `DAMAGED` or `INCOMPLETE` file is still saved so it
  can be examined, but report it as partial. If the stream had zero-filled gaps, check
  whether they fall inside a carved file's offsets.

## Limitations

TCP only. No IP fragment reassembly, no TLS decryption, no general protocol decoding,
and no live capture. Streams are rebuilt in memory, so filter very large captures with
`--ip` or `--port`. The `redline` subcommand is heuristic and does not decode
HTTP `gzip`/`chunked` transfer encodings or custom-encrypted/TLS-wrapped C2 payloads.
`carve` works on the bytes as they are in the stream: it does not undo HTTP
`chunked`/`gzip` encoding or base64 (as in the SOAP/XML variant), does not handle
ZIP64, and does not join a file split across several connections.

## Tests

```sh
python3 -m unittest discover -s tests -t .
```

The unit tests (90 tests) build synthetic captures and files in memory—covering
capture parsing, TCP reassembly, ASCII/UTF-16 extraction, stream triage, both RedLine
MC-NBFX and HTTP SOAP/XML variants, carving of every supported format (raw and
MC-NBFX framed, truncated, damaged, false hits), the `carve` and `triage` commands,
and the bundled `samples/` walkthroughs. GitHub Actions runs them on Python 3.10–3.13.

## Use responsibly

Analyze only traffic you are authorized to analyze. Output can contain passwords and
personal data: store and share it accordingly.

## License

MIT
