# Design: pcap-stream-tools, version 1

## Purpose

Rebuild TCP streams from a packet capture and print the readable strings with their
byte offsets, like `strings` applied to reassembled streams. Reusable across cases.

## Approaches considered

- **Small standard-library package (chosen).** Later tools can reuse the reader and reassembly.
- **Single script.** Simplest to read, but gets crowded as tools are added.
- **scapy or dpkt.** Less parsing code, but adds an install step and reassembly is still custom.

## Goals and non-goals

- Goals: common capture types, honest reporting of missing data, no dependencies,
  safe on malformed input.
- Non-goals: protocol decoding, TLS decryption, IP fragment reassembly, live capture.
  Grouping of extracted strings and file carving are possible later additions.

## Behaviour

- pcap (both byte orders, microsecond and nanosecond) and pcapng.
- Ethernet with VLAN, Linux SLL and SLL2, raw IP. IPv4 and IPv6.
- Sequence wraparound handled; first arrival wins for retransmissions and overlaps.
- Lost segments are zero-filled and reported; total filling is capped.
- A new SYN with a different initial sequence number starts a new flow.
- Subcommands: `flows`, `strings` (text or JSON, regex filter), `dump` (raw streams).
