#!/usr/bin/env python3
"""Standalone decoder for Sony E-mount sigrok captures (.sr) — no sigrok required.

Continues Entropy512/emount_tools: his decoder lives in a libsigrokdecode branch and needs
sigrok-cli/PulseView to run. This reads the same .sr files directly and can emit the same
annotation text his `emount_plotdata.py` consumes, so the existing analysis pipeline works
without installing sigrok.

Protocol (from his captures README):
  * CS (active high) frames each transfer; one frame per high period.
  * Frame: 0xF0 sync, <u16 len LE> <u8 type> <u8 seq> <payload> <u16 checksum LE> 0x55.
  * 8N1, LSB first, 750 kbaud or 1.5 Mbaud (negotiated; detected per frame from the sync
    byte's low time — 5 bit times).
  * Checksum is the low 16 bits of the sum of the bytes from the length field through the
    payload.

Channels (order in the .sr metadata): BODY_VD_LENS, VCC, LENS_CS_BODY, RXD, TXD, BODY_CS_LENS.
RX = lens → body (RXD, LENS_CS_BODY), TX = body → lens (TXD, BODY_CS_LENS).

Usage:
    emount_decode.py capture.sr                 # summary
    emount_decode.py capture.sr --sigrok        # plotdata-compatible lines
    emount_decode.py capture.sr --json          # machine readable
    emount_decode.py capture.sr --summary       # command counts + timing
"""

import argparse
import json
import struct
import sys
import zipfile
from pathlib import Path

# channel indices in metadata order
CH_VD_LENS, CH_VCC, CH_RX_CS, CH_RXD, CH_TXD, CH_TX_CS = range(6)


def load_sr(path):
    z = zipfile.ZipFile(path)
    meta = z.read("metadata").decode("ascii", "replace")
    rate = 6_000_000
    for line in meta.splitlines():
        if line.startswith("samplerate="):
            toks = line.split("=", 1)[1].split()
            val = float(toks[0])
            unit = toks[1].lower() if len(toks) > 1 else "hz"
            rate = int(val * {"hz": 1, "khz": 1e3, "mhz": 1e6, "ghz": 1e9}[unit])
    names = sorted((n for n in z.namelist() if n.startswith("logic-1-")),
                   key=lambda s: int(s.rsplit("-", 1)[-1]))
    data = b"".join(z.read(n) for n in names)
    return rate, data


def _bit(byte, n):
    return (byte >> n) & 1


def cs_windows(data, cs_bit):
    """Yield (start, end) sample pairs where the CS line is high."""
    n, i = len(data), 0
    while i < n:
        if _bit(data[i], cs_bit) == 1:
            j = i
            while j < n and _bit(data[j], cs_bit) == 1:
                j += 1
            yield i, j
            i = j
        else:
            i += 1


def decode_window(data, start, end, data_bit):
    """Yield (sync_sample, baud, bytes) frames found in one CS-high window."""
    i = start
    while i < end:
        # skip idle-high to the next falling edge = sync bit start
        while i < end and _bit(data[i], data_bit) == 1:
            i += 1
        if i >= end:
            return
        t0 = i
        k = t0
        while k < end and _bit(data[k], data_bit) == 0:
            k += 1
        if k >= end:
            return
        low = k - t0
        bitw = low / 5.0  # sync = start bit + four 0 data bits
        if bitw < 2.0 or bitw > 40.0:
            return
        baud = 1_500_000 if bitw < 6.0 else 750_000
        # collect bytes from t0 while the transfer is well-formed
        buf = bytearray()
        pos = t0
        while pos < end:
            if _bit(data[pos], data_bit) != 0:
                break
            b = 0
            for n in range(8):
                t = int(pos + (1.5 + n) * bitw)
                if t >= end:
                    break
                b |= _bit(data[t], data_bit) << n
            tstop = int(pos + 9.5 * bitw)
            if tstop >= end or _bit(data[tstop], data_bit) != 1:
                break
            buf.append(b)
            # next start bit
            k = int(pos + 10 * bitw)
            while k < end and _bit(data[k], data_bit) == 1:
                k += 1
            if k >= end:
                break
            pos = k
        if buf:
            yield t0, baud, bytes(buf)
        i = pos + 1


def parse_frame(buf):
    """Parse a raw frame that begins with the 0xF0 sync byte."""
    if not buf or buf[0] != 0xF0:
        return None
    body = buf[1:]
    if len(body) < 6:
        return None
    ln, typ, seq = struct.unpack_from("<HBB", body, 0)
    total = ln - 1  # his decoder: Plen counts one more than the bytes following the sync
    if total <= 0 or len(body) < total:
        return None
    payload = body[4:total - 3]
    checksum = struct.unpack_from("<H", body, total - 3)[0]
    calc = sum(body[:4 + len(payload)]) & 0xFFFF
    return {
        "len": ln, "type": typ, "seq": seq, "payload": payload,
        "checksum": checksum, "checksum_ok": calc == checksum,
        "stop": body[total - 1], "extra": len(body) - total,
    }


def frames(path):
    rate, data = load_sr(path)
    out = []
    for name, data_bit, cs_bit, rxtx in (("RX", CH_RXD, CH_RX_CS, 0),
                                         ("TX", CH_TXD, CH_TX_CS, 1)):
        for start, end in cs_windows(data, cs_bit):
            for t0, baud, buf in decode_window(data, start, end, data_bit):
                p = parse_frame(buf)
                if p:
                    p.update(time=t0 / rate, baud=baud, rxtx=rxtx, direction=name)
                    out.append(p)
    out.sort(key=lambda f: f["time"])
    return rate, out


def sigrok_line(f):
    """The annotation text his emount_plotdata.py parses."""
    return ('{:.6f}, Plen: {:04X}, ftype: {:02X}, snum: {:02X}, speed: {}, rxtx: {}, '
            'extra: {}, csum: {:04X}, data: "{}"').format(
        f["time"], f["len"], f["type"], f["seq"], float(f["baud"]), f["rxtx"],
        f["extra"], f["checksum"], f["payload"].hex().upper())


def summary(frames_):
    import collections
    per_dir = collections.Counter()
    id_counts = collections.defaultdict(collections.Counter)
    for f in frames_:
        per_dir[f["direction"]] += 1
        if f["payload"]:
            id_counts[f["direction"]][f["payload"][0]] += 1
    print(f"frames: RX={per_dir['RX']} TX={per_dir['TX']}  checksum ok={sum(f['checksum_ok'] for f in frames_)}/{len(frames_)}")
    for d in ("TX", "RX"):
        print(f"  {d} command ids:", ", ".join(f"{k:#04x}×{v}" for k, v in sorted(id_counts[d].items())[:12]))
    # cadence of the most common command per direction
    for d in ("TX", "RX"):
        by = collections.defaultdict(list)
        for f in frames_:
            if f["direction"] == d and f["payload"]:
                by[f["payload"][0]].append(f["time"])
        for cid, ts in sorted(by.items(), key=lambda kv: -len(kv[1]))[:2]:
            if len(ts) > 3:
                import statistics
                dts = [ts[i + 1] - ts[i] for i in range(len(ts) - 1)]
                print(f"  {d} 0x{cid:02x}: {len(ts)} frames, median interval {statistics.median(dts)*1000:.3f} ms "
                      f"({1/statistics.median(dts):.2f} Hz)")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("sr", help="sigrok .sr capture")
    ap.add_argument("--sigrok", action="store_true", help="emit plotdata-compatible lines")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--summary", action="store_true")
    ap.add_argument("--all", action="store_true", help="summary plus all frames")
    args = ap.parse_args()

    rate, frames_ = frames(args.sr)
    if args.json:
        print(json.dumps([{k: v for k, v in f.items() if k != "payload"} |
                          {"payload": f["payload"].hex()} for f in frames_], indent=1))
        return 0
    if args.sigrok:
        for f in frames_:
            print("sony_emount: " + sigrok_line(f))
        return 0
    if args.summary or args.all:
        print(f"{args.sr}: {len(frames_)} frames at {rate} Hz")
        summary(frames_)
        if args.all:
            for f in frames_:
                print(f"{f['time']:.6f} {f['direction']} type={f['type']:02x} "
                      f"len={f['len']:3d} {f['payload'][:1].hex() or '-'}")
        return 0
    print(f"{args.sr}: {len(frames_)} frames")
    for f in frames_[:12]:
        print("  " + sigrok_line(f))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except BrokenPipeError:
        # e.g. piped into head(1); avoid the traceback on shutdown
        try:
            sys.stdout.close()
        except Exception:
            pass
        sys.exit(0)
