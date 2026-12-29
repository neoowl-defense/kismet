# Usage: frames.py write <pcap>      the test pcap: an open and an encrypted network, 12 s
#        frames.py check <pcapng>... cut|whole
# "cut" fails unless every data frame ends after its 802.11 header; "whole" fails unless the
# contents are there, which shows the test would notice them.
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
AP = mac("02:00:00:00:44:a1")
CL = mac("42:00:00:00:44:99")
OPEN, CRYPT = b"CONTENTS-OF-AN-OPEN-NETWORK", b"CONTENTS-OF-A-LOCKED-NETWORK"
T0 = 1_790_000_000
BI = 102_400            # beacon interval in us

def hdr(fc, flags, a1, a2, a3, seq):
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", (seq & 0xfff) << 4)

def beacon(tsf, seq):
    return hdr(0x80, 0, BC, AP, AP, seq) + struct.pack("<QHH", tsf, 100, 0x0401) \
        + b"\x00\x0cheaders-only" + b"\x01\x04\x82\x84\x8b\x96" + b"\x03\x01\x06"

def open_data(seq, qos):
    # LLC/SNAP, IPv4, UDP to port 9, with readable contents
    udp = struct.pack(">HHHH", 4000, 9, 8 + len(OPEN), 0) + OPEN
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0, b"\x0a\0\0\x01", b"\x0a\0\0\x02")
    return hdr(0x88 if qos else 0x08, 0x02, CL, AP, AP, seq) + (b"\0\0" if qos else b"") \
        + b"\xaa\xaa\x03\0\0\0\x08\x00" + ip + udp

def locked_data(seq):
    # to the AP, protected: CCMP header, contents, MIC
    return hdr(0x08, 0x41, AP, CL, BC, seq) + struct.pack("<HBBI", seq, 0, 0x20, 0) + CRYPT + bytes(8)

def deauth(seq):
    return hdr(0xc0, 0, CL, AP, AP, seq) + struct.pack("<H", 7)

def write(path):
    radiotap = struct.pack("<BBHIHHb", 0, 0, 13, (1 << 3) | (1 << 5), 2437, 0x00a0, -50)
    frames = []
    for n in range(12_000_000 // BI):
        t = n * BI
        frames += [(t, beacon(t, 5 * n)), (t + 10_000, open_data(5 * n + 1, False)),
                   (t + 20_000, open_data(n, True)), (t + 30_000, locked_data(n)),
                   (t + 40_000, deauth(5 * n + 2))]
    with open(path, "wb") as f:
        f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 127))
        for t, p in frames:
            p = radiotap + p
            f.write(struct.pack("<IIII", T0 + t // 1_000_000, t % 1_000_000, len(p), len(p)) + p)

def packets(raw):
    # Enhanced packet blocks of a pcapng; a stream may end inside one
    pos, linktypes = 0, []
    while pos + 12 <= len(raw):
        kind, size = struct.unpack_from("<II", raw, pos)
        if size < 12 or pos + size > len(raw):
            return
        if kind == 1:
            linktypes.append(struct.unpack_from("<H", raw, pos + 8)[0])
        elif kind == 6:
            iface, _, _, caplen = struct.unpack_from("<IIII", raw, pos + 8)
            data = raw[pos + 28:pos + 28 + caplen]
            if linktypes[iface] == 127:
                data = data[struct.unpack_from("<H", data, 2)[0]:]
            yield data
        pos += size

def check(path, want):
    raw = open(path, "rb").read()
    seen = {"beacon": 0, "deauth": 0, "data": 0, "contents": 0}
    for p in packets(raw):
        if p[0] == 0x80: seen["beacon"] += 1
        elif p[0] == 0xc0:
            # what the forged-disconnect detector reads: sequence number and reason
            seen["deauth"] += len(p) == 26 and p[24:26] == b"\x07\x00"
        elif p[0] in (0x08, 0x88):
            seen["data"] += 1
            seen["contents"] += len(p) > (26 if p[0] == 0x88 else 24)
    readable = OPEN in raw or CRYPT in raw
    ok = seen["beacon"] and seen["deauth"] and seen["data"]
    if want == "cut":
        ok = ok and not seen["contents"] and not readable
    else:
        ok = ok and seen["contents"] and OPEN in raw and CRYPT in raw
    print("%s %s: %s" % ("ok  " if ok else "FAIL", path.split("/")[-1], seen))
    return bool(ok)

if sys.argv[1] == "write":
    write(sys.argv[2])
else:
    results = [check(path, sys.argv[-1]) for path in sys.argv[2:-1]]
    sys.exit(0 if results and all(results) else 1)
