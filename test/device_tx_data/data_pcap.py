# Write a pcap (DLT 105) of an access point, a station that sends and receives data, one that only
# is sent data, and one that only sends management frames. Usage: data_pcap.py <outfile>
import struct, sys

def mac(s): return bytes.fromhex(s.replace(":", ""))
BC = mac("ff:ff:ff:ff:ff:ff")
AP = mac("02:00:00:00:44:a1")
TALKS = mac("42:00:00:00:44:01")
SILENT = mac("42:00:00:00:44:02")
PROBES = mac("42:00:00:00:44:03")

seq = 0
def frame(fc, flags, a1, a2, a3, body):
    global seq
    seq = (seq + 1) & 0xfff
    return struct.pack("<BBH", fc, flags, 0) + a1 + a2 + a3 + struct.pack("<H", seq << 4) + body

TO_AP, FROM_AP = 0x41, 0x42     # protected
SSID = b"\x00\x07tx-data"
RATES = b"\x01\x08\x82\x84\x8b\x96\x0c\x12\x18\x24"
DATA = bytes(range(8)) + b"\x5a" * 100

frames = [frame(0x80, 0, BC, AP, AP, struct.pack("<QHH", 1, 100, 0x0011) + SSID + RATES + b"\x03\x01\x06")]
frames += [frame(0x08, TO_AP, AP, TALKS, BC, DATA) for _ in range(5)]
# The access point passes them on, with the station as their source
frames += [frame(0x08, FROM_AP, BC, AP, TALKS, DATA) for _ in range(5)]
frames += [frame(0x08, FROM_AP, TALKS, AP, AP, DATA) for _ in range(3)]
frames += [frame(0x08, FROM_AP, SILENT, AP, AP, DATA) for _ in range(7)]
frames += [frame(0x40, 0, BC, PROBES, BC, SSID + RATES) for _ in range(4)]

with open(sys.argv[1], "wb") as f:
    f.write(struct.pack("<IHHiIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 105))
    for i, p in enumerate(frames):
        f.write(struct.pack("<IIII", 1_790_000_000 + i // 10, i % 10 * 100_000, len(p), len(p)) + p)
