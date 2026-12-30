#!/bin/bash
# Check that the data packets a device sent itself are counted apart from those sent to it.
#
# Usage: test/device_tx_data/run.sh [kismet build dir]
# Needs curl and python3; uses port $TX_DATA_TEST_PORT (2594 by default) on 127.0.0.1, with no
# remote capture port or log files, so it can run next to a Kismet server.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${TX_DATA_TEST_PORT:-2594}
WORK=$(mktemp -d)
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi

LOGIN=txdatatest:txdatatest   # the test Kismet's web login, local only
printf "httpd_bind_address=127.0.0.1\nhttpd_port=%s\nremote_capture_enabled=false\nenable_logging=false\nhttpd_username=txdatatest\nhttpd_password=txdatatest\nhelper_binary_path=%s\n" \
    "$PORT" "$K" > "$WORK/override.conf"
mkdir -p "$WORK/home"
python3 -I "$HERE/data_pcap.py" "$WORK/data.pcap" || exit 1

(cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$WORK/home" --confdir "$K/conf" \
    --datadir "$K" --no-ncurses --override "$WORK/override.conf" \
    -c "$WORK/data.pcap:type=pcapfile" > "$WORK/kismet.log" 2>&1) &
pid=$!

cat > "$WORK/check.py" <<'PY'
import json, sys
base = "kismet.device.base."
try:
    devices = {d[base + "macaddr"]: d for d in json.load(open(sys.argv[1]))}
except (ValueError, OSError):
    sys.exit(2)
# all data, sent itself; for the access point without what it passes on
want = {"02:00:00:00:44:A1": (10, 10), "42:00:00:00:44:01": (13, 5),
        "42:00:00:00:44:02": (7, 0), "42:00:00:00:44:03": (0, 0)}
if not set(want) <= set(devices):
    sys.exit(2)
bad = 0
for mac, (data, sent) in want.items():
    d = devices[mac]
    got = d[base + "packets.data"], d[base + "packets.tx_data"]
    rrd = d.get(base + "tx_data.rrd")
    history = sum(rrd["kismet.common.rrd.minute_vec"]) if isinstance(rrd, dict) else 0
    ok = got == (data, sent) and (history > 0) == (sent > 0)
    bad += not ok
    print("ok  " if ok else "FAIL", mac, "data", got[0], "sent itself", got[1], "history", history)
sys.exit(1 if bad else 0)
PY

result=2
for i in $(seq 1 60); do
    sleep 0.5
    curl -s -m 5 -u "$LOGIN" -o "$WORK/devices.json" \
        "http://127.0.0.1:$PORT/devices/views/all/devices.json" || continue
    # Until every frame is in
    python3 -I "$WORK/check.py" "$WORK/devices.json" > "$WORK/out"; result=$?
    [ $result = 0 ] && break
done
if [ $result = 2 ]; then echo "FAIL: the devices never showed up:"; tail -5 "$WORK/kismet.log"; else cat "$WORK/out"; fi

kill $pid 2>/dev/null; wait $pid 2>/dev/null
[ $result = 0 ]
