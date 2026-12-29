#!/bin/bash
# Check that with the hub's settings (neoowl/kismet_site.conf) no contents of anyone's Wi-Fi
# traffic reach the per-BSSID stream or an evidence snapshot, while the management frames and
# data headers wirelessnanny needs still do. The same replay without the setting must show the
# contents, or the test proves nothing.
#
# Usage: test/neoowl_headers_only/run.sh [kismet build dir]
# Needs python3 and curl; uses ports $HEADERS_TEST_PORT (2596 by default) and the next one on
# 127.0.0.1, and its own directories, so it can run next to a Kismet server.

HERE=$(cd "$(dirname "$0")" && pwd)
K=$(cd "${1:-$HERE/../..}" && pwd)
PORT=${HEADERS_TEST_PORT:-2596}
WORK=$(mktemp -d)
if [ -n "$KEEP" ]; then echo "work dir: $WORK"; else trap 'rm -rf "$WORK"' EXIT; fi
LOGIN=headerstest:headerstest   # the test Kismet's web login, local only

python3 -I "$HERE/frames.py" write "$WORK/test.pcap" || exit 1
SETTING=$(grep '^dot11.hide_data=' "$HERE/../../neoowl/kismet_site.conf")

# replay <name> <port> <cut|whole> <dot11.hide_data line>
replay() {
    local dir="$WORK/$1" url="http://127.0.0.1:$2" pid up=0
    mkdir -p "$dir/home" "$dir/ring" "$dir/captures"
    printf '%s\n' "httpd_bind_address=127.0.0.1" "httpd_port=$2" "remote_capture_enabled=false" \
        "httpd_username=headerstest" "httpd_password=headerstest" "helper_binary_path=$K" \
        "log_types=pcapng_ring" "pcapng_ring_dir=$dir/ring" "pcapng_ring_persist_dir=$dir/captures" \
        "$4" > "$dir/override.conf"
    (cd "$K" && exec ./kismet -f "$K/conf/kismet.conf" --homedir "$dir/home" --confdir "$K/conf" \
        --datadir "$K" --no-ncurses --override "$dir/override.conf" \
        -c "$WORK/test.pcap:type=pcapfile,realtime=true" > "$dir/kismet.log" 2>&1) &
    pid=$!
    for _ in $(seq 1 60); do curl -s -o /dev/null "$url/" && { up=1; break; }; sleep 0.2; done
    if [ $up = 0 ]; then
        echo "FAIL $1: Kismet did not start:"; tail -5 "$dir/kismet.log"
        kill $pid 2>/dev/null; wait $pid 2>/dev/null; return 1
    fi
    curl -s -m 5 -o "$dir/$1-stream.pcapng" -u "$LOGIN" \
        "$url/phy/phy80211/pcap/by-bssid/02:00:00:00:44:A1/packets.pcapng"
    curl -s -m 20 -o "$dir/snapshot.json" -u "$LOGIN" -H 'Content-Type: application/json' \
        -d '{"post_seconds": 3}' "$url/logging/pcapng_ring/snapshot/test.cmd"
    kill $pid; wait $pid 2>/dev/null
    for f in pre post; do cp "$dir/captures/test/$f.pcapng" "$dir/$1-$f.pcapng"; done
    python3 -I "$HERE/frames.py" check "$dir/$1-stream.pcapng" "$dir/$1-pre.pcapng" "$dir/$1-post.pcapng" "$3"
}

fail=0
replay hub "$PORT" cut "$SETTING" > "$WORK/hub.out" 2>&1 & hub=$!
replay without-setting "$((PORT + 1))" whole "dot11.hide_data=false" > "$WORK/without.out" 2>&1 & without=$!
wait $hub || fail=1
wait $without || fail=1
cat "$WORK/hub.out" "$WORK/without.out"
exit $fail
