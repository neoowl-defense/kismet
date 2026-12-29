#!/bin/bash
# Install a built Kismet tree on a NeoOwl hub. Re-runnable.
#
#   sudo neoowl/pi-install.sh <runtime-user>      (from the built source tree)
#
# The workspace deploy_kismet.ps1 builds the tree (./configure, make) and then
# runs this. It:
#   1. installs the build with the suid-root capture helpers (make suidinstall),
#      and the stock configs from this tree, replacing older ones
#      (make forceconfigs)
#   2. installs neoowl/kismet_site.conf as <prefix>/etc/kismet_site.conf
#   3. removes Kismet installed from apt (kismet-core, kismet-capture-*, ...):
#      the hub runs this fork only, from /usr/local
#   4. puts the runtime user in the kismet group and creates the pcapng ring
#      and capture directories it writes to
#   5. removes leftovers of hand installs: old binaries kept next to the
#      installed ones, and ~/.kismet/kismet_site.conf (Kismet never reads it)
#
# It never touches the runtime user's ~/.kismet/kismet_httpd.conf (the web login).
set -euo pipefail

RUN_USER="${1:-${SUDO_USER:-}}"
[ "$(id -u)" -eq 0 ] || { echo "pi-install: run as root (sudo)" >&2; exit 1; }
[ -n "$RUN_USER" ] && id "$RUN_USER" >/dev/null 2>&1 || { echo "pi-install: usage: sudo $0 <runtime-user>" >&2; exit 1; }
[ -f Makefile ] && [ -x kismet ] || { echo "pi-install: run from a built Kismet tree (no ./kismet here)" >&2; exit 1; }

PREFIX=$(sed -n 's/^prefix[[:space:]]*=[[:space:]]*//p' Makefile.inc)
[ -n "$PREFIX" ] || { echo "pi-install: no prefix in Makefile.inc" >&2; exit 1; }
log() { echo "[pi-install] $*"; }

# 1. binaries, helpers, stock configs
log "installing into $PREFIX"
make -s suidinstall >/dev/null
make -s forceconfigs >/dev/null

# 2. site config
install -o root -g root -m 644 neoowl/kismet_site.conf "$PREFIX/etc/kismet_site.conf"
log "installed $PREFIX/etc/kismet_site.conf"

# 3. apt Kismet, once this build is in place. Not undone by a rollback: nothing here
#    runs it (the fork in /usr/local comes first and finds its own capture helpers).
#    dpkg, not apt-get: apt also retries every other half-configured package on the
#    system and fails on any of them; dpkg touches only the packages named here.
#    Anything still known to dpkg goes, including packages left with config files only.
pkgs=$(dpkg-query -W -f='${binary:Package} ${Status}\n' 'kismet*' 'python3-kismet*' 2>/dev/null \
    | awk '$NF != "not-installed" { print $1 }' || true)
if [ -n "$pkgs" ]; then
    log "removing apt Kismet packages: $(echo $pkgs)"
    DEBIAN_FRONTEND=noninteractive dpkg --purge $pkgs >/dev/null
fi
# apt Kismet's config dir; this build reads $PREFIX/etc only
if [ "$PREFIX" != /usr ] && [ -d /etc/kismet ]; then
    rm -rf /etc/kismet
    log "removed /etc/kismet (left by apt Kismet)"
fi

# 4. runtime user
if ! getent group kismet >/dev/null; then
    # Gone (removed with apt Kismet?): recreate it and give the capture helpers
    # the new group again, setuid bits included
    groupadd -r kismet
    make -s binsuidinstall >/dev/null
    log "recreated the kismet group and reinstalled the capture helpers"
fi
id -nG "$RUN_USER" | tr ' ' '\n' | grep -qx kismet || { usermod -aG kismet "$RUN_USER"; log "added $RUN_USER to the kismet group"; }
# Only the runtime user reads what was captured from the air
install -d -o "$RUN_USER" -g "$RUN_USER" -m 700 /var/lib/kismet /var/lib/kismet/ring /var/lib/kismet/captures

# 5. leftovers
for f in "$PREFIX"/bin/kismet.prev-* "$PREFIX"/bin/kismet.vanilla-* "$PREFIX"/etc/kismet_site.conf.bak*; do
    [ -e "$f" ] && { rm -f "$f"; log "removed leftover $f"; }
done
home=$(getent passwd "$RUN_USER" | cut -d: -f6)
if [ -f "$home/.kismet/kismet_site.conf" ]; then
    rm -f "$home/.kismet/kismet_site.conf"
    log "removed $home/.kismet/kismet_site.conf (Kismet doesn't read it; sources are in $PREFIX/etc/kismet_site.conf)"
fi

log "done: $("$PREFIX/bin/kismet" --version 2>/dev/null | head -1)"
