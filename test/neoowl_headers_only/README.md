Checks that a hub keeps no contents of anyone's Wi-Fi traffic (`dot11.hide_data=true` in
`neoowl/kismet_site.conf`): data frames in the per-BSSID stream and in evidence snapshots end
after their 802.11 header, while beacons and disconnects stay whole.

    test/neoowl_headers_only/run.sh [kismet build dir]

Needs a built Kismet with `kismet_cap_pcapfile`, python3 and curl. Takes about 15 seconds.

Kismet keeps unencrypted EAPOL-Key frames (the WPA handshake) whole even then; they hold no
traffic, but this test doesn't cover them.
