# NeoOwl tooling for this Kismet fork

- `kismet_site.conf`: the hub's Kismet settings (capture sources, device timeout,
  logging). Installed as `<prefix>/etc/kismet_site.conf`.
- `pi-install.sh`: installs a built tree on a hub (`sudo neoowl/pi-install.sh <user>`).

Deploy to the lab Pi only with the workspace's `deploy_kismet.ps1`. It sends a
commit of this repo, builds it on the Pi, runs `pi-install.sh`, records the commit
in `~/sources/kismet-src/DEPLOYED`, restarts Kismet through wirelessnanny, and
rolls back if the capture sources don't come up. `deploy_kismet.ps1 -Status`
shows what the Pi runs.
