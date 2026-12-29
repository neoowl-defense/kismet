# Data packets a device sent itself

`kismet.device.base.packets.data` counts data packets to and from a device.
`kismet.device.base.packets.tx_data`, and its history `kismet.device.base.tx_data.rrd`, count only
those the device put on the air itself, which show that it is still there: not packets an access
point sends to it, nor its own ones the access point passes on. As in the other counts, an access
point isn't credited with the packets it passes on.

`run.sh` plays made-up captures through Kismet and checks both counts.
