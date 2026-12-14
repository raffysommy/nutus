<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Linux: pair over LE only

nutus talks to the phone over Bluetooth LE. When the laptop pairs with the
phone with classic Bluetooth (BR/EDR) enabled on its adapter, LE Secure
Connections also derives a classic link key (cross-transport key
derivation, "CTKD"): the phone is then bonded on both transports. BlueZ
(5.72 checked) then picks the bearer for each connection from when it last
saw the phone on each one (`select_conn_bearer` in `src/device.c`), and
after any classic connection between the two it picks BR/EDR. The daemon's
LE connection attempts then hang. The daemon works around it by keeping an
LE scan running while it connects, but the reliable fix is a bond on LE
only: with one bonded bearer, BlueZ always picks it, and the phone cannot
open classic connections to the laptop either.

Do this once, when pairing. It needs root, and the kernel accepts the
change only while the adapter is powered off (other Bluetooth devices
disconnect for a minute):

```sh
# Forget any previous pairing first: in the nutus app (Forget), in the
# phone's Bluetooth settings (the laptop), and on the laptop:
bluetoothctl remove <phone address>      # see `bluetoothctl devices`

sudo btmgmt power off
sudo btmgmt bredr off
sudo btmgmt power on
nutus pair
sudo btmgmt power off
sudo btmgmt bredr on
sudo btmgmt power on
```

Alternatively set `ControllerMode = le` in `/etc/bluetooth/main.conf` and
restart `bluetooth.service` for the pairing, then set it back.

Afterwards `bluetoothctl info <phone>` lists no classic services (no Audio
Source, Handsfree, PANU, NAP) for the phone.
