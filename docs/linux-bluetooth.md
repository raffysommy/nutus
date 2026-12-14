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

`nutus pair` reads the adapter's settings (the kernel's management
interface, no root needed) and warns when BR/EDR is on. Re-pairing nutus
with a phone that is already bonded over LE only is fine with BR/EDR on.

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

## Classic Bluetooth on after an LE-only pairing

Turning BR/EDR back on after pairing is fine, with one trap in BlueZ 5.72
that nutus avoids. If `Device1.Connect` is called while the LE link is
already up, BlueZ connects BR/EDR instead for a device it believes
dual-mode (`dev_connect` in `src/device.c`). There is no classic key, so
authentication fails, and BlueZ then drops the whole bond, LE keys
included, and removes the device: the next connection fails with "Not
paired" and the phone must be paired again. BlueZ keeps an LE link up
after the program that opened it exits, so this happened when the daemon
restarted. nutus therefore reuses a link that is already up instead of
calling `Connect` again.

Newer BlueZ releases add per-bearer interfaces (`org.bluez.Bearer.LE1`)
that let a client ask for LE explicitly; nutus does not require them,
because current distributions ship 5.72 (Ubuntu 24.04) or older.
