<!-- SPDX-License-Identifier: GPL-3.0-or-later -->
# Security policy

nutus holds keys that open servers, sign code and sign in to websites, so
security reports are welcome and taken seriously.

## Reporting a vulnerability

**Please do not open a public issue.** Report it privately through GitHub:
[**Report a vulnerability**](https://github.com/raffysommy/nutus/security/advisories/new)
(the Security tab, then *Report a vulnerability*). Only the maintainer sees
it.

Helpful to include:

- the component (phone app, laptop daemon or CLI, protocol, browser
  extension, PKCS#11 module, wake relay) and the version or commit;
- what an attacker needs (for example malware on the laptop, a nearby
  Bluetooth device, control of the ntfy server) and what they gain;
- steps to reproduce, or a proof of concept.

## What to expect

nutus is maintained by one person in their spare time, so this is best
effort:

- an acknowledgement within a week;
- an assessment and a plan within two weeks;
- a fix in a release as soon as practical, credited to you in the advisory
  unless you prefer otherwise;
- coordinated disclosure: please allow up to 90 days, or until a fixed
  release is out, before publishing details. Happy to agree on another
  timeline.

There is no bug bounty.

## Supported versions

Only the [latest release](https://github.com/raffysommy/nutus/releases/latest)
gets security fixes. Update the phone app and the laptop together.

## Scope

The [threat model](docs/design/threat-model.md) describes what nutus
defends against and the security properties every change must keep. A
report is most useful when it breaks one of those properties or gives an
adversary more than the threat model says, for example:

- getting a signature, a TOTP code or a passkey assertion the phone's
  policy should refuse, or one for the wrong purpose;
- anything shown on the phone as *verified* that the phone did not verify;
- extracting a private key or TOTP secret, or reading imported key material
  in transit;
- breaking or downgrading the Noise / ML-KEM channel, replaying requests, or
  pairing without the QR code;
- reaching the laptop daemon's sockets or the virtual security key from
  another user or from a sandboxed browser page;
- memory-safety bugs in the PKCS#11 module.

Out of scope, as the threat model says: a compromised Android OS, kernel or
secure hardware; hardware side channels; and attacks on SSH servers,
websites or Git hosts themselves. Denial of service by Bluetooth jamming or
by an ntfy server dropping messages is expected and documented.

Builds are reproducible and releases are signed; see
[reproducible builds](docs/reproducible-builds.md) to check a download.
