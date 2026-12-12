# NetChangeGuard

Offline network configuration change validation and packet-path impact analysis.

This folder contains the v1.0.0 source archive. Download `NetChangeGuard_v1.0.0.tar.xz`, extract it, and follow the included README.md. Requires Python 3.11+.

**Validated locally:** 14 unit/API tests pass; baseline topology passes static validation; ACL change risk report returns HIGH (45/100); TCP/443 is blocked after the proposed ACL change while ICMP remains delivered through EDGE1 → CORE1 → DC1.

This is an independent portfolio simulator. It does not connect to or configure Cisco devices, is not Cisco/pyATS software, and only models the documented IPv4/IOS XE-style command subset.

Project docs inside the archive include architecture, role alignment, sample configs, CI, and an interview guide.
