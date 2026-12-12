# Engineering role alignment

Cisco's public Entry Level Software Engineer posting for Catalyst Engineering / IOS XE Platform Independent (requisition 57494) lists C development/debugging on Linux, networking fundamentals/protocols, Python automation/prototyping, testing, troubleshooting, and preferred familiarity with L2/L3, ACLs, and routing.

| Role theme | Project evidence | Boundary |
|---|---|---|
| Python automation/prototyping | Parser, validation engine, diff engine, CLI, FastAPI service | Not Cisco's internal automation framework |
| Networking fundamentals | IPv4 subnets, static routes, longest-prefix match, packet-path simulation | Not a complete protocol stack |
| ACLs and routing | Extended ACL evaluation, implicit deny, route lookup, next-hop resolution | Not a full IOS XE implementation |
| Testing/troubleshooting | Unit/API tests and evidence-rich trace output | Not live device testing |
| L2/L3 concepts | VLAN/trunk consistency and routed-link subnet validation | Not full switching or spanning-tree emulation |

Cisco documents pyATS/Genie as a network test and automation solution used for sanity, regression, scale, and other workflows. NetChangeGuard is not pyATS, does not import pyATS, and does not claim to replace it.

Resume wording should say "independent offline network change-validation and packet-path analysis tool". Do not imply Cisco employment, enterprise deployment, or live-device integration.
