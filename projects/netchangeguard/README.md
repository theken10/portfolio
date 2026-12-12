# NetChangeGuard

**Network Configuration Change Validation & Packet-Path Impact Analysis Engine**

NetChangeGuard is an independent offline engineering tool for reviewing network configuration changes before deployment. It parses a documented subset of Cisco IOS XE-style CLI configuration, checks configuration and topology consistency, compares before/after snapshots, estimates change risk, generates a targeted test plan, and simulates IPv4 forwarding through static routes and extended ACLs.

It is a portfolio simulator only: it is not Cisco software, not pyATS, does not connect to physical routers/switches, and never pushes configuration to devices.

## Main capabilities
- Parse hostnames, interfaces, IPv4 addresses, VLANs, access/trunk attributes, ACL attachments and static routes.
- Validate duplicate IPv4 addresses, undefined access VLANs, missing ACL references, disconnected static next hops, trunk inconsistencies, routed-link subnet mismatches, and conservative ACL shadowing.
- Compare before/after configs and generate a transparent 0–100 change-risk heuristic plus targeted test plan.
- Simulate IPv4 packet paths using longest-prefix match, next-hop lookup, interface state, inbound/outbound ACL evaluation, and implicit deny.
- Provide CLI, optional FastAPI endpoints, sample three-device topology, and tests.

## Run
Python 3.11+ required.

```bash
python -m venv .venv
python -m pip install -e ".[test,api]"
python -m pytest
```

CLI demos:
```bash
netchangeguard validate --configs examples/before --topology examples/topology.json
netchangeguard diff --before examples/before --after examples/after
netchangeguard trace --configs examples/after --topology examples/topology.json --source-device EDGE1 --source-ip 10.0.12.1 --destination-ip 172.16.10.50 --protocol tcp --destination-port 443
```

The sample proposed ACL change blocks TCP/443 while ICMP still reaches DC1 through EDGE1 → CORE1 → DC1. The 45/100 HIGH score is a transparent heuristic, not an outage probability.

For full setup, limitations, API usage and interview notes, see the source package README and docs. This project demonstrates an offline validation workflow; it must not be described as Cisco employment or production deployment.
