# Technical interview guide

## 60-second explanation
"NetChangeGuard is an offline network change-review engine. It parses a documented subset of IOS XE-style configuration into typed device models, checks configuration and topology consistency, compares before/after snapshots, creates a transparent heuristic risk score and test plan, and simulates IPv4 forwarding using longest-prefix route selection and ordered ACL evaluation. I built it to demonstrate Python automation and networking fundamentals. It does not push configuration to a router or claim full IOS XE compatibility."

## Be ready to explain
1. **Why typed objects?** They separate text syntax from validation and simulation, making domain logic easier to test.
2. **Longest-prefix match?** Among routes matching a destination, select the greatest prefix length; on a tie, this model prefers the lower administrative distance.
3. **No ACL rule matches?** An attached ACL ends in an implicit deny in this model.
4. **Why HTTPS and ICMP tests?** The sample change intends to block only TCP/443 to one subnet. A negative test proves the deny; a positive test checks unaffected traffic.
5. **Risk score?** A deterministic weighted heuristic; it ranks review priority and is not a probability of outage.
6. **Next-hop resolution?** The simulator looks for a configured directly connected interface subnet containing the next-hop address. It does not model arbitrary recursive route chains.
7. **Unknown commands?** They become warnings; unknown syntax is not silently treated as understood.
8. **What next?** Extend grammar, support more route-policy/ACL syntax, add topology import, and build a separate authorized read-only sandbox adapter.

## Sample demo
- Baseline: EDGE1 → CORE1 → DC1 has valid static and connected routes.
- Proposed change inserts an earlier TCP/443 deny in EDGE1's outbound ACL.
- Change report flags HIGH heuristic risk (45/100).
- HTTPS to 172.16.10.50 is blocked at EDGE1 with the matched ACL sequence.
- ICMP to the same destination is delivered across three modeled hops.

## Limitations
IPv4 only. Dynamic routing, VRFs, NAT, QoS semantics, spanning-tree state, object groups, platform-specific behaviours, and forwarding hardware are not modelled. Topology is supplied by the user. No live Cisco integration exists.
