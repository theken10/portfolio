# Design notes

## Goals
1. Work offline without device credentials or privileged network access.
2. Make unsupported syntax visible as parser warnings.
3. Separate parsing, validation, change analysis, and packet tracing.
4. Explain route and ACL decisions with explicit evidence.
5. Never deploy or mutate network configuration.

## Route selection
The simulator derives connected routes from interface IPv4 networks and combines them with static routes. It selects the longest matching prefix; for equal prefix lengths, the lower administrative distance wins. A static next hop must resolve through a configured directly connected interface. Missing routes, missing topology peers, egress-down interfaces, and loops are reported.

## ACL processing
An attached inbound ACL is evaluated on the ingress interface; an outbound ACL is evaluated on the selected egress interface. Rules are evaluated in configuration order, first match wins, and an attached ACL with no matching rule produces an implicit deny. Unsupported ACE syntax is not treated as an authoritative permit.

## Risk model
Risk points are transparent weights assigned to changed fields. The score is capped at 100 and grouped into LOW/MEDIUM/HIGH/CRITICAL. It is a review-priority heuristic, not an outage probability.

## Non-goals
No device discovery, SSH/CLI execution, NETCONF/RESTCONF/gNMI, pyATS connection, config push, rollback, dynamic routing protocol emulation, IPv6, or forwarding hardware model.
