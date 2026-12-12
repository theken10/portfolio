"""Static configuration and multi-device topology checks."""
from __future__ import annotations
import ipaddress
from collections import defaultdict
from typing import Any
from .models import DeviceConfig, Issue


def _covers(first: dict[str, Any], later: dict[str, Any]) -> bool:
    if first["protocol"] not in {"ip", later["protocol"]}:
        return False
    first_src, later_src = ipaddress.IPv4Network(first["source"]), ipaddress.IPv4Network(later["source"])
    first_dst, later_dst = ipaddress.IPv4Network(first["destination"]), ipaddress.IPv4Network(later["destination"])
    address_covered = later_src.subnet_of(first_src) and later_dst.subnet_of(first_dst)
    ports_covered = not first["destination_ports"] or set(later["destination_ports"]).issubset(first["destination_ports"])
    protocol_covered = first["protocol"] == "ip" or first["protocol"] == later["protocol"]
    return address_covered and ports_covered and protocol_covered


def _topology_links(topology: dict[str, Any]) -> list[tuple[dict[str, str], dict[str, str]]]:
    links = topology.get("links", [])
    if not isinstance(links, list):
        raise ValueError("topology.links must be a list")
    normalized = []
    for index, link in enumerate(links):
        try:
            a, b = link["a"], link["b"]
            normalized.append(({"device": str(a["device"]), "interface": str(a["interface"])},
                               {"device": str(b["device"]), "interface": str(b["interface"])}))
        except (KeyError, TypeError) as exc:
            raise ValueError(f"topology link {index} must contain endpoint objects a and b") from exc
    return normalized


def validate_configurations(devices: dict[str, DeviceConfig], topology: dict[str, Any] | None = None) -> list[Issue]:
    issues: list[Issue] = []
    addresses: dict[str, list[tuple[str, str]]] = defaultdict(list)
    for hostname, device in devices.items():
        for warning in device.warnings:
            issues.append(Issue("INFO", "UNPARSED_COMMAND", warning, hostname,
                                remediation="Confirm the command is intentionally outside the supported parser subset."))
        for name, interface in device.interfaces.items():
            if interface.ipv4 is not None:
                addresses[str(interface.ipv4)].append((hostname, name))
            if interface.access_vlan is not None and interface.access_vlan not in device.vlans:
                issues.append(Issue("ERROR", "ACCESS_VLAN_UNDEFINED",
                    f"Access VLAN {interface.access_vlan} is not defined on {hostname}.", hostname, name,
                    "Create the VLAN or correct the interface access VLAN."))
            if interface.mode == "trunk":
                missing = sorted(v for v in interface.allowed_vlans if v not in device.vlans)
                if missing and len(missing) <= 20:
                    issues.append(Issue("WARNING", "TRUNK_VLAN_NOT_LOCAL",
                        f"Allowed VLANs {missing} are not defined locally on {hostname}.", hostname, name,
                        "Confirm VLANs are intentionally present only across the adjacent trunk."))
            for direction, acl_name in (("in", interface.acl_in), ("out", interface.acl_out)):
                if acl_name and acl_name not in device.acls:
                    issues.append(Issue("ERROR", "ACL_REFERENCE_MISSING",
                        f"Interface references undefined ACL {acl_name} ({direction}).", hostname, name,
                        "Define the ACL or remove/correct the interface attachment."))
        for route in device.routes:
            if route.next_hop is not None:
                reachable = any(i.network and route.next_hop in i.network for i in device.interfaces.values())
                if not reachable:
                    issues.append(Issue("ERROR", "NEXT_HOP_NOT_CONNECTED",
                        f"Static route {route.network} uses next hop {route.next_hop}, not in any configured directly connected subnet.",
                        hostname, remediation="Check the next-hop address, interface IPs, masks, and intended adjacency."))
            elif route.interface and route.interface not in device.interfaces:
                issues.append(Issue("ERROR", "ROUTE_INTERFACE_MISSING",
                    f"Static route {route.network} references unknown interface {route.interface}.", hostname,
                    remediation="Use an existing interface or correct the static route."))
        for acl_name, rules in device.acls.items():
            serial = [rule.to_dict() for rule in rules]
            for index in range(1, len(serial)):
                for previous in serial[:index]:
                    if _covers(previous, serial[index]):
                        issues.append(Issue("WARNING", "ACL_RULE_SHADOWED",
                            f"ACL {acl_name} rule {serial[index]['sequence']} is fully shadowed by earlier rule {previous['sequence']}.",
                            hostname, remediation="Reorder or remove the shadowed rule after reviewing intended policy."))
                        break
    for address, owners in addresses.items():
        if len(owners) > 1:
            owners_text = ", ".join(f"{host}/{name}" for host, name in owners)
            issues.append(Issue("ERROR", "DUPLICATE_IP", f"IPv4 address {address} is configured on multiple interfaces: {owners_text}."))
    if topology is not None:
        seen: set[tuple[str, str]] = set()
        for left, right in _topology_links(topology):
            for endpoint in (left, right):
                key = (endpoint["device"], endpoint["interface"])
                if key in seen:
                    issues.append(Issue("ERROR", "TOPOLOGY_PORT_REUSED",
                        f"Topology endpoint {key[0]}/{key[1]} appears in more than one link.", key[0], key[1],
                        "A point-to-point interface should have one modeled peer."))
                seen.add(key)
                if key[0] not in devices:
                    issues.append(Issue("ERROR", "TOPOLOGY_DEVICE_MISSING", f"Topology references unknown device {key[0]}."))
                elif key[1] not in devices[key[0]].interfaces:
                    issues.append(Issue("ERROR", "TOPOLOGY_INTERFACE_MISSING",
                        f"Topology references unknown interface {key[0]}/{key[1]}.", key[0], key[1],
                        "Add the interface to the device configuration or correct the topology."))
            if left["device"] not in devices or right["device"] not in devices:
                continue
            li = devices[left["device"]].interfaces.get(left["interface"])
            ri = devices[right["device"]].interfaces.get(right["interface"])
            if li is None or ri is None:
                continue
            if li.shutdown or ri.shutdown:
                down = [f"{ep['device']}/{ep['interface']}" for ep, iface in ((left, li), (right, ri)) if iface.shutdown]
                issues.append(Issue("WARNING", "LINK_ADMIN_DOWN",
                    f"Topology link has administratively down endpoint(s): {', '.join(down)}.",
                    left["device"], left["interface"], "Confirm the shutdown state is intentional."))
            left_l3, right_l3 = li.mode == "routed" or li.ipv4 is not None, ri.mode == "routed" or ri.ipv4 is not None
            if left_l3 and right_l3:
                if li.network is None or ri.network is None:
                    issues.append(Issue("WARNING", "L3_LINK_ADDRESS_MISSING",
                        "Routed link has an endpoint without an IPv4 network.", left["device"], left["interface"],
                        "Confirm both routed link endpoints have intended IPv4 addressing."))
                elif li.network != ri.network:
                    issues.append(Issue("ERROR", "L3_SUBNET_MISMATCH",
                        f"Routed link subnet mismatch: {left['device']}/{left['interface']} is {li.network}, but {right['device']}/{right['interface']} is {ri.network}.",
                        left["device"], left["interface"], "Correct the point-to-point addressing and masks on both ends."))
                if li.mtu is not None and ri.mtu is not None and li.mtu != ri.mtu:
                    issues.append(Issue("WARNING", "L3_MTU_MISMATCH",
                        f"Configured MTUs differ across routed link ({li.mtu} vs {ri.mtu}).", left["device"], left["interface"],
                        "Confirm path MTU and fragmentation behaviour are expected."))
            if li.mode in {"access", "trunk"} and ri.mode in {"access", "trunk"}:
                if li.mode != ri.mode:
                    issues.append(Issue("ERROR", "SWITCHPORT_MODE_MISMATCH",
                        f"{left['device']}/{left['interface']} is {li.mode}, but {right['device']}/{right['interface']} is {ri.mode}.",
                        left["device"], left["interface"], "Align both ends to the intended access or trunk mode."))
                elif li.mode == "access" and li.access_vlan != ri.access_vlan:
                    issues.append(Issue("WARNING", "ACCESS_VLAN_MISMATCH",
                        f"Access VLAN differs across link: {left['device']}/{left['interface']}={li.access_vlan}, {right['device']}/{right['interface']}={ri.access_vlan}.",
                        left["device"], left["interface"], "Confirm both ports should belong to the same Layer 2 VLAN."))
                elif li.mode == "trunk":
                    if li.native_vlan is not None and ri.native_vlan is not None and li.native_vlan != ri.native_vlan:
                        issues.append(Issue("ERROR", "NATIVE_VLAN_MISMATCH",
                            f"Trunk native VLAN mismatch: {left['device']}/{left['interface']}={li.native_vlan}, {right['device']}/{right['interface']}={ri.native_vlan}.",
                            left["device"], left["interface"], "Set matching native VLANs on both ends."))
                    allowed_l = li.allowed_vlans or set(range(1, 4095))
                    allowed_r = ri.allowed_vlans or set(range(1, 4095))
                    if not allowed_l.intersection(allowed_r):
                        issues.append(Issue("ERROR", "TRUNK_NO_COMMON_VLAN",
                            "Trunk allowed-VLAN lists have no common VLAN.", left["device"], left["interface"],
                            "Allow at least the VLANs required across this trunk."))
    order = {"ERROR": 0, "WARNING": 1, "INFO": 2}
    return sorted(issues, key=lambda i: (order.get(i.severity, 9), i.code, i.device or "", i.interface or ""))


def issue_summary(issues: list[Issue]) -> dict[str, Any]:
    counts = {level: sum(i.severity == level for i in issues) for level in ("ERROR", "WARNING", "INFO")}
    return {"total": len(issues), "by_severity": counts, "pass": counts["ERROR"] == 0}
