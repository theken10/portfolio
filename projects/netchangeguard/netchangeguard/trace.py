"""Deterministic IPv4 packet-path simulator for an explicitly supplied topology."""
from __future__ import annotations
import ipaddress
from typing import Any
from .models import ACLRule, DeviceConfig
from .validation import _topology_links


def _rule_matches(rule: ACLRule, src: ipaddress.IPv4Address, dst: ipaddress.IPv4Address,
                  protocol: str, destination_port: int | None) -> bool:
    if rule.protocol not in {"ip", protocol}:
        return False
    if src not in ipaddress.IPv4Network(rule.source) or dst not in ipaddress.IPv4Network(rule.destination):
        return False
    if rule.destination_ports and destination_port not in rule.destination_ports:
        return False
    return True


def _acl_decision(device: DeviceConfig, acl_name: str | None, src: ipaddress.IPv4Address,
                  dst: ipaddress.IPv4Address, protocol: str, port: int | None) -> tuple[str, str]:
    if not acl_name:
        return "permit", "no ACL attached"
    rules = device.acls.get(acl_name)
    if rules is None:
        return "deny", f"ACL {acl_name} is missing; fail closed"
    for rule in rules:
        if _rule_matches(rule, src, dst, protocol, port):
            return rule.action, f"ACL {acl_name} matched sequence {rule.sequence}: {rule.raw}"
    return "deny", f"ACL {acl_name} implicit deny (no rule matched)"


def _peer_map(topology: dict[str, Any]) -> dict[tuple[str, str], tuple[str, str]]:
    peers = {}
    for a, b in _topology_links(topology):
        left, right = (a["device"], a["interface"]), (b["device"], b["interface"])
        peers[left] = right
        peers[right] = left
    return peers


def _select_route(device: DeviceConfig, destination: ipaddress.IPv4Address):
    candidates = []
    for name, interface in device.interfaces.items():
        if interface.network and destination in interface.network and not interface.shutdown:
            candidates.append((interface.network.prefixlen, 0, name, str(interface.network)))
    for route in device.routes:
        if destination not in route.network:
            continue
        if route.interface:
            egress = route.interface
        elif route.next_hop:
            egress = next((name for name, i in device.interfaces.items()
                           if i.network and route.next_hop in i.network and not i.shutdown), None)
            if egress is None:
                continue
        else:
            continue
        candidates.append((route.network.prefixlen, -route.distance, egress, str(route.network)))
    if not candidates:
        return None
    prefix, neg_distance, name, network = max(candidates, key=lambda item: (item[0], item[1]))
    return name, network, -neg_distance


def trace_packet(devices: dict[str, DeviceConfig], topology: dict[str, Any], source_device: str,
                 source_ip: str, destination_ip: str, protocol: str = "tcp",
                 destination_port: int | None = None, max_hops: int = 32) -> dict[str, Any]:
    src, dst = ipaddress.IPv4Address(source_ip), ipaddress.IPv4Address(destination_ip)
    protocol = protocol.lower()
    if protocol not in {"tcp", "udp", "icmp", "ip"}:
        raise ValueError("protocol must be tcp, udp, icmp, or ip")
    if destination_port is not None and not 0 <= destination_port <= 65535:
        raise ValueError("destination_port must be between 0 and 65535")
    if source_device not in devices:
        raise ValueError(f"unknown source device: {source_device}")
    peers, current, ingress = _peer_map(topology), source_device, None
    visited: set[tuple[str, str | None]] = set()
    hops: list[dict[str, Any]] = []
    for _ in range(1, max_hops + 1):
        if (current, ingress) in visited:
            return {"status": "LOOP", "delivered": False, "reason": "forwarding loop detected", "hops": hops, "hop_count": len(hops)}
        visited.add((current, ingress))
        device = devices.get(current)
        if device is None:
            return {"status": "ERROR", "delivered": False, "reason": f"missing config for {current}", "hops": hops, "hop_count": len(hops)}
        if ingress:
            incoming = device.interfaces.get(ingress)
            if incoming is None:
                return {"status": "ERROR", "delivered": False, "reason": f"missing ingress interface {current}/{ingress}", "hops": hops, "hop_count": len(hops)}
            decision, evidence = _acl_decision(device, incoming.acl_in, src, dst, protocol, destination_port)
            if decision == "deny":
                hops.append({"device": current, "ingress": ingress, "action": "BLOCKED_INBOUND", "evidence": evidence})
                return {"status": "BLOCKED", "delivered": False, "reason": evidence, "hops": hops, "hop_count": len(hops)}
        route = _select_route(device, dst)
        if route is None:
            hops.append({"device": current, "ingress": ingress, "action": "NO_ROUTE"})
            return {"status": "NO_ROUTE", "delivered": False, "reason": f"no matching route to {dst} on {current}", "hops": hops, "hop_count": len(hops)}
        egress_name, matched_prefix, distance = route
        egress = device.interfaces.get(egress_name)
        if egress is None:
            return {"status": "ERROR", "delivered": False, "reason": f"selected route references missing interface {egress_name}", "hops": hops, "hop_count": len(hops)}
        if egress.shutdown:
            hops.append({"device": current, "ingress": ingress, "egress": egress_name, "action": "EGRESS_DOWN", "matched_prefix": matched_prefix})
            return {"status": "UNREACHABLE", "delivered": False, "reason": f"egress interface {current}/{egress_name} is administratively down", "hops": hops, "hop_count": len(hops)}
        decision, evidence = _acl_decision(device, egress.acl_out, src, dst, protocol, destination_port)
        if decision == "deny":
            hops.append({"device": current, "ingress": ingress, "egress": egress_name, "action": "BLOCKED_OUTBOUND", "evidence": evidence, "matched_prefix": matched_prefix})
            return {"status": "BLOCKED", "delivered": False, "reason": evidence, "hops": hops, "hop_count": len(hops)}
        if egress.network and dst in egress.network:
            hops.append({"device": current, "ingress": ingress, "egress": egress_name,
                         "action": "DELIVERED_ON_CONNECTED_NETWORK", "matched_prefix": matched_prefix,
                         "administrative_distance": distance})
            return {"status": "DELIVERED", "delivered": True,
                    "reason": f"destination {dst} belongs to connected network {egress.network} on {current}/{egress_name}",
                    "hops": hops, "hop_count": len(hops)}
        peer = peers.get((current, egress_name))
        if peer is None:
            hops.append({"device": current, "ingress": ingress, "egress": egress_name, "action": "NO_TOPOLOGY_PEER", "matched_prefix": matched_prefix})
            return {"status": "UNREACHABLE", "delivered": False, "reason": f"no topology peer on {current}/{egress_name}", "hops": hops, "hop_count": len(hops)}
        hops.append({"device": current, "ingress": ingress, "egress": egress_name, "action": "FORWARD",
                     "next_device": peer[0], "next_interface": peer[1], "matched_prefix": matched_prefix,
                     "administrative_distance": distance, "acl": evidence})
        current, ingress = peer
    return {"status": "TTL_EXCEEDED", "delivered": False, "reason": f"maximum hop count {max_hops} exceeded", "hops": hops, "hop_count": len(hops)}
