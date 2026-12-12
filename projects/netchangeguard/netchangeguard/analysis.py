"""Before/after network change risk analysis."""
from __future__ import annotations
from typing import Any
from .models import DeviceConfig

HIGH_RISK_FIELDS = {"mode", "access_vlan", "native_vlan", "allowed_vlans", "ipv4",
                    "prefix_length", "acl_in", "acl_out", "shutdown", "mtu"}


def _interface_snapshot(device: DeviceConfig) -> dict[str, dict[str, Any]]:
    return {name: iface.to_dict() for name, iface in device.interfaces.items()}


def analyze_change(before: dict[str, DeviceConfig], after: dict[str, DeviceConfig]) -> dict[str, Any]:
    changes: list[dict[str, Any]] = []
    tests: set[str] = set()
    risk = 0
    for hostname in sorted(set(before) | set(after)):
        old, new = before.get(hostname), after.get(hostname)
        if old is None or new is None:
            changes.append({"device": hostname, "object": "device", "field": "presence",
                            "before": old is not None, "after": new is not None, "impact": "device_added_or_removed"})
            risk += 35
            tests.update({"device_inventory", "routing_adjacency", "end_to_end_reachability"})
            continue
        old_interfaces, new_interfaces = _interface_snapshot(old), _interface_snapshot(new)
        for name in sorted(set(old_interfaces) | set(new_interfaces)):
            a, b = old_interfaces.get(name), new_interfaces.get(name)
            if a is None or b is None:
                changes.append({"device": hostname, "object": "interface", "name": name,
                                "field": "presence", "before": a is not None, "after": b is not None,
                                "impact": "interface_added_or_removed"})
                risk += 18
                tests.update({"interface_inventory", "link_state", "end_to_end_reachability"})
                continue
            for field in sorted(set(a) | set(b)):
                if a.get(field) == b.get(field):
                    continue
                high = field in HIGH_RISK_FIELDS
                weight = 22 if field in {"ipv4", "prefix_length", "acl_in", "acl_out", "mode"} else 18 if field == "shutdown" else 12 if field in HIGH_RISK_FIELDS else 2
                if field == "description":
                    weight = 1
                risk += weight
                changes.append({"device": hostname, "object": "interface", "name": name, "field": field,
                                "before": a.get(field), "after": b.get(field), "impact": "high" if high else "low"})
                if field in {"ipv4", "prefix_length", "mode", "shutdown"}:
                    tests.update({"interface_state", "routing_adjacency", "end_to_end_reachability"})
                elif field in {"acl_in", "acl_out"}:
                    tests.update({"acl_policy", "positive_and_negative_packet_tests"})
                elif field in {"access_vlan", "native_vlan", "allowed_vlans"}:
                    tests.update({"vlan_membership", "trunk_consistency", "layer2_reachability"})
                elif field == "mtu":
                    tests.update({"mtu_path_consistency", "large_packet_probe"})
        old_routes = [item.to_dict() for item in old.routes]
        new_routes = [item.to_dict() for item in new.routes]
        if old_routes != new_routes:
            changes.append({"device": hostname, "object": "routing", "field": "static_routes",
                            "before": old_routes, "after": new_routes, "impact": "high"})
            risk += 25
            tests.update({"route_table", "longest_prefix_match", "next_hop_reachability", "end_to_end_reachability"})
        old_acls = {name: [rule.to_dict() for rule in rules] for name, rules in old.acls.items()}
        new_acls = {name: [rule.to_dict() for rule in rules] for name, rules in new.acls.items()}
        if old_acls != new_acls:
            for acl_name in sorted(set(old_acls) | set(new_acls)):
                if old_acls.get(acl_name) != new_acls.get(acl_name):
                    changes.append({"device": hostname, "object": "acl", "name": acl_name, "field": "rules",
                                    "before": old_acls.get(acl_name), "after": new_acls.get(acl_name), "impact": "high"})
            risk += 45
            tests.update({"acl_policy", "positive_and_negative_packet_tests"})
        if old.vlans != new.vlans:
            changes.append({"device": hostname, "object": "vlans", "field": "database",
                            "before": old.vlans, "after": new.vlans, "impact": "medium"})
            risk += 10
            tests.update({"vlan_inventory", "layer2_reachability"})
    risk = min(risk, 100)
    level = "CRITICAL" if risk >= 70 else "HIGH" if risk >= 45 else "MEDIUM" if risk >= 20 else "LOW"
    if not changes:
        tests.add("configuration_unchanged_smoke_test")
    return {"risk_score": risk, "risk_level": level, "change_count": len(changes), "changes": changes,
            "recommended_test_plan": sorted(tests),
            "deployment_recommendation": "BLOCK pending review and targeted validation" if level in {"HIGH", "CRITICAL"} else "VALIDATE before approval" if level == "MEDIUM" else "STANDARD review; run smoke tests",
            "limitations": ["Risk score is a transparent heuristic, not a probability of outage.",
                            "The engine analyzes the documented configuration subset and the supplied topology only.",
                            "No configuration is pushed to a device; deployment and rollback remain operator-controlled."]}
