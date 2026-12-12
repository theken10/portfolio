from pathlib import Path
from netchangeguard.analysis import analyze_change
from netchangeguard.parser import parse_acl_rule, parse_config
from netchangeguard.service import parse_config_map
from netchangeguard.trace import trace_packet
from netchangeguard.validation import validate_configurations

ROOT = Path(__file__).resolve().parents[1]
EXAMPLES = ROOT / "examples"


def load_examples(folder):
    return {p.name: p.read_text(encoding="utf-8") for p in sorted((EXAMPLES / folder).glob("*.cfg"))}


def topology():
    import json
    return json.loads((EXAMPLES / "topology.json").read_text(encoding="utf-8"))


def test_acl_parser_wildcard_and_port():
    rule = parse_acl_rule("deny tcp any 172.16.10.0 0.0.0.255 eq 443", 10)
    assert rule.action == "deny"
    assert rule.source == "0.0.0.0/0"
    assert rule.destination == "172.16.10.0/24"
    assert rule.destination_ports == (443,)


def test_parser_keeps_unknown_commands_visible():
    device = parse_config("hostname R1\nrouter ospf 10\n network 10.0.0.0 0.0.0.255 area 0\n")
    assert device.hostname == "R1"
    assert any("unparsed" in warning for warning in device.warnings)


def test_sample_topology_has_no_validation_errors():
    devices = parse_config_map(load_examples("before"))
    issues = validate_configurations(devices, topology())
    assert not [issue for issue in issues if issue.severity == "ERROR"]


def test_duplicate_ip_and_undefined_access_vlan():
    a = parse_config("hostname A\ninterface Gi0/0\n no switchport\n ip address 10.1.1.1 255.255.255.0\n")
    b = parse_config("hostname B\ninterface Gi0/0\n no switchport\n ip address 10.1.1.1 255.255.255.0\n")
    c = parse_config("hostname C\ninterface Gi0/1\n switchport mode access\n switchport access vlan 99\n")
    codes = {i.code for i in validate_configurations({"A": a, "B": b, "C": c})}
    assert {"DUPLICATE_IP", "ACCESS_VLAN_UNDEFINED"}.issubset(codes)


def test_trunk_native_vlan_mismatch():
    a = parse_config("hostname A\nvlan 10\n name USERS\ninterface Gi0/0\n switchport mode trunk\n switchport trunk native vlan 10\n switchport trunk allowed vlan 10,20\n")
    b = parse_config("hostname B\nvlan 20\n name SERVERS\ninterface Gi0/0\n switchport mode trunk\n switchport trunk native vlan 20\n switchport trunk allowed vlan 10,20\n")
    topo = {"links": [{"a": {"device": "A", "interface": "Gi0/0"}, "b": {"device": "B", "interface": "Gi0/0"}}]}
    codes = {i.code for i in validate_configurations({"A": a, "B": b}, topo)}
    assert "NATIVE_VLAN_MISMATCH" in codes


def test_routed_link_subnet_mismatch():
    a = parse_config("hostname A\ninterface Gi0/0\n no switchport\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n")
    b = parse_config("hostname B\ninterface Gi0/0\n no switchport\n ip address 192.0.2.6 255.255.255.252\n no shutdown\n")
    topo = {"links": [{"a": {"device": "A", "interface": "Gi0/0"}, "b": {"device": "B", "interface": "Gi0/0"}}]}
    assert "L3_SUBNET_MISMATCH" in {i.code for i in validate_configurations({"A": a, "B": b}, topo)}


def test_acl_shadowing():
    device = parse_config("hostname R1\nip access-list extended TEST\n deny ip any any\n permit tcp any host 10.1.1.1 eq 443\n")
    assert "ACL_RULE_SHADOWED" in {i.code for i in validate_configurations({"R1": device})}


def test_packet_trace_blocks_https_but_delivers_icmp():
    before, after, topo = parse_config_map(load_examples("before")), parse_config_map(load_examples("after")), topology()
    assert trace_packet(before, topo, "EDGE1", "10.0.12.1", "172.16.10.50", "tcp", 443)["status"] == "DELIVERED"
    assert trace_packet(after, topo, "EDGE1", "10.0.12.1", "172.16.10.50", "tcp", 443)["status"] == "BLOCKED"
    assert trace_packet(after, topo, "EDGE1", "10.0.12.1", "172.16.10.50", "icmp")["status"] == "DELIVERED"


def test_change_analyzer_flags_acl_change_high():
    report = analyze_change(parse_config_map(load_examples("before")), parse_config_map(load_examples("after")))
    assert report["risk_level"] == "HIGH"
    assert report["risk_score"] >= 45
    assert "positive_and_negative_packet_tests" in report["recommended_test_plan"]


def test_packet_trace_reports_no_route():
    device = parse_config("hostname EDGE\ninterface Gi0/0\n no switchport\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n")
    result = trace_packet({"EDGE": device}, {"links": []}, "EDGE", "192.0.2.1", "203.0.113.50", "icmp")
    assert result["status"] == "NO_ROUTE"
