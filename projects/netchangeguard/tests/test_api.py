from netchangeguard.api import (
    ChangeRequest,
    TraceRequest,
    ValidationRequest,
    change_risk,
    health,
    trace,
    validate,
)


def test_health():
    assert health() == {"status": "ok", "mode": "offline-analysis-only"}


def test_validation_endpoint():
    request = ValidationRequest(
        configs={"R1": "hostname R1\ninterface Gi0/0\n no switchport\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n"},
        topology={"links": []},
    )
    result = validate(request)
    assert result["summary"]["pass"] is True


def test_trace_endpoint_blocks_policy_violation():
    edge = "hostname EDGE\nip route 172.16.10.0 255.255.255.0 10.0.12.2\ninterface Gi0/0\n no switchport\n ip address 10.0.12.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n deny tcp any 172.16.10.0 0.0.0.255 eq 443\n permit ip any any\n"
    core = "hostname CORE\ninterface Gi0/0\n no switchport\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface Gi0/1\n no switchport\n ip address 172.16.10.1 255.255.255.0\n no shutdown\n"
    request = TraceRequest(
        configs={"edge.cfg": edge, "core.cfg": core},
        topology={"links": [{"a": {"device": "EDGE", "interface": "Gi0/0"}, "b": {"device": "CORE", "interface": "Gi0/0"}}]},
        packet={"source_device": "EDGE", "source_ip": "10.0.12.1",
                "destination_ip": "172.16.10.10", "protocol": "tcp", "destination_port": 443},
    )
    assert trace(request)["status"] == "BLOCKED"


def test_change_risk_endpoint():
    before = "hostname EDGE\ninterface Gi0/0\n no switchport\n ip address 10.0.0.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n permit ip any any\n"
    after = "hostname EDGE\ninterface Gi0/0\n no switchport\n ip address 10.0.0.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n deny tcp any any eq 443\n permit ip any any\n"
    request = ChangeRequest(before={"EDGE": before}, after={"EDGE": after})
    result = change_risk(request)
    assert result["risk_level"] == "HIGH"
