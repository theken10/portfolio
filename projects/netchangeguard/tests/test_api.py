from fastapi.testclient import TestClient
from netchangeguard.api import app

client = TestClient(app)


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["mode"] == "offline-analysis-only"


def test_validation_api():
    response = client.post("/api/v1/validate", json={
        "configs": {"R1": "hostname R1\ninterface Gi0/0\n no switchport\n ip address 192.0.2.1 255.255.255.252\n no shutdown\n"},
        "topology": {"links": []},
    })
    assert response.status_code == 200
    assert response.json()["summary"]["pass"] is True


def test_trace_api_blocks_policy_violation():
    edge = "hostname EDGE\nip route 172.16.10.0 255.255.255.0 10.0.12.2\ninterface Gi0/0\n no switchport\n ip address 10.0.12.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n deny tcp any 172.16.10.0 0.0.0.255 eq 443\n permit ip any any\n"
    core = "hostname CORE\ninterface Gi0/0\n no switchport\n ip address 10.0.12.2 255.255.255.252\n no shutdown\ninterface Gi0/1\n no switchport\n ip address 172.16.10.1 255.255.255.0\n no shutdown\n"
    response = client.post("/api/v1/trace", json={
        "configs": {"edge.cfg": edge, "core.cfg": core},
        "topology": {"links": [{"a": {"device": "EDGE", "interface": "Gi0/0"}, "b": {"device": "CORE", "interface": "Gi0/0"}}]},
        "packet": {"source_device": "EDGE", "source_ip": "10.0.12.1",
                   "destination_ip": "172.16.10.10", "protocol": "tcp", "destination_port": 443},
    })
    assert response.status_code == 200
    assert response.json()["status"] == "BLOCKED"


def test_change_risk_api():
    before = "hostname EDGE\ninterface Gi0/0\n no switchport\n ip address 10.0.0.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n permit ip any any\n"
    after = "hostname EDGE\ninterface Gi0/0\n no switchport\n ip address 10.0.0.1 255.255.255.252\n ip access-group OUT out\n no shutdown\n!\nip access-list extended OUT\n deny tcp any any eq 443\n permit ip any any\n"
    response = client.post("/api/v1/change-risk", json={"before": {"EDGE": before}, "after": {"EDGE": after}})
    assert response.status_code == 200
    assert response.json()["risk_level"] == "HIGH"
