"""High-level service facade shared by CLI and HTTP API."""
from __future__ import annotations
from typing import Any
from .analysis import analyze_change
from .models import DeviceConfig
from .parser import parse_config
from .trace import trace_packet
from .validation import issue_summary, validate_configurations


def parse_config_map(configs: dict[str, str]) -> dict[str, DeviceConfig]:
    if not configs:
        raise ValueError("at least one device configuration is required")
    devices: dict[str, DeviceConfig] = {}
    for key, text in configs.items():
        device = parse_config(text, source_file=key)
        if device.hostname == "unnamed-device":
            device.hostname = key
        if device.hostname in devices:
            raise ValueError(f"duplicate device hostname: {device.hostname}")
        devices[device.hostname] = device
    return devices


def validate_payload(configs: dict[str, str], topology: dict[str, Any] | None = None) -> dict[str, Any]:
    devices = parse_config_map(configs)
    issues = validate_configurations(devices, topology)
    return {"summary": issue_summary(issues),
            "devices": {name: config.to_dict() for name, config in sorted(devices.items())},
            "issues": [issue.to_dict() for issue in issues]}


def change_payload(before: dict[str, str], after: dict[str, str]) -> dict[str, Any]:
    return analyze_change(parse_config_map(before), parse_config_map(after))


def trace_payload(configs: dict[str, str], topology: dict[str, Any], packet: dict[str, Any]) -> dict[str, Any]:
    devices = parse_config_map(configs)
    return trace_packet(devices, topology, packet["source_device"], packet["source_ip"],
                        packet["destination_ip"], packet.get("protocol", "tcp"),
                        packet.get("destination_port"), packet.get("max_hops", 32))
