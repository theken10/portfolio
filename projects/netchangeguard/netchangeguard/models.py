"""Typed domain objects for NetChangeGuard."""
from __future__ import annotations
from dataclasses import asdict, dataclass, field
from ipaddress import IPv4Address, IPv4Network
from typing import Any


@dataclass(slots=True)
class ACLRule:
    sequence: int
    action: str
    protocol: str
    source: str
    destination: str
    destination_ports: tuple[int, ...] = ()
    raw: str = ""

    def to_dict(self) -> dict[str, Any]:
        result = asdict(self)
        result["destination_ports"] = list(self.destination_ports)
        return result


@dataclass(slots=True)
class StaticRoute:
    network: IPv4Network
    next_hop: IPv4Address | None = None
    interface: str | None = None
    distance: int = 1

    def to_dict(self) -> dict[str, Any]:
        return {"network": str(self.network), "next_hop": str(self.next_hop) if self.next_hop else None,
                "interface": self.interface, "distance": self.distance}


@dataclass(slots=True)
class InterfaceConfig:
    name: str
    description: str = ""
    mode: str = "unknown"
    access_vlan: int | None = None
    native_vlan: int | None = None
    allowed_vlans: set[int] = field(default_factory=set)
    ipv4: IPv4Address | None = None
    prefix_length: int | None = None
    shutdown: bool = False
    mtu: int | None = None
    acl_in: str | None = None
    acl_out: str | None = None

    @property
    def network(self) -> IPv4Network | None:
        if self.ipv4 is None or self.prefix_length is None:
            return None
        return IPv4Network(f"{self.ipv4}/{self.prefix_length}", strict=False)

    def to_dict(self) -> dict[str, Any]:
        return {"name": self.name, "description": self.description, "mode": self.mode,
                "access_vlan": self.access_vlan, "native_vlan": self.native_vlan,
                "allowed_vlans": sorted(self.allowed_vlans),
                "ipv4": str(self.ipv4) if self.ipv4 else None,
                "prefix_length": self.prefix_length, "network": str(self.network) if self.network else None,
                "shutdown": self.shutdown, "mtu": self.mtu, "acl_in": self.acl_in, "acl_out": self.acl_out}


@dataclass(slots=True)
class DeviceConfig:
    hostname: str
    interfaces: dict[str, InterfaceConfig] = field(default_factory=dict)
    vlans: dict[int, str] = field(default_factory=dict)
    acls: dict[str, list[ACLRule]] = field(default_factory=dict)
    routes: list[StaticRoute] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    source_file: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {"hostname": self.hostname,
                "interfaces": {name: item.to_dict() for name, item in sorted(self.interfaces.items())},
                "vlans": {str(vlan): name for vlan, name in sorted(self.vlans.items())},
                "acls": {name: [rule.to_dict() for rule in rules] for name, rules in sorted(self.acls.items())},
                "routes": [route.to_dict() for route in sorted(self.routes, key=lambda r: (str(r.network), r.distance))],
                "warnings": list(self.warnings), "source_file": self.source_file}


@dataclass(slots=True)
class Issue:
    severity: str
    code: str
    message: str
    device: str | None = None
    interface: str | None = None
    remediation: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
