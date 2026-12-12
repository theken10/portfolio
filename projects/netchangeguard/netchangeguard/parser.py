"""Parser for a documented subset of IOS XE-style configuration."""
from __future__ import annotations
import ipaddress
import re
from pathlib import Path
from .models import ACLRule, DeviceConfig, InterfaceConfig, StaticRoute


class ConfigParseError(ValueError):
    """Raised when a supported command is malformed."""


def _selector(tokens: list[str], index: int) -> tuple[str, int]:
    if index >= len(tokens):
        raise ValueError("missing ACL address selector")
    token = tokens[index].lower()
    if token == "any":
        return "0.0.0.0/0", index + 1
    if token == "host":
        if index + 1 >= len(tokens):
            raise ValueError("host selector requires an IPv4 address")
        return f"{ipaddress.IPv4Address(tokens[index + 1])}/32", index + 2
    address = ipaddress.IPv4Address(tokens[index])
    if index + 1 < len(tokens) and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", tokens[index + 1]):
        wildcard = ipaddress.IPv4Address(tokens[index + 1])
        netmask = ipaddress.IPv4Address(int(wildcard) ^ 0xFFFFFFFF)
        prefix = ipaddress.IPv4Network(f"0.0.0.0/{netmask}").prefixlen
        return str(ipaddress.IPv4Network(f"{address}/{prefix}", strict=False)), index + 2
    if "/" in tokens[index]:
        return str(ipaddress.IPv4Network(tokens[index], strict=False)), index + 1
    return f"{address}/32", index + 1


def parse_acl_rule(line: str, sequence: int) -> ACLRule:
    tokens = line.strip().split()
    if len(tokens) < 4 or tokens[0].lower() not in {"permit", "deny"}:
        raise ValueError("expected permit/deny protocol source destination")
    action, protocol = tokens[0].lower(), tokens[1].lower()
    if protocol not in {"ip", "tcp", "udp", "icmp"}:
        raise ValueError(f"unsupported ACL protocol: {protocol}")
    source, pos = _selector(tokens, 2)
    destination, pos = _selector(tokens, pos)
    ports: list[int] = []
    while pos < len(tokens):
        operator = tokens[pos].lower()
        if operator == "eq" and pos + 1 < len(tokens):
            token = tokens[pos + 1]
            named = {"http": 80, "https": 443, "ssh": 22, "domain": 53, "dns": 53}
            port = int(token) if token.isdigit() else named.get(token.lower(), -1)
            if not 0 <= port <= 65535:
                raise ValueError(f"unsupported or invalid service/port: {token}")
            ports.append(port)
            pos += 2
        elif operator in {"log", "log-input"}:
            pos += 1
        else:
            raise ValueError(f"unsupported ACL option: {' '.join(tokens[pos:])}")
    if ports and protocol not in {"tcp", "udp"}:
        raise ValueError("destination port matching requires tcp or udp")
    return ACLRule(sequence, action, protocol, source, destination, tuple(ports), line.strip())


def _parse_vlan_list(value: str) -> set[int]:
    result: set[int] = set()
    for item in value.split(","):
        item = item.strip()
        if not item:
            raise ValueError("empty VLAN in allowed list")
        if "-" in item:
            start_text, end_text = item.split("-", 1)
            start, end = int(start_text), int(end_text)
            if start > end:
                raise ValueError(f"invalid VLAN range {item}")
            result.update(range(start, end + 1))
        else:
            result.add(int(item))
    if any(vlan < 1 or vlan > 4094 for vlan in result):
        raise ValueError("VLAN IDs must be 1..4094")
    return result


def _parse_route(tokens: list[str], line_number: int) -> StaticRoute:
    if len(tokens) < 5:
        raise ConfigParseError(f"line {line_number}: incomplete ip route command")
    try:
        network = ipaddress.IPv4Network(f"{tokens[2]}/{tokens[3]}", strict=False)
    except ValueError as exc:
        raise ConfigParseError(f"line {line_number}: invalid route prefix: {exc}") from exc
    try:
        next_hop, interface = ipaddress.IPv4Address(tokens[4]), None
    except ValueError:
        next_hop, interface = None, tokens[4]
    distance = int(tokens[5]) if len(tokens) >= 6 and tokens[5].isdigit() else 1
    if not 1 <= distance <= 255:
        raise ConfigParseError(f"line {line_number}: administrative distance must be 1..255")
    return StaticRoute(network, next_hop, interface, distance)


def parse_config(text: str, source_file: str | None = None) -> DeviceConfig:
    device = DeviceConfig(hostname="unnamed-device", source_file=source_file)
    current_interface: InterfaceConfig | None = None
    current_vlan: int | None = None
    current_acl: str | None = None
    acl_sequence: dict[str, int] = {}

    for line_number, raw in enumerate(text.splitlines(), start=1):
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("!"):
            current_interface = None
            current_vlan = None
            current_acl = None
            continue
        lower = stripped.lower()
        if lower in {"end", "exit"}:
            current_interface = None
            current_vlan = None
            current_acl = None
            continue
        if lower.startswith("hostname "):
            device.hostname = stripped.split(None, 1)[1].strip()
            current_interface = None
            current_vlan = None
            current_acl = None
            continue
        match = re.fullmatch(r"interface\s+(.+)", stripped, flags=re.IGNORECASE)
        if match:
            name = match.group(1).strip()
            current_interface = device.interfaces.setdefault(name, InterfaceConfig(name=name))
            current_vlan = current_acl = None
            continue
        match = re.fullmatch(r"vlan\s+(\d+)", stripped, flags=re.IGNORECASE)
        if match:
            current_vlan = int(match.group(1))
            if not 1 <= current_vlan <= 4094:
                raise ConfigParseError(f"line {line_number}: VLAN ID must be 1..4094")
            device.vlans.setdefault(current_vlan, "")
            current_interface = None
            current_acl = None
            continue
        match = re.fullmatch(r"ip access-list extended\s+(\S+)", stripped, flags=re.IGNORECASE)
        if match:
            current_acl = match.group(1)
            device.acls.setdefault(current_acl, [])
            acl_sequence.setdefault(current_acl, 10)
            current_interface = None
            current_vlan = None
            continue
        if current_acl is not None:
            try:
                device.acls[current_acl].append(parse_acl_rule(stripped, acl_sequence[current_acl]))
                acl_sequence[current_acl] += 10
            except ValueError as exc:
                device.warnings.append(f"line {line_number}: unparsed ACL command '{stripped}': {exc}")
            continue
        if current_vlan is not None:
            match = re.fullmatch(r"name\s+(.+)", stripped, flags=re.IGNORECASE)
            if match:
                device.vlans[current_vlan] = match.group(1).strip()
            else:
                device.warnings.append(f"line {line_number}: unparsed VLAN command '{stripped}'")
            continue
        if current_interface is not None:
            try:
                if lower.startswith("description "):
                    current_interface.description = stripped.split(None, 1)[1]
                elif lower == "switchport mode access":
                    current_interface.mode = "access"
                elif lower == "switchport mode trunk":
                    current_interface.mode = "trunk"
                elif lower == "no switchport":
                    current_interface.mode = "routed"
                elif lower.startswith("switchport access vlan "):
                    current_interface.access_vlan = int(stripped.split()[-1])
                elif lower.startswith("switchport trunk native vlan "):
                    current_interface.native_vlan = int(stripped.split()[-1])
                elif lower.startswith("switchport trunk allowed vlan "):
                    value = stripped.split(None, 4)[4]
                    current_interface.allowed_vlans = set(range(1, 4095)) if value.lower() == "all" else _parse_vlan_list(value)
                elif lower.startswith("ip address "):
                    parts = stripped.split()
                    if len(parts) != 4:
                        raise ValueError("expected ip address ADDRESS MASK")
                    address = ipaddress.IPv4Address(parts[2])
                    network = ipaddress.IPv4Network(f"{parts[2]}/{parts[3]}", strict=False)
                    current_interface.ipv4 = address
                    current_interface.prefix_length = network.prefixlen
                    current_interface.mode = "routed"
                elif lower == "no ip address":
                    current_interface.ipv4 = None
                    current_interface.prefix_length = None
                elif lower == "shutdown":
                    current_interface.shutdown = True
                elif lower == "no shutdown":
                    current_interface.shutdown = False
                elif lower.startswith("ip mtu "):
                    current_interface.mtu = int(stripped.split()[-1])
                    if not 576 <= current_interface.mtu <= 9216:
                        raise ValueError("IP MTU must be 576..9216")
                elif lower.startswith("ip access-group "):
                    parts = stripped.split()
                    if len(parts) != 4 or parts[3].lower() not in {"in", "out"}:
                        raise ValueError("expected ip access-group ACL_NAME in|out")
                    if parts[3].lower() == "in":
                        current_interface.acl_in = parts[2]
                    else:
                        current_interface.acl_out = parts[2]
                elif lower.startswith("switchport "):
                    device.warnings.append(f"line {line_number}: unsupported switchport command '{stripped}'")
                else:
                    device.warnings.append(f"line {line_number}: unparsed interface command '{stripped}'")
            except (ValueError, IndexError) as exc:
                raise ConfigParseError(f"line {line_number}: invalid interface command '{stripped}': {exc}") from exc
            continue
        if lower.startswith("ip route "):
            device.routes.append(_parse_route(stripped.split(), line_number))
            continue
        if lower.startswith("ip access-list") or lower.startswith("access-list "):
            device.warnings.append(f"line {line_number}: unsupported ACL declaration '{stripped}'")
            continue
        if lower.startswith("line ") or lower in {"service timestamps log datetime msec", "no ip domain-lookup"}:
            continue
        if lower.startswith(("ip ", "router ", "spanning-tree ", "snmp-server ")):
            device.warnings.append(f"line {line_number}: unparsed global command '{stripped}'")
        else:
            device.warnings.append(f"line {line_number}: unparsed command '{stripped}'")
    return device


def parse_config_file(path: str | Path) -> DeviceConfig:
    path = Path(path)
    return parse_config(path.read_text(encoding="utf-8"), source_file=str(path))


def load_config_directory(path: str | Path) -> dict[str, DeviceConfig]:
    directory = Path(path)
    if not directory.is_dir():
        raise FileNotFoundError(f"configuration directory does not exist: {directory}")
    configs: dict[str, DeviceConfig] = {}
    for file_path in sorted(directory.glob("*.cfg")):
        config = parse_config_file(file_path)
        if config.hostname in configs:
            raise ConfigParseError(f"duplicate hostname in config directory: {config.hostname}")
        configs[config.hostname] = config
    if not configs:
        raise FileNotFoundError(f"no .cfg device configs found in {directory}")
    return configs
