"""Read-only SNMP device-information collection for administrator-approved scopes.

Scope rules (enforced here, not only in the API):
* every target must be inside an administrator-approved ``NetworkScope``;
* at most 256 addresses per job;
* only SNMP GET / GETBULK (read) operations are sent; nothing is ever written.

The administrator supplies the SNMP community strings their devices use; the
two standard defaults (``public``/``private``) are added so the audit can also
flag devices that still answer on a default community. Every community that
responds is recorded. When ``collect_details`` is on, the first responding
community is used to read the device: system group, interfaces, IP addresses,
ARP table, LLDP/CDP neighbours, hardware inventory and CPU/storage load.
"""
from __future__ import annotations

import ipaddress
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

from sqlalchemy import select

from ..database import SessionLocal
from ..models import ActivityLog, Finding, NetworkDevice, NetworkDeviceSnmp, NetworkScope, SnmpAudit

# Standard defaults, added to whatever the administrator supplies, so the audit
# also reports any device still answering on a vendor-default community.
DEFAULT_COMMUNITIES = ["public", "private"]
MAX_CANDIDATES = 40
MAX_TARGETS = 256
WALK_ROW_LIMIT = 4000
VENDOR_MIB_ROW_LIMIT = 2000

MIKROTIK_ROUTEROS_VERSION_OID = "1.3.6.1.4.1.14988.1.1.4.4.0"

# Cisco Small Business products expose the SKU through sysObjectID. Keep the
# numeric OID in the report as well so unknown/new Cisco models remain
# identifiable without guessing from their generic sysDescr.
CISCO_MODEL_BY_SYSOBJECTID = {
    "1.3.6.1.4.1.9.6.1.95.20.1": "Cisco SG350-20",
    "1.3.6.1.4.1.9.6.1.83.20.1": "Cisco SG300-20",
}

OID = {
    "sysDescr": "1.3.6.1.2.1.1.1.0", "sysObjectID": "1.3.6.1.2.1.1.2.0", "sysUpTime": "1.3.6.1.2.1.1.3.0",
    "sysContact": "1.3.6.1.2.1.1.4.0", "sysName": "1.3.6.1.2.1.1.5.0", "sysLocation": "1.3.6.1.2.1.1.6.0",
    "sysServices": "1.3.6.1.2.1.1.7.0",
}
ENTERPRISES = {
    "9": "Cisco", "11": "HP", "2011": "Huawei", "14988": "MikroTik", "25506": "H3C", "4526": "Netgear",
    "12356": "Fortinet", "25461": "Palo Alto Networks", "2636": "Juniper", "6876": "VMware",
    "8072": "Net-SNMP (Linux/Unix)", "311": "Microsoft", "41112": "Ubiquiti", "171": "D-Link",
    "11863": "TP-Link", "1991": "Brocade", "3375": "F5", "674": "Dell", "1916": "Extreme Networks",
    "14823": "Aruba", "30065": "Arista", "8741": "SonicWall", "2620": "Check Point", "24681": "QNAP", "6574": "Synology",
}
IF_TYPES = {6: "ethernet", 24: "loopback", 131: "tunnel", 135: "l2vlan", 136: "l3vlan", 53: "propVirtual",
            161: "lag", 71: "wifi", 23: "ppp", 1: "other", 209: "bridge", 117: "gigabitEthernet"}
IF_STATUS = {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "notPresent", 7: "lowerLayerDown"}

_LINE = re.compile(r"^\.?(\d+(?:\.\d+)+) = (.*)$")


def _now():
    return datetime.now(timezone.utc)


def _log(row: SnmpAudit, message: str):
    logs = list(row.logs or [])
    logs.append({"at": _now().isoformat(), "message": message[:1000]})
    row.logs = logs[-400:]


def parse_communities(text: str, include_defaults: bool = True) -> list[str]:
    """Normalize operator-supplied community strings (comma/newline separated)."""
    seen: list[str] = []
    for token in re.split(r"[\n,]+", text or ""):
        value = token.strip()
        if value and value not in seen:
            seen.append(value)
    if include_defaults:
        for value in DEFAULT_COMMUNITIES:
            if value not in seen:
                seen.append(value)
    return seen[:MAX_CANDIDATES]


def _decode_value(raw: str) -> str:
    """snmp -Ox prints OCTET STRINGs as hex; keep text as text and format MACs."""
    value = raw.strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    value = value.strip()
    if re.fullmatch(r"(?:[0-9A-Fa-f]{2} ?)+", value) and " " in value:
        parts = value.split()
        if len(parts) == 6:  # MAC address
            return ":".join(p.upper() for p in parts)
        try:
            text = bytes(int(p, 16) for p in parts).decode("utf-8", "replace")
            if all(31 < ord(c) < 127 or c in "\t\r\n" for c in text):
                return text.strip()
        except ValueError:
            pass
        return " ".join(p.upper() for p in parts)
    return value


def _run(args: list[str], timeout: int) -> subprocess.CompletedProcess:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def _probe(snmpget: str, address: str, community: str) -> dict | None:
    """Try one community (v2c then v1). Returns details on the first that answers."""
    for version in ("2c", "1"):
        try:
            res = _run([snmpget, f"-v{version}", "-c", community, "-t", "2", "-r", "0", "-Oqv", address, OID["sysDescr"]], timeout=6)
        except subprocess.TimeoutExpired:
            continue
        if res.returncode == 0 and res.stdout.strip():
            return {"community": community, "version": f"SNMPv{version}", "sys_descr": _decode_value(res.stdout)[:400]}
    return None


def _walk(snmpbulkwalk: str, address: str, community: str, version: str, base_oid: str, timeout: int = 25, row_limit: int = WALK_ROW_LIMIT) -> dict[str, str]:
    args = [snmpbulkwalk, f"-v{version}", "-c", community, "-t", "3", "-r", "1", "-m", "", "-On", "-OQ", "-Ox", f"-Cr25", address, base_oid]
    try:
        res = _run(args, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {}
    out: dict[str, str] = {}
    current_oid = None
    for line in (res.stdout or "").splitlines():
        match = _LINE.match(line.strip())
        if match:
            current_oid = match.group(1)
            out[current_oid] = match.group(2)
        elif current_oid is not None and line.strip():  # wrapped hex continuation
            out[current_oid] += " " + line.strip()
        if len(out) >= max(1, row_limit):
            break
    return {k: v for k, v in out.items()}


def _suffix(oid: str, base: str) -> str:
    base = base.lstrip(".")
    return oid[len(base) + 1:] if oid.startswith(base) else oid


def _int_or_default(value: str, default: int = 0) -> int:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def _collect_device(snmpget: str, snmpbulkwalk: str, address: str, community: str, version_label: str) -> dict:
    version = "2c" if version_label.endswith("2c") else "1"
    data: dict = {"system": {}, "interfaces": [], "ip_addresses": [], "arp": [], "neighbors": [], "hardware": [], "vlans": [], "resources": {}, "vendor_mib": [], "vendor_oid_root": "", "vendor_mib_truncated": False, "errors": []}

    # System group
    sysg = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.1")
    system = {}
    for name, oid in OID.items():
        key = oid.lstrip(".")
        if key in sysg:
            system[name] = _decode_value(sysg[key])
    oid_val = system.get("sysObjectID", "")
    ent = re.search(r"1\.3\.6\.1\.4\.1\.(\d+)", oid_val)
    system["vendor"] = ENTERPRISES.get(ent.group(1), "") if ent else ""
    canonical_sys_object_id = re.search(r"1\.3(?:\.\d+)+", oid_val)
    normalized_sys_object_id = canonical_sys_object_id.group(0) if canonical_sys_object_id else oid_val.lstrip(".")
    if normalized_sys_object_id in CISCO_MODEL_BY_SYSOBJECTID:
        system["model"] = CISCO_MODEL_BY_SYSOBJECTID[normalized_sys_object_id]
    vendor_oid_root = f"1.3.6.1.4.1.{ent.group(1)}" if ent else ""
    if "sysUpTime" in system:
        try:
            ticks = int(re.sub(r"\D", "", system["sysUpTime"]) or 0)
            secs = ticks // 100
            system["uptime_human"] = f"{secs // 86400}d {secs % 86400 // 3600}h {secs % 3600 // 60}m"
        except ValueError:
            pass
    if system.get("vendor") == "MikroTik" or "14988" in system.get("sysObjectID", ""):
        try:
            version_result = _run([snmpget, f"-v{version}", "-c", community, "-t", "2", "-r", "0", "-Oqv", address, MIKROTIK_ROUTEROS_VERSION_OID], timeout=6)
            if version_result.returncode == 0 and version_result.stdout.strip():
                system["routeros_version"] = _decode_value(version_result.stdout)[:80]
        except subprocess.TimeoutExpired:
            data["errors"].append("RouterOS version OID query timed out")
    data["system"] = system

    # Interfaces: ifDescr, ifType, ifPhysAddress, ifAdminStatus, ifOperStatus, ifSpeed, ifAlias, ifHighSpeed
    descr = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.2")
    if descr:
        types = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.3")
        mtu = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.4")
        macs = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.6")
        admin = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.7")
        oper = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.8")
        speed = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.5")
        in_octets = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.10")
        out_octets = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.2.2.1.16")
        high_in_octets = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.31.1.1.1.6")
        high_out_octets = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.31.1.1.1.10")
        alias = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.31.1.1.1.18")
        ifname = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.31.1.1.1.1")
        hispeed = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.31.1.1.1.15")
        for oid, raw in descr.items():
            idx = _suffix(oid, "1.3.6.1.2.1.2.2.1.2")
            try:
                itype = int(types.get(f"1.3.6.1.2.1.2.2.1.3.{idx}", "0") or 0)
                hs = int(hispeed.get(f"1.3.6.1.2.1.31.1.1.1.15.{idx}", "0") or 0)
                raw_speed = int(speed.get(f"1.3.6.1.2.1.2.2.1.5.{idx}", "0") or 0)
                raw_mtu = int(mtu.get(f"1.3.6.1.2.1.2.2.1.4.{idx}", "0") or 0)
            except ValueError:
                itype = hs = raw_speed = raw_mtu = 0
            mbps = hs or (raw_speed // 1_000_000)
            data["interfaces"].append({
                "index": idx, "name": _decode_value(ifname.get(f"1.3.6.1.2.1.31.1.1.1.1.{idx}", raw)), "description": _decode_value(raw),
                "alias": _decode_value(alias.get(f"1.3.6.1.2.1.31.1.1.1.18.{idx}", "")),
                "type": IF_TYPES.get(itype, str(itype)), "mac": _decode_value(macs.get(f"1.3.6.1.2.1.2.2.1.6.{idx}", "")),
                "admin_status": IF_STATUS.get(_int_or_default(admin.get(f"1.3.6.1.2.1.2.2.1.7.{idx}", "0")), "unknown"),
                "oper_status": IF_STATUS.get(_int_or_default(oper.get(f"1.3.6.1.2.1.2.2.1.8.{idx}", "0")), "unknown"),
                "speed_mbps": mbps or None, "mtu": raw_mtu or None,
                "in_octets": _decode_value(high_in_octets.get(f"1.3.6.1.2.1.31.1.1.1.6.{idx}", in_octets.get(f"1.3.6.1.2.1.2.2.1.10.{idx}", ""))),
                "out_octets": _decode_value(high_out_octets.get(f"1.3.6.1.2.1.31.1.1.1.10.{idx}", out_octets.get(f"1.3.6.1.2.1.2.2.1.16.{idx}", ""))),
            })
        data["interfaces"].sort(key=lambda x: int(x["index"]) if x["index"].isdigit() else 0)

    # IP addresses (ipAdEntAddr -> ipAdEntNetMask)
    ipaddr = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.4.20.1.1")
    masks = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.4.20.1.3")
    ip_ifindex = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.4.20.1.2")
    for oid, raw in ipaddr.items():
        ip = _decode_value(raw)
        suffix = _suffix(oid, "1.3.6.1.2.1.4.20.1.1")
        data["ip_addresses"].append({"ip": ip, "netmask": _decode_value(masks.get(f"1.3.6.1.2.1.4.20.1.3.{suffix}", "")), "if_index": _decode_value(ip_ifindex.get(f"1.3.6.1.2.1.4.20.1.2.{suffix}", ""))})

    # ARP / neighbour cache (ipNetToMediaPhysAddress): index = ifIndex.ip
    arp = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.4.22.1.2")
    for oid, raw in arp.items():
        suffix = _suffix(oid, "1.3.6.1.2.1.4.22.1.2")
        bits = suffix.split(".")
        neighbour_ip = ".".join(bits[1:]) if len(bits) >= 5 else suffix
        data["arp"].append({"ip": neighbour_ip, "mac": _decode_value(raw), "if_index": bits[0] if bits else ""})
    data["arp"] = data["arp"][:500]

    # LLDP remote neighbours (lldpRemSysName / lldpRemPortId)
    lldp_name = _walk(snmpbulkwalk, address, community, version, "1.0.8802.1.1.2.1.4.1.1.9")
    lldp_port = _walk(snmpbulkwalk, address, community, version, "1.0.8802.1.1.2.1.4.1.1.7")
    for oid, raw in lldp_name.items():
        suffix = _suffix(oid, "1.0.8802.1.1.2.1.4.1.1.9")
        data["neighbors"].append({"protocol": "LLDP", "remote_system": _decode_value(raw), "remote_port": _decode_value(lldp_port.get(f"1.0.8802.1.1.2.1.4.1.1.7.{suffix}", ""))})

    # Installed software (HOST-RESOURCES-MIB). Many network appliances omit
    # this table; ENTITY-MIB revisions below remain the primary firmware source.
    sw_inst_name = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.25.6.3.1.2")
    sw_inst_id = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.25.6.3.1.3")
    sw_inst_type = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.25.6.3.1.4")
    sw_inst_date = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.25.6.3.1.5")
    data["software_inventory"] = []
    for oid, raw in sw_inst_name.items():
        suffix = _suffix(oid, "1.3.6.1.2.1.25.6.3.1.2")
        data["software_inventory"].append({
            "source": "HOST-RESOURCES-MIB", "name": _decode_value(raw),
            "software_id": _decode_value(sw_inst_id.get(f"1.3.6.1.2.1.25.6.3.1.3.{suffix}", "")),
            "type": _decode_value(sw_inst_type.get(f"1.3.6.1.2.1.25.6.3.1.4.{suffix}", "")),
            "installed_date": _decode_value(sw_inst_date.get(f"1.3.6.1.2.1.25.6.3.1.5.{suffix}", "")),
        })
    data["software_inventory"] = data["software_inventory"][:500]

    # Hardware inventory (ENTITY-MIB: entPhysicalDescr / Name / SerialNum / ModelName)
    ent_descr = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.2")
    ent_class = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.5")
    ent_name = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.7")
    ent_hw = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.8")
    ent_serial = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.11")
    ent_mfg = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.12")
    ent_model = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.13")
    ent_fw = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.9")
    ent_sw = _walk(snmpbulkwalk, address, community, version, "1.3.6.1.2.1.47.1.1.1.1.10")
    entity_columns = [
        (ent_name, "1.3.6.1.2.1.47.1.1.1.1.7"), (ent_descr, "1.3.6.1.2.1.47.1.1.1.1.2"),
        (ent_class, "1.3.6.1.2.1.47.1.1.1.1.5"), (ent_hw, "1.3.6.1.2.1.47.1.1.1.1.8"),
        (ent_fw, "1.3.6.1.2.1.47.1.1.1.1.9"), (ent_sw, "1.3.6.1.2.1.47.1.1.1.1.10"),
        (ent_serial, "1.3.6.1.2.1.47.1.1.1.1.11"), (ent_mfg, "1.3.6.1.2.1.47.1.1.1.1.12"),
        (ent_model, "1.3.6.1.2.1.47.1.1.1.1.13"),
    ]
    entity_indices = {suffix for values, base_oid in entity_columns for oid in values for suffix in [_suffix(oid, base_oid)]}
    for suffix in sorted(entity_indices, key=lambda value: tuple(int(part) if part.isdigit() else part for part in value.split("."))):
        name = _decode_value(ent_name.get(f"1.3.6.1.2.1.47.1.1.1.1.7.{suffix}", ""))
        description = _decode_value(ent_descr.get(f"1.3.6.1.2.1.47.1.1.1.1.2.{suffix}", ""))
        manufacturer = _decode_value(ent_mfg.get(f"1.3.6.1.2.1.47.1.1.1.1.12.{suffix}", ""))
        serial = _decode_value(ent_serial.get(f"1.3.6.1.2.1.47.1.1.1.1.11.{suffix}", ""))
        model = _decode_value(ent_model.get(f"1.3.6.1.2.1.47.1.1.1.1.13.{suffix}", ""))
        if any((name, description, manufacturer, serial, model)):
            data["hardware"].append({
                "name": name, "description": description,
                "class": _decode_value(ent_class.get(f"1.3.6.1.2.1.47.1.1.1.1.5.{suffix}", "")),
                "manufacturer": manufacturer,
                "model": model, "serial": serial, "hardware_revision": _decode_value(ent_hw.get(f"1.3.6.1.2.1.47.1.1.1.1.8.{suffix}", "")),
                "firmware": _decode_value(ent_fw.get(f"1.3.6.1.2.1.47.1.1.1.1.9.{suffix}", "")),
                "software_revision": _decode_value(ent_sw.get(f"1.3.6.1.2.1.47.1.1.1.1.10.{suffix}", "")),
            })
    data["hardware"] = data["hardware"][:100]
    for component in data["hardware"]:
        if component.get("firmware") or component.get("software_revision"):
            data["software_inventory"].append({
                "source": "ENTITY-MIB", "name": component.get("name") or component.get("model") or "Device component",
                "model": component.get("model", ""), "firmware_version": component.get("firmware", ""),
                "software_version": component.get("software_revision", ""),
                "hardware_revision": component.get("hardware_revision", ""),
            })

    # Walk only the enterprise subtree identified by sysObjectID. This gives
    # each vendor's own MIB data without assuming that one vendor's OIDs apply
    # to another. Bound time and row count because some enterprise trees are
    # very large and device/model support varies.
    if vendor_oid_root:
        data["vendor_oid_root"] = vendor_oid_root
        vendor_values = _walk(snmpbulkwalk, address, community, version, vendor_oid_root, timeout=10, row_limit=VENDOR_MIB_ROW_LIMIT)
        data["vendor_mib"] = [{"oid": oid, "value": _decode_value(raw)} for oid, raw in vendor_values.items()]
        data["vendor_mib_truncated"] = len(vendor_values) >= VENDOR_MIB_ROW_LIMIT
        if not data["vendor_mib"]:
            data["errors"].append(f"No readable values returned under vendor enterprise OID {vendor_oid_root}")

    return data


def run_snmp_audit(audit_id: int) -> dict:
    db = SessionLocal()
    try:
        audit = db.get(SnmpAudit, audit_id)
        if not audit:
            return {"status": "missing"}
        if audit.status != "queued":
            return {"audit_id": audit.id, "status": audit.status, "skipped": True}
        scope = db.get(NetworkScope, audit.scope_id)
        if not scope or scope.status != "authorized":
            audit.status = "failed"; audit.error_message = "Authorization scope is no longer active"; audit.finished_at = _now(); db.commit()
            return {"status": "failed"}

        approved_network = ipaddress.ip_network(scope.cidr, strict=False) if scope.cidr else None
        approved_ips = {x.get("ip") for x in (scope.targets or [])}
        addresses: list[str] = []
        for token in [x.strip() for x in audit.target.split(",") if x.strip()]:
            if "/" in token:
                net = ipaddress.ip_network(token, strict=False)
                if not approved_network or net.version != approved_network.version or not net.subnet_of(approved_network):
                    raise ValueError(f"Target {token} is outside the approved network scope")
                addresses.extend(str(h) for h in net.hosts())
            else:
                ip = ipaddress.ip_address(token)
                if (approved_network and ip in approved_network) or str(ip) in approved_ips:
                    addresses.append(str(ip))
                else:
                    raise ValueError(f"Target {ip} is outside the approved network scope")
        addresses = list(dict.fromkeys(addresses))
        if not addresses or len(addresses) > MAX_TARGETS:
            raise ValueError("SNMP audit requires 1-256 authorized addresses")

        snmpget = shutil.which("snmpget")
        snmpbulkwalk = shutil.which("snmpbulkwalk") or shutil.which("snmpwalk")
        if not snmpget or not snmpbulkwalk:
            audit.status = "failed"; audit.error_message = "net-snmp tools are not installed on the worker"; audit.finished_at = _now(); db.commit()
            return {"status": "failed"}

        communities = list(audit.candidates or []) or DEFAULT_COMMUNITIES
        audit.status = "running"; audit.started_at = _now(); audit.progress = 5
        _log(audit, f"SNMP audit over {len(addresses)} authorized host(s), {len(communities)} community string(s), read-only GET/GETBULK")
        db.commit()

        def probe_host(address: str) -> dict:
            accepted = []
            for community in communities:
                found = _probe(snmpget, address, community)
                if found:
                    accepted.append(found)
            return {"address": address, "accepted": accepted}

        results = []
        with ThreadPoolExecutor(max_workers=min(16, len(addresses))) as pool:
            for i, res in enumerate(pool.map(probe_host, addresses), start=1):
                results.append(res)
                if i % 8 == 0 or i == len(addresses):
                    audit.progress = 5 + int(45 * i / len(addresses)); db.commit()

        responders = [r for r in results if r["accepted"]]
        _log(audit, f"{len(responders)}/{len(addresses)} host(s) responded to SNMP")

        devices_out = []
        device_details = []
        default_findings = 0
        for idx, res in enumerate(responders, start=1):
            address = res["address"]
            first = res["accepted"][0]
            comm_names = [a["community"] for a in res["accepted"]]
            on_default = [c for c in comm_names if c in DEFAULT_COMMUNITIES]
            details = {}
            if audit.collect_details:
                _log(audit, f"Reading device information from {address} via '{first['community']}' ({first['version']})")
                try:
                    details = _collect_device(snmpget, snmpbulkwalk, address, first["community"], first["version"])
                    _log(audit, f"{address}: collected {len(details.get('vendor_mib', []))} vendor-specific values under {details.get('vendor_oid_root') or 'unknown enterprise OID'}")
                except Exception as exc:  # one device failing must not abort the job
                    details = {"errors": [str(exc)[:300]]}
            audit.progress = 50 + int(45 * idx / max(1, len(responders))); db.commit()

            device = db.scalar(select(NetworkDevice).where(NetworkDevice.scope_id == scope.id, NetworkDevice.ip_address == address))
            if not device:
                device = NetworkDevice(scope_id=scope.id, ip_address=address, status="up"); db.add(device); db.flush()
            system = details.get("system", {})
            hardware = details.get("hardware", [])
            model_rows = [row for row in hardware if row.get("model")]
            model_rows.sort(key=lambda row: (0 if "chassis" in str(row.get("class", "")).lower() or str(row.get("class", "")) == "3" else 1, 0 if row.get("manufacturer") else 1))
            device_model = (model_rows[0].get("model", "") if model_rows else "") or system.get("model", "")
            if system.get("sysName"):
                device.hostname = system["sysName"][:255]
            if system.get("vendor"):
                device.vendor = system["vendor"][:160]
            if system.get("sysDescr"):
                device.os_name = system["sysDescr"][:160]
            if system.get("routeros_version"):
                device.vendor = "MikroTik"
                device.os_name = f"RouterOS {system['routeros_version']}"[:160]
            device.last_seen = _now()

            snmp_row = db.scalar(select(NetworkDeviceSnmp).where(NetworkDeviceSnmp.device_id == device.id))
            if not snmp_row:
                snmp_row = NetworkDeviceSnmp(device_id=device.id); db.add(snmp_row)
            snmp_row.audit_id = audit.id
            snmp_row.communities = [{"community": a["community"], "version": a["version"], "is_default": a["community"] in DEFAULT_COMMUNITIES} for a in res["accepted"]]
            snmp_row.system = system
            snmp_row.interfaces = details.get("interfaces", [])
            snmp_row.ip_addresses = details.get("ip_addresses", [])
            snmp_row.arp = details.get("arp", [])
            snmp_row.neighbors = details.get("neighbors", [])
            snmp_row.hardware = details.get("hardware", [])
            snmp_row.vlans = details.get("vlans", [])
            snmp_row.resources = {**(details.get("resources", {}) if isinstance(details.get("resources"), dict) else {}),
                                  "software_inventory": details.get("software_inventory", []),
                                  "_vendor_oid_root": details.get("vendor_oid_root", ""),
                                  "_vendor_mib": details.get("vendor_mib", []),
                                  "_vendor_mib_truncated": details.get("vendor_mib_truncated", False)}
            snmp_row.errors = details.get("errors", [])
            snmp_row.collected_at = _now()

            if on_default:
                default_findings += 1
                fingerprint = f"network-snmp-default:{address}"[:255]
                finding = db.scalar(select(Finding).where(Finding.fingerprint == fingerprint))
                evidence = {"ip_address": address, "communities": on_default, "sys_descr": first.get("sys_descr", ""), "audit_id": audit.id}
                if finding is None:
                    db.add(Finding(asset_id=None, title=f"SNMP answers on default community ({', '.join(on_default)})", category="snmp_security",
                                   severity="high", source="adr-snmp-audit", status="needs_validation", confidence="observed",
                                   description="The device responded to a default SNMP community string, exposing device information to anyone on the network. Replace default communities, restrict SNMP source addresses with ACLs, and migrate to SNMPv3 (authPriv) where supported.",
                                   evidence=evidence, fingerprint=fingerprint))
                else:
                    finding.last_seen = _now(); finding.severity = "high"; finding.evidence = evidence

            devices_out.append({
                "ip_address": address, "hostname": device.hostname, "vendor": device.vendor,
                "model": device_model, "sys_object_id": system.get("sysObjectID", ""),
                "sys_descr": system.get("sysDescr", ""), "routeros_version": system.get("routeros_version", ""), "communities": [c["community"] for c in snmp_row.communities],
                "default_community": bool(on_default), "interface_count": len(snmp_row.interfaces),
                "neighbor_count": len(snmp_row.neighbors),
            })
            # Keep a point-in-time copy with this audit so later device polls do
            # not replace the data used by a historical per-router report.
            device_details.append({
                "ip_address": address, "hostname": device.hostname, "vendor": device.vendor,
                "model": device_model, "sys_object_id": system.get("sysObjectID", ""),
                "communities": snmp_row.communities, "system": snmp_row.system,
                "interfaces": snmp_row.interfaces, "ip_addresses": snmp_row.ip_addresses,
                "arp": snmp_row.arp, "neighbors": snmp_row.neighbors, "hardware": snmp_row.hardware,
                "vlans": snmp_row.vlans, "resources": snmp_row.resources,
                "vendor_oid_root": details.get("vendor_oid_root", ""), "vendor_mib": details.get("vendor_mib", []),
                "vendor_mib_truncated": details.get("vendor_mib_truncated", False),
                "errors": snmp_row.errors,
                "collected_at": _now().isoformat(),
            })

        # Communities that answered anywhere (defaults flagged), for the summary.
        community_report: dict[str, dict] = {}
        for res in responders:
            for a in res["accepted"]:
                entry = community_report.setdefault(a["community"], {"community": a["community"], "is_default": a["community"] in DEFAULT_COMMUNITIES, "hosts": []})
                entry["hosts"].append(res["address"])

        audit.summary = {
            "hosts_tested": len(addresses), "hosts_responded": len(responders),
            "communities_found": sorted(community_report.keys()),
            "community_report": sorted(community_report.values(), key=lambda x: (-len(x["hosts"]), x["community"])),
            "default_community_hosts": default_findings, "devices": devices_out,
            "device_details": device_details,
            "collect_details": audit.collect_details,
        }
        audit.status = "completed"; audit.progress = 100; audit.finished_at = _now()
        # Never persist the operator-supplied community strings after the job ends.
        audit.candidates = []
        _log(audit, f"Completed: {len(responders)} responders, {len(community_report)} community string(s) in use, {default_findings} on a default community")
        db.add(ActivityLog(actor=audit.requested_by, action="snmp_audit_completed", resource_type="snmp_audit", resource_id=str(audit.id),
                           details={"hosts_responded": len(responders), "communities_found": sorted(community_report.keys()), "default_community_hosts": default_findings}))
        db.commit()
        return {"audit_id": audit.id, "status": "completed", **audit.summary}
    except Exception as exc:
        row = db.get(SnmpAudit, audit_id)
        if row:
            row.status = "failed"; row.error_message = str(exc)[:1000]; row.finished_at = _now(); row.candidates = []
            _log(row, f"SNMP audit failed: {str(exc)[:300]}")
            db.commit()
        return {"audit_id": audit_id, "status": "failed", "error": str(exc)[:300]}
    finally:
        db.close()
