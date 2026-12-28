"""Sample API payloads modelled after the source of the OPNsense API controllers."""

import time
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional

ACTIVITY_HEADERS = [
    "last pid: 24927;  load averages:  2.06,  0.74,  0.29  up 0+00:00:52    08:44:18",
    "147 threads:   2 running, 123 sleeping, 22 waiting",
    "CPU:  0.0% user,  0.0% nice,  0.4% system,  0.0% interrupt, 99.6% idle",
    "Mem: 159M Active, 117M Inact, 212M Wired, 103M Buf, 471M Free",
    "Swap: 7674M Total, 7674M Free",
]


def activity(load1: float = 2.06, load5: float = 0.74, load15: float = 0.29, idle: float = 99.6):
    """Build a diagnostics/activity/get_activity response."""
    headers = list(ACTIVITY_HEADERS)
    headers[0] = (
        f"last pid: 24927;  load averages:  {load1},  {load5},  {load15}"
        "  up 0+00:00:52    08:44:18"
    )
    headers[2] = f"CPU:  0.0% user,  0.0% nice,  0.4% system,  0.0% interrupt, {idle}% idle"
    return {"headers": headers}


def system_resources(total: int = 8192, used: int = 2048, arc: int = 0) -> Dict[str, Any]:
    """Build a diagnostics/system/system_resources response."""
    memory = {"total_frmt": str(total), "used_frmt": str(used)}
    if arc:
        memory["arc_frmt"] = str(arc)
    return {"memory": memory}


def system_swap(*devices: Dict[str, Any]) -> Dict[str, Any]:
    """Build a diagnostics/system/system_swap response."""
    return {"swap": list(devices)}


def swap_device(device: str = "/dev/gpt/swapfs", total: int = 8192, used: int = 82):
    """Build a single swap device entry."""
    return {"device": device, "total": str(total), "used": str(used)}


def system_disk(*devices: Dict[str, Any]) -> Dict[str, Any]:
    """Build a diagnostics/system/system_disk response."""
    return {"devices": list(devices)}


def disk_device(mountpoint: str = "/", used_pct: int = 2) -> Dict[str, Any]:
    """Build a single disk device entry."""
    return {
        "device": "/dev/gpt/rootfs",
        "type": "ufs",
        "blocks": "222G",
        "used": "3.9G",
        "available": "201G",
        "used_pct": used_pct,
        "mountpoint": mountpoint,
    }


def interfaces(*rows: Dict[str, Any]) -> Dict[str, Any]:
    """Build an interfaces/overview/interfaces_info response."""
    return {"rows": list(rows)}


def interface(device: str, status: str = "up", enabled: bool = True) -> Dict[str, Any]:
    """Build a single interface entry."""
    return {"device": device, "enabled": enabled, "status": status}


def services(*rows: Dict[str, Any]) -> Dict[str, Any]:
    """Build a core/service/search response."""
    return {"rows": list(rows)}


def service(name: str, running: bool = True, description: str = "") -> Dict[str, Any]:
    """Build a single service entry."""
    return {
        "id": name,
        "name": name,
        "description": description or name,
        "running": 1 if running else 0,
    }


def ipsec(*rows: Dict[str, Any]) -> Dict[str, Any]:
    """Build an ipsec/sessions/search_phase1 response."""
    return {"rows": list(rows)}


def tunnel(
    desc: Optional[str], connected: bool = True, phase2: bool = True, name: str = "con1"
) -> Dict[str, Any]:
    """Build a single IPsec phase 1 entry."""
    return {
        "name": name,
        "phase1desc": desc,
        "connected": connected,
        "install-time": "120" if connected and phase2 else None,
    }


def wireguard(*rows: Dict[str, Any]) -> Dict[str, Any]:
    """Build a wireguard/service/show response."""
    return {"rows": list(rows)}


def peer(name: str, age: Optional[int] = 60, wg_type: str = "peer") -> Dict[str, Any]:
    """Build a single WireGuard entry."""
    status = "offline" if age is None else "online" if age <= 300 else "stale"
    return {
        "name": name,
        "type": wg_type,
        "public-key": f"{name}-key",
        "latest-handshake-age": age,
        "peer-status": status,
        "endpoint": "203.0.113.1:51820",
    }


def firmware(
    status: str = "none",
    status_msg: str = "There are no updates available.",
    upgrade: int = 0,
    reinstall: int = 0,
    remove: int = 0,
    status_reboot: str = "0",
    sets: int = 0,
    age_days: int = 0,
) -> Dict[str, Any]:
    """Build a core/firmware/status response."""

    def pkgs(count: int) -> List[Dict[str, str]]:
        return [{"name": f"pkg{i}"} for i in range(count)]

    packages = [f"pkg{i}" for i in range(upgrade + reinstall + remove)]
    last_check = datetime.now() - timedelta(days=age_days)
    return {
        "last_check": last_check.strftime("%a %b %e %H:%M:%S CET %Y"),
        "all_packages": {name: {} for name in packages},
        "all_sets": {f"set{i}": {} for i in range(sets)},
        "status": status,
        "status_msg": status_msg,
        "status_reboot": status_reboot,
        "upgrade_packages": pkgs(upgrade),
        "reinstall_packages": pkgs(reinstall),
        "remove_packages": pkgs(remove),
    }


def gateway(
    name: str, status: str = "none", loss: str = "0.0 %", delay: str = "12.3 ms"
) -> Dict[str, Any]:
    """Build a single entry of a routes/gateway/status response."""
    return {
        "name": name,
        "address": "192.0.2.1",
        "status": status,
        "status_translated": {"none": "Online", "down": "Offline"}.get(status, status),
        "loss": loss,
        "delay": delay,
        "stddev": "0.1 ms",
    }


def gateways(*items: Dict[str, Any]) -> Dict[str, Any]:
    """Build a routes/gateway/status response."""
    return {"items": list(items), "status": "ok" if items else "failed"}


def vip(status: str = "MASTER", subnet: str = "192.0.2.10") -> Dict[str, Any]:
    """Build a single entry of a diagnostics/interface/get_vip_status response."""
    return {"interface": "WAN", "vhid": "1", "subnet": subnet, "status": status, "mode": "carp"}


def carp(*rows: Dict[str, Any], demotion: str = "0", maintenance: bool = False) -> Dict[str, Any]:
    """Build a diagnostics/interface/get_vip_status response."""
    status = {"demotion": demotion, "allow": "1", "maintenancemode": maintenance, "status_msg": ""}
    return {"rows": list(rows), "carp": status}


def certificate(name: str, days: Optional[int] = 90, in_use: str = "1") -> Dict[str, Any]:
    """Build a single entry of a trust/cert/search response."""
    # Half a day more to always get full days
    valid_to = "" if days is None else str(int(time.time()) + days * 86400 + 43200)
    return {"descr": name, "commonname": f"{name}.cn", "valid_to": valid_to, "in_use": in_use}


def system_status(**subsystems: str) -> Dict[str, Any]:
    """Build a core/system/status response with the status of the given subsystems."""
    order = ("ERROR", "WARNING", "NOTICE", "OK")
    worst = min(subsystems.values(), key=order.index, default="OK")
    # Without messages it is the number of the status
    overall = worst if subsystems else 2
    response = {"metadata": {"system": {"status": overall}, "subsystems": []}}
    if subsystems:
        response["subsystems"] = {
            name: {"title": name.title(), "status": status, "message": f"Message of {name}"}
            for name, status in subsystems.items()
        }
    return response
