"""Deterministic large demo environment: dozens of zones and hundreds of names."""
from __future__ import annotations

from typing import List

from .model import Environment, Record, Zone

BRAND_PARTS = [
    "apex", "beacon", "cinder", "drift", "ember", "fjord", "groove", "harbor",
    "ion", "juniper", "kestrel", "lumen", "mesa", "north", "orbit", "prairie",
    "quartz", "ripple", "summit", "tide", "umbra", "vertex", "willow", "zephyr",
]
TLDS = ["cn", "com", "net", "io"]
SERVICE_NAMES = ["www", "api", "app", "m", "cdn", "static", "img", "assets", "docs", "gateway"]


def zone_name(index: int) -> str:
    brand = BRAND_PARTS[index % len(BRAND_PARTS)]
    number = index // len(BRAND_PARTS) + 1
    tld = TLDS[index % len(TLDS)]
    if index == 0:
        return "apexdemo.cn"
    return f"{brand}{number:02d}.{tld}"


def build_environment(zone_count: int = 48) -> Environment:
    zones: List[Zone] = []
    for i in range(zone_count):
        origin = zone_name(i) + "."
        # Deliberately varied TTL/SOA negative values to produce different
        # blast radii and recovery tails.
        record_ttl = [60, 120, 180, 300, 600][i % 5]
        minimum = [30, 60, 120, 300, 600, 900][i % 6]
        if i == 0:
            record_ttl = 300
            minimum = 300
        zone = Zone(
            name=origin,
            minimum=minimum,
            soa_ttl=3600,
            authority_id="auth-main",
        )
        second_octet = 10 + (i // 250)
        third_octet = (i * 3) % 250 + 2
        base_ip = f"10.{second_octet}.{third_octet}."

        zone.records.append(Record("@", base_ip + "10", "A", record_ttl))
        for j, service in enumerate(SERVICE_NAMES):
            ip = base_ip + str(20 + j)
            zone.records.append(Record(service, ip, "A", record_ttl))
        # A few extra tenant/regional names bring the total well above 100.
        for j in range(4):
            zone.records.append(Record(f"tenant{j + 1}.api", base_ip + str(60 + j), "A", record_ttl))
        for j in range(3):
            zone.records.append(Record(f"node{j + 1}.cdn", base_ip + str(80 + j), "A", record_ttl))
        if i == 0:
            zone.records.append(Record("blockme", base_ip + "77", "A", record_ttl))
        zones.append(zone)
    return Environment(zones)


def environment_stats(env: Environment) -> dict:
    names = set()
    records = 0
    for zone in env.zones.values():
        records += len(zone.records)
        for r in zone.records:
            from .wire import fqdn

            names.add(fqdn(r.name, zone.name))
    tlds = sorted({z.name.rstrip(".").split(".")[-1] + "." for z in env.zones.values()})
    return {
        "zone_count": len(env.zones),
        "record_count": records,
        "distinct_name_count": len(names),
        "tlds": tlds,
        "negative_ttls": sorted({z.negative_ttl for z in env.zones.values()}),
    }
