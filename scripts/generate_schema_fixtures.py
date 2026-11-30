#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Generate deterministic network schema round-trip fixtures."""

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
FIXTURE_DIR = ROOT / "src/lib/tests/fixtures/schema"


def ethernet_fixtures():
    for index in range(1, 201):
        mac = (
            f"02:00:{(index >> 16) & 0xFF:02x}:"
            f"{(index >> 8) & 0xFF:02x}:{index & 0xFF:02x}:01"
        )
        yield (
            f"ethernet-{index:04d}.yaml",
            f"""---
version: 1
description: Ethernet fixture {index:04d}
interfaces:
  - name: eth{index}
    type: ethernet
    state: up
    mtu: {576 + index * 8}
    mac-address: {mac}
    ipv4:
      enabled: true
      dhcp: false
      address:
        - ip: 198.18.0.{index}
          prefix-length: 32
    ipv6:
      enabled: true
      dhcp: false
      autoconf: false
      address:
        - ip: 2001:db8:1:{index:x}::1
          prefix-length: 64
""",
        )


def vlan_fixtures():
    for index in range(1, 201):
        yield (
            f"vlan-{index:04d}.yaml",
            f"""---
version: 1
description: VLAN fixture {index:04d}
interfaces:
  - name: vlan{index}
    type: vlan
    state: up
    vlan:
      base-iface: eth1
      id: {index}
""",
        )


def route_fixtures():
    for index in range(1, 151):
        yield (
            f"route-{index:04d}.yaml",
            f"""---
version: 1
description: Route fixture {index:04d}
routes:
  config:
    - destination: 198.18.1.{index}/32
      next-hop-interface: eth1
      next-hop-address: 192.0.2.1
      metric: {100 + index}
      table-id: {1000 + index}
""",
        )


def route_rule_fixtures():
    for index in range(1, 151):
        yield (
            f"route-rule-{index:04d}.yaml",
            f"""---
version: 1
description: Route rule fixture {index:04d}
route-rules:
  config:
    - ip-from: 198.18.2.{index}/32
      priority: {200 + index}
      route-table: {2000 + index}
""",
        )


def wait_online_fixtures():
    conditions = (
        "[gateway]",
        "[gateway4]",
        "[gateway6]",
        "[gateway4, gateway6]",
    )
    for index in range(100):
        yield (
            f"wait-online-{index:04d}.yaml",
            f"""---
version: 1
description: Wait online fixture {index:04d}
wait-online:
  timeout-sec: {index}
  conditions: {conditions[index % len(conditions)]}
""",
        )


def dns_fixtures():
    for index in range(1, 101):
        yield (
            f"dns-{index:04d}.yaml",
            f"""---
version: 1
description: DNS fixture {index:04d}
dns-resolver:
  config:
    server:
      - 198.51.100.{index}
    search:
      - fixture-{index:04d}.example.org
    options:
      - ndots:{index % 16}
""",
        )


def wireguard_fixtures():
    for index in range(1, 101):
        port = 20000 + index
        yield (
            f"wireguard-{index:04d}.yaml",
            f"""---
version: 1
description: WireGuard fixture {index:04d}
interfaces:
  - name: wg{index}
    type: wireguard
    state: up
    wireguard:
      listen-port: {port}
      private-key: aGFuZCBvdmVyIHRoZSBrZXk=
      peers:
        - public-key: cGVlciBwdWJsaWMga2V5
          endpoint: 192.0.2.1:{port}
          persistent-keepalive: 25
          allowed-ips:
            - ip: 100.64.0.{index}
              prefix-length: 32
""",
        )


def all_fixtures():
    yield from ethernet_fixtures()
    yield from vlan_fixtures()
    yield from route_fixtures()
    yield from route_rule_fixtures()
    yield from wait_online_fixtures()
    yield from dns_fixtures()
    yield from wireguard_fixtures()


def main():
    FIXTURE_DIR.mkdir(parents=True, exist_ok=True)
    count = 0
    for filename, content in all_fixtures():
        (FIXTURE_DIR / filename).write_text(content, encoding="utf-8")
        count += 1
    print(f"Generated {count} schema fixtures in {FIXTURE_DIR}")


if __name__ == "__main__":
    main()
