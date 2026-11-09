# SPDX-License-Identifier: Apache-2.0

import pathlib
import time

import pytest

import nipart
from nipart import NipartClient, NipartQueryOption

from .testlib.cmdlib import exec_cmd
from .testlib.statelib import load_yaml, state_match

project_dir = pathlib.Path(__file__).parent.parent.resolve()
OVS_PLUGIN_BIN = f"{project_dir}/target/debug/nipart-plugin-ovs"
OVS_DB_SOCK = "/run/openvswitch/db.sock"

TEST_OVS_BR = "br0"
TEST_APPLY_BR = "br1"
TEST_APPLY_PORT = "ovs1"
RETRY_TIMEOUT = 30


def _get_ifaces_by_name(name):
    client = NipartClient()
    state = client.query_network_state(NipartQueryOption.running())
    return [i for i in state["interfaces"] if i["name"] == name]


def _wait_for_ovs_bridge(br_name, timeout):
    for _ in range(timeout):
        ifaces = _get_ifaces_by_name(br_name)
        types = {i.get("type") for i in ifaces}
        if "ovs-bridge" in types and "ovs-interface" in types:
            return True
        time.sleep(1)
    return False


def _wait_for_ovs_bridge_gone(br_name, timeout):
    for _ in range(timeout):
        ifaces = _get_ifaces_by_name(br_name)
        if not ifaces:
            return True
        time.sleep(1)
    return False


@pytest.fixture
def ovs_bridge():
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_OVS_BR}
            type: ovs-bridge
            state: up
            bridge:
              port:
                - name: {TEST_OVS_BR}
          - name: {TEST_OVS_BR}
            type: ovs-interface
            state: up
            controller: {TEST_OVS_BR}
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_OVS_BR}
            type: ovs-bridge
            state: absent
          - name: {TEST_OVS_BR}
            type: ovs-interface
            state: absent
        """)
    nipart.apply(desired_state)
    yield
    nipart.apply(absent_state)


def test_ovs_bridge_query(ovs_bridge):
    assert _wait_for_ovs_bridge(
        TEST_OVS_BR, RETRY_TIMEOUT
    ), f"Timed out waiting for {TEST_OVS_BR} to appear in nipart query"

    br_ifaces = _get_ifaces_by_name(TEST_OVS_BR)
    assert len(br_ifaces) == 2, (
        f"Expected two entries for {TEST_OVS_BR} "
        f"(ovs-bridge + ovs-interface), got {len(br_ifaces)}"
    )

    br_map = {}
    for i in br_ifaces:
        br_map[i["type"]] = i

    # Verify ovs-bridge entry
    assert (
        "ovs-bridge" in br_map
    ), f"Missing ovs-bridge entry for {TEST_OVS_BR}"
    br_entry = br_map["ovs-bridge"]
    assert state_match(
        {"name": TEST_OVS_BR, "type": "ovs-bridge", "state": "up"},
        br_entry,
    ), f"ovs-bridge entry mismatch: {br_entry}"
    # Ports list should include br0 itself as an internal port
    assert (
        br_entry.get("bridge", {}).get("port") is not None
    ), f"ovs-bridge {TEST_OVS_BR} missing ports in bridge config"
    assert any(
        p.get("name") == TEST_OVS_BR for p in br_entry["bridge"]["port"]
    ), f"ovs-bridge {TEST_OVS_BR} ports list missing {TEST_OVS_BR}"
    options = br_entry["bridge"].get("options", {})
    assert (
        options.get("stp", {}).get("enabled") is False
    ), f"ovs-bridge {TEST_OVS_BR} has unexpected STP options: {options}"
    assert (
        "fail-mode" in options
    ), f"ovs-bridge {TEST_OVS_BR} missing fail-mode in options: {options}"

    # Verify ovs-interface entry
    assert (
        "ovs-interface" in br_map
    ), f"Missing ovs-interface entry for {TEST_OVS_BR}"
    iface_entry = br_map["ovs-interface"]
    assert state_match(
        {
            "name": TEST_OVS_BR,
            "type": "ovs-interface",
            "controller": TEST_OVS_BR,
            "controller-type": "ovs-bridge",
        },
        iface_entry,
    ), f"ovs-interface entry mismatch: {iface_entry}"


def test_ovs_bridge_options_query(ovs_bridge):
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_OVS_BR}
                type: ovs-bridge
                state: up
                bridge:
                  options:
                    stp: true
                    rstp: false
                    mcast-snooping-enable: false
                    fail-mode: secure
            """))
    br_ifaces = [
        i
        for i in _get_ifaces_by_name(TEST_OVS_BR)
        if i.get("type") == "ovs-bridge"
    ]
    assert br_ifaces
    options = br_ifaces[0].get("bridge", {}).get("options", {})
    assert (
        options.get("stp", {}).get("enabled") is True
    ), f"ovs-bridge {TEST_OVS_BR} STP option not applied: {options}"
    assert options.get("rstp") is False
    assert options.get("mcast-snooping-enable") is False
    assert options.get("fail-mode") == "secure"


def test_ovs_bridge_apply_and_remove():
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_APPLY_BR}
            type: ovs-bridge
            state: up
            bridge:
              options:
                stp: true
                fail-mode: secure
              port:
                - name: {TEST_APPLY_BR}
                - name: {TEST_APPLY_PORT}
                  vlan:
                    mode: access
                    tag: 10
          - name: {TEST_APPLY_PORT}
            type: ovs-interface
            state: up
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_APPLY_BR}
            type: ovs-bridge
            state: absent
          - name: {TEST_APPLY_PORT}
            type: ovs-interface
            state: absent
        """)
    try:
        nipart.apply(desired_state)
        assert _wait_for_ovs_bridge(
            TEST_APPLY_BR, RETRY_TIMEOUT
        ), f"Timed out waiting for {TEST_APPLY_BR} to be applied"
        br_ifaces = [
            i
            for i in _get_ifaces_by_name(TEST_APPLY_BR)
            if i.get("type") == "ovs-bridge"
        ]
        assert br_ifaces
        bridge = br_ifaces[0]["bridge"]
        options = bridge["options"]
        assert options.get("stp", {}).get("enabled") is True
        assert options.get("fail-mode") == "secure"
        ports = {p["name"]: p for p in bridge["port"]}
        assert TEST_APPLY_PORT in ports
        vlan = ports[TEST_APPLY_PORT]["vlan"]
        assert vlan.get("mode") == "access"
        assert vlan.get("tag") == 10
    finally:
        nipart.apply(absent_state)
    assert _wait_for_ovs_bridge_gone(
        TEST_APPLY_BR, RETRY_TIMEOUT
    ), f"Timed out waiting for {TEST_APPLY_BR} to be removed"


def test_ovs_bond_apply():
    br = "br4"
    bond = "bond0"
    port_a = "ovs2"
    port_b = "ovs3"
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {br}
            type: ovs-bridge
            state: up
            bridge:
              port:
                - name: {br}
                - name: {bond}
                  link-aggregation:
                    mode: balance-slb
                    bond-updelay: 100
                    port:
                      - name: {port_a}
                      - name: {port_b}
          - name: {port_a}
            type: ovs-interface
            state: up
            controller: {br}
          - name: {port_b}
            type: ovs-interface
            state: up
            controller: {br}
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {br}
            type: ovs-bridge
            state: absent
          - name: {port_a}
            type: ovs-interface
            state: absent
          - name: {port_b}
            type: ovs-interface
            state: absent
        """)
    try:
        nipart.apply(desired_state)
        br_ifaces = [
            i for i in _get_ifaces_by_name(br) if i.get("type") == "ovs-bridge"
        ]
        assert br_ifaces
        ports = {p["name"]: p for p in br_ifaces[0]["bridge"]["port"]}
        assert bond in ports
        bond_conf = ports[bond]["link-aggregation"]
        assert bond_conf["mode"] == "balance-slb"
        assert bond_conf["bond-updelay"] == 100
        bond_ports = {p["name"] for p in bond_conf["port"]}
        assert bond_ports == {port_a, port_b}
    finally:
        nipart.apply(absent_state)


def test_ovs_patch_port_apply():
    br_a = "br2"
    br_b = "br3"
    patch_a = "patch0"
    patch_b = "patch1"
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {patch_a}
            type: ovs-interface
            state: up
            controller: {br_a}
            patch:
              peer: {patch_b}
          - name: {br_a}
            type: ovs-bridge
            state: up
            bridge:
              port:
                - name: {br_a}
                - name: {patch_a}
          - name: {patch_b}
            type: ovs-interface
            state: up
            controller: {br_b}
            patch:
              peer: {patch_a}
          - name: {br_b}
            type: ovs-bridge
            state: up
            bridge:
              port:
                - name: {br_b}
                - name: {patch_b}
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {br_a}
            type: ovs-bridge
            state: absent
          - name: {br_b}
            type: ovs-bridge
            state: absent
          - name: {patch_a}
            type: ovs-interface
            state: absent
          - name: {patch_b}
            type: ovs-interface
            state: absent
        """)
    try:
        nipart.apply(desired_state)
        patch_ifaces = _get_ifaces_by_name(patch_a)
        assert patch_ifaces, f"{patch_a} not found after apply"
        patch_iface = patch_ifaces[0]
        assert patch_iface["type"] == "ovs-interface"
        assert patch_iface["patch"]["peer"] == patch_b
        br_ifaces = [
            i
            for i in _get_ifaces_by_name(br_a)
            if i.get("type") == "ovs-bridge"
        ]
        assert br_ifaces
        ports = {p["name"] for p in br_ifaces[0]["bridge"]["port"]}
        assert patch_a in ports
    finally:
        nipart.apply(absent_state)


def _hugepages_available():
    try:
        with open("/proc/meminfo") as fd:
            for line in fd:
                if line.startswith("HugePages_Total:"):
                    return int(line.split()[1]) > 0
    except OSError:
        pass
    return False


@pytest.mark.skipif(
    not _hugepages_available(), reason="Hugepages are not available"
)
def test_ovs_dpdk_apply():
    br = "br-dpdk"
    dpdk_port = "dpdk0"
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {br}
            type: ovs-bridge
            state: up
            bridge:
              options:
                datapath: netdev
              port:
                - name: {br}
                - name: {dpdk_port}
          - name: {br}
            type: ovs-interface
            state: up
            controller: {br}
          - name: {dpdk_port}
            type: ovs-interface
            state: up
            controller: {br}
            dpdk:
              devargs: eth_null0
              rx-queue: 1
        ovs-db:
          other_config:
            dpdk-init: "true"
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {br}
            type: ovs-bridge
            state: absent
        """)
    try:
        try:
            nipart.apply(desired_state)
        except nipart.NipartError as err:
            pytest.skip(f"DPDK is not usable: {err}")
        dpdk_ifaces = _get_ifaces_by_name(dpdk_port)
        assert dpdk_ifaces, f"{dpdk_port} not found after apply"
        dpdk_iface = dpdk_ifaces[0]
        assert dpdk_iface["type"] == "ovs-interface"
        assert dpdk_iface["dpdk"]["devargs"] == "eth_null0"
        assert dpdk_iface["dpdk"]["rx-queue"] == 1
        br_ifaces = [
            i for i in _get_ifaces_by_name(br) if i.get("type") == "ovs-bridge"
        ]
        assert br_ifaces
        assert br_ifaces[0]["bridge"]["options"]["datapath"] == "netdev"
    finally:
        nipart.apply(absent_state)


def test_ovs_global_ovsdb_apply():
    test_key = "nipart-test-key"
    state = NipartClient().query_network_state(NipartQueryOption.running())
    assert test_key not in state.get("ovs-db", {}).get(
        "other_config", {}
    ), f"Unexpected pre-existing OVSDB key {test_key}"
    try:
        nipart.apply(load_yaml(f"""---
                ovs-db:
                  other_config:
                    {test_key}: "1"
                """))
        state = NipartClient().query_network_state(NipartQueryOption.running())
        assert (
            state["ovs-db"]["other_config"][test_key] == "1"
        ), f"OVSDB key {test_key} not applied: {state.get('ovs-db')}"
    finally:
        nipart.apply(load_yaml(f"""---
                ovs-db:
                  other_config:
                    {test_key}: null
                """))
    state = NipartClient().query_network_state(NipartQueryOption.running())
    assert test_key not in state.get("ovs-db", {}).get(
        "other_config", {}
    ), f"OVSDB key {test_key} not removed"


def test_ovs_bridge_create_and_remove():
    desired_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_OVS_BR}
            type: ovs-bridge
            state: up
            bridge:
              port:
                - name: {TEST_OVS_BR}
          - name: {TEST_OVS_BR}
            type: ovs-interface
            state: up
            controller: {TEST_OVS_BR}
        """)
    absent_state = load_yaml(f"""---
        interfaces:
          - name: {TEST_OVS_BR}
            type: ovs-bridge
            state: absent
          - name: {TEST_OVS_BR}
            type: ovs-interface
            state: absent
        """)
    nipart.apply(desired_state)
    assert _wait_for_ovs_bridge(
        TEST_OVS_BR, RETRY_TIMEOUT
    ), f"Timed out waiting for {TEST_OVS_BR} after creation"
    br_ifaces = _get_ifaces_by_name(TEST_OVS_BR)
    assert len(br_ifaces) == 2

    nipart.apply(absent_state)
    assert _wait_for_ovs_bridge_gone(
        TEST_OVS_BR, RETRY_TIMEOUT
    ), f"Timed out waiting for {TEST_OVS_BR} to be removed"


@pytest.fixture
def no_nipart_ovs_plugin():
    exec_cmd(["mount", "-o", "bind", "/dev/null", OVS_PLUGIN_BIN])
    yield
    exec_cmd(["umount", OVS_PLUGIN_BIN], check=False)


@pytest.fixture
def no_ovs_db_socket():
    exec_cmd(["mount", "-o", "bind", "/dev/null", OVS_DB_SOCK])
    yield
    exec_cmd(["umount", OVS_DB_SOCK], check=False)


def test_ovs_apply_dependency_error_plugin_not_found(
    no_nipart_ovs_plugin, restart_daemon
):
    desired_state = load_yaml("""---
        interfaces:
          - name: test-br
            type: ovs-bridge
            state: up
    """)
    with pytest.raises(nipart.NipartError) as err:
        nipart.apply(desired_state)
    assert (
        err.value.kind == "dependency-error"
    ), f"Expected dependency-error, got {err.value.kind}: {err.value.msg}"


def test_ovs_apply_dependency_error_daemon_not_running(no_ovs_db_socket):
    desired_state = load_yaml("""---
        interfaces:
          - name: test-br
            type: ovs-bridge
            state: up
    """)
    with pytest.raises(nipart.NipartError) as err:
        nipart.apply(desired_state)
    assert (
        err.value.kind == "dependency-error"
    ), f"Expected dependency-error, got {err.value.kind}: {err.value.msg}"
