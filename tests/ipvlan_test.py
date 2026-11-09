# SPDX-License-Identifier: Apache-2.0

import pytest

import nipart

from .testlib.statelib import load_yaml
from .testlib.statelib import show_only

TEST_BASE_NIC = "npt-ipvl-base0"
TEST_BASE_NIC2 = "npt-ipvl-base1"
TEST_IPVLAN_NIC = "npt-ipvl0"


@pytest.fixture
def ipvlan_over_dummy():
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_BASE_NIC}
                type: dummy
                state: up
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: up
                ipvlan:
                  base-iface: {TEST_BASE_NIC}
                  mode: l3
            """))
    yield
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: absent
              - name: {TEST_BASE_NIC}
                type: dummy
                state: absent
            """))


def test_create_and_remove_ipvlan(ipvlan_over_dummy):
    iface = show_only(TEST_IPVLAN_NIC)
    assert iface["type"] == "ipvlan"
    assert iface["ipvlan"]["base-iface"] == TEST_BASE_NIC
    assert iface["ipvlan"]["mode"] == "l3"
    assert iface["ipvlan"]["private"] is False
    assert iface["ipvlan"]["vepa"] is False


@pytest.mark.parametrize("mode", ["l2", "l3", "l3s"])
def test_create_ipvlan_modes(mode):
    try:
        nipart.apply(load_yaml(f"""---
                interfaces:
                  - name: {TEST_BASE_NIC}
                    type: dummy
                    state: up
                  - name: {TEST_IPVLAN_NIC}
                    type: ipvlan
                    state: up
                    ipvlan:
                      base-iface: {TEST_BASE_NIC}
                      mode: {mode}
                """))
        iface = show_only(TEST_IPVLAN_NIC)
        assert iface["ipvlan"]["mode"] == mode
    finally:
        nipart.apply(load_yaml(f"""---
                interfaces:
                  - name: {TEST_IPVLAN_NIC}
                    type: ipvlan
                    state: absent
                  - name: {TEST_BASE_NIC}
                    type: dummy
                    state: absent
                """))


def test_set_ipvlan_private(ipvlan_over_dummy):
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: up
                ipvlan:
                  private: true
            """))
    iface = show_only(TEST_IPVLAN_NIC)
    assert iface["ipvlan"]["private"] is True
    assert iface["ipvlan"]["vepa"] is False

    # Changing the mode must not clear the private flag.
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: up
                ipvlan:
                  mode: l2
            """))
    iface = show_only(TEST_IPVLAN_NIC)
    assert iface["ipvlan"]["mode"] == "l2"
    assert iface["ipvlan"]["private"] is True
    assert iface["ipvlan"]["vepa"] is False


def test_set_ipvlan_vepa(ipvlan_over_dummy):
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: up
                ipvlan:
                  vepa: true
            """))
    iface = show_only(TEST_IPVLAN_NIC)
    assert iface["ipvlan"]["vepa"] is True
    assert iface["ipvlan"]["private"] is False


def test_change_ipvlan_mode(ipvlan_over_dummy):
    for mode in ["l2", "l3s", "l3"]:
        nipart.apply(load_yaml(f"""---
                interfaces:
                  - name: {TEST_IPVLAN_NIC}
                    type: ipvlan
                    state: up
                    ipvlan:
                      mode: {mode}
                """))
        iface = show_only(TEST_IPVLAN_NIC)
        assert iface["ipvlan"]["mode"] == mode
        assert iface["ipvlan"]["base-iface"] == TEST_BASE_NIC


def test_change_ipvlan_base(ipvlan_over_dummy):
    nipart.apply(load_yaml(f"""---
            interfaces:
              - name: {TEST_IPVLAN_NIC}
                type: ipvlan
                state: up
                ipvlan:
                  mode: l2
                  private: true
              - name: {TEST_BASE_NIC2}
                type: dummy
                state: up
            """))
    try:
        nipart.apply(load_yaml(f"""---
                interfaces:
                  - name: {TEST_IPVLAN_NIC}
                    type: ipvlan
                    state: up
                    ipvlan:
                      base-iface: {TEST_BASE_NIC2}
                """))
        iface = show_only(TEST_IPVLAN_NIC)
        assert iface["ipvlan"]["base-iface"] == TEST_BASE_NIC2
        # Recreating the interface must keep the mode and flags.
        assert iface["ipvlan"]["mode"] == "l2"
        assert iface["ipvlan"]["private"] is True
        assert iface["ipvlan"]["vepa"] is False
    finally:
        nipart.apply(load_yaml(f"""---
                interfaces:
                  - name: {TEST_BASE_NIC2}
                    type: dummy
                    state: absent
                """))
