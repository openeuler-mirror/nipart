<!-- vim-markdown-toc GFM -->

* [OpenvSwitch Bridge](#openvswitch-bridge)
    * [`bridge`](#bridge)
        * [`options`](#options)
        * [`port`](#port)
    * [`ovs-db`](#ovs-db)
    * [OVS interfaces](#ovs-interfaces)
        * [`patch`](#patch)
        * [`dpdk`](#dpdk)
* [Applying configuration](#applying-configuration)

<!-- vim-markdown-toc -->

# OpenvSwitch Bridge

nipart follows the nmstate OVS YAML schema. Example:

```yaml
version: 1
interfaces:
- name: br0
  type: ovs-bridge
  state: up
  bridge:
    options:
      stp: true
      rstp: false
      mcast-snooping-enable: false
      fail-mode: secure
    port:
    - name: eth1
      vlan:
        mode: access
        tag: 2
    - name: ovs0
      ovs-db:
        other_config:
          stp-path-cost: "2"
    - name: bond1
      link-aggregation:
        mode: balance-slb
        port:
        - name: eth2
        - name: eth3
- name: ovs0
  type: ovs-interface
  state: up
ovs-db:
  other_config:
    dpdk-init: "true"
```

OVS bridge consists of the `ovs-bridge` interface itself plus an
`ovs-interface` for the bridge internal interface and for each port.

With the netdev datapath, OVS internal interfaces are exposed to the kernel
as TAP (`tun`) devices. nipart still reports them as `ovs-interface` so the
kernel device type does not leak into the state.

## `bridge`

### `options`

* `stp`: STP enabled state, accepts a boolean or `{enabled: true}`.
* `rstp`: RSTP enabled state.
* `mcast-snooping-enable`: Multicast snooping enabled state.
* `fail-mode`: OVS bridge fail mode.
* `datapath`: Set to `netdev` for DPDK.

`allow-extra-ports` and `allow-extra-patch-ports` control verification of
unmanaged extra ports.

### `port`

Each port entry supports:

* `name`: Port name.
* `vlan`: OVS port VLAN configuration (`mode`, `tag`, `trunk-tags`,
  `enable-native`).
* `ovs-db`: OVS `Port` table settings.
* `link-aggregation`: OVS bond with `mode` (`active-backup`, `balance-slb`,
  `balance-tcp`, `lacp`), `port` list, `bond-updelay`, `bond-downdelay` and
  `ovs-db`.

## `ovs-db`

Interface, port, bridge and global OVS database settings share the same
`external_ids` and `other_config` maps. Omitting a key preserves its current
value, while setting a key to `null` removes it.

## OVS interfaces

### `patch`

```yaml
- name: patch0
  type: ovs-interface
  state: up
  patch:
    peer: patch1
```

### `dpdk`

```yaml
- name: ovs0
  type: ovs-interface
  state: up
  dpdk:
    devargs: "0000:00:00.1"
    rx-queue: 10
    n-rxq-desc: 512
    n-txq-desc: 512
    lsc-interrupt: false
```

## Applying configuration

OVS bridge, port, bond, VLAN, patch/DPDK interface and OVSDB settings are
applied as a single OVSDB JSON-RPC transaction, so either the whole desired
state is committed or none of it is. Like NetworkManager, removed bridges,
ports and interfaces are detached from their parent sets and garbage-collected
by OVSDB. Ports are reconciled to the desired list when `bridge.port` is
defined; omitting `bridge.port` leaves the current ports untouched. Kernel
settings of system ports (for example an ethernet or Linux bond used as an OVS
port) are applied by the plugin owning that interface type.
