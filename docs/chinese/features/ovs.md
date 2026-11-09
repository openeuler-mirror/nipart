<!-- vim-markdown-toc GFM -->

* [OpenvSwitch 网桥](#openvswitch-网桥)
    * [`bridge`](#bridge)
        * [`options`](#options)
        * [`port`](#port)
    * [`ovs-db`](#ovs-db)
    * [OVS 接口](#ovs-接口)
        * [`patch`](#patch)
        * [`dpdk`](#dpdk)
* [应用配置](#应用配置)

<!-- vim-markdown-toc -->

# OpenvSwitch 网桥

nipart 采用与 nmstate 一致的 OVS YAML 模式。示例：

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

OVS 网桥由 `ovs-bridge` 接口本身、网桥内部接口的 `ovs-interface`，以及
每个端口的 `ovs-interface` 组成。

使用 netdev 数据路径时，OVS 内部接口在内核中呈现为 TAP（`tun`）设备。
nipart 仍将其上报为 `ovs-interface`，避免内核设备类型泄漏到状态中。

## `bridge`

### `options`

* `stp`：STP 启用状态，支持布尔值或 `{enabled: true}`。
* `rstp`：RSTP 启用状态。
* `mcast-snooping-enable`：组播侦听启用状态。
* `fail-mode`：OVS 网桥 fail mode。
* `datapath`：DPDK 场景设置为 `netdev`。

`allow-extra-ports` 与 `allow-extra-patch-ports` 控制校验时是否允许额外端口。

### `port`

每个端口条目支持：

* `name`：端口名称。
* `vlan`：OVS 端口 VLAN 配置（`mode`、`tag`、`trunk-tags`、
  `enable-native`）。
* `ovs-db`：OVS `Port` 表设置。
* `link-aggregation`：OVS bond，支持 `mode`（`active-backup`、
  `balance-slb`、`balance-tcp`、`lacp`）、`port` 列表、
  `bond-updelay`、`bond-downdelay` 与 `ovs-db`。

## `ovs-db`

接口、端口、网桥及全局 OVS 数据库设置均使用 `external_ids` 与
`other_config` 映射。省略的键保留当前值，设置为 `null` 则删除该键。

## OVS 接口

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

## 应用配置

OVS 网桥、端口、bond、VLAN、patch/DPDK 接口及 OVSDB 设置通过单个 OVSDB
JSON-RPC 事务应用，因此期望状态要么全部提交，要么完全不生效。与
NetworkManager 类似，删除网桥、端口或接口时只将其从父级集合中移除，再由
OVSDB 垃圾回收清理。定义 `bridge.port` 时端口会与期望列表对齐；省略
`bridge.port` 则保持当前端口不变。系统端口（例如作为 OVS 端口的 ethernet
或 Linux bond）的内核设置由拥有该接口类型的插件应用。
