<!-- vim-markdown-toc GFM -->

- [IPVLAN](#ipvlan)
    - [`base-iface`: Base interface](#base-iface-base-interface)
    - [`mode`: IPVLAN mode](#mode-ipvlan-mode)
    - [`private`: Private mode](#private-private-mode)
    - [`vepa`: VEPA mode](#vepa-vepa-mode)

<!-- vim-markdown-toc -->

# IPVLAN

Example YAML of an IPVLAN interface configuration:

```yaml
version: 1
interfaces:
- name: ipvlan0
  type: ipvlan
  state: up
  ipvlan:
    base-iface: eth1
    mode: l3
    private: false
    vepa: false
```

IPVLAN exposes multiple virtual interfaces sharing one lower interface. The
lower interface sends and receives all traffic, while each IPVLAN interface
uses its own IP configuration.

IPVLAN is supported by the daemon and by daemonless mode (`npt -n`).

## `base-iface`: Base interface

The lower interface used by the IPVLAN interface, e.g. `eth1`.

Mandatory when creating a new IPVLAN interface. When applying changes to an
existing IPVLAN, leaving this unset preserves the current base interface.

Changing `base-iface` deletes and recreates the IPVLAN interface because the
kernel does not support moving an existing IPVLAN to another lower interface.

## `mode`: IPVLAN mode

The IPVLAN operation mode:

- `l2`: Layer 2 mode.
- `l3`: Layer 3 mode (default).
- `l3s`: Layer 3 mode with source-address filtering.

Defaults to `l3` when omitted during creation.

## `private`: Private mode

When set to `true`, the IPVLAN interface does not receive traffic from other
IPVLAN interfaces using the same lower interface. Defaults to `false`.

## `vepa`: VEPA mode

When set to `true`, traffic between IPVLAN interfaces using the same lower
interface is sent through the VEPA-capable switch. Defaults to `false`.

`private` and `vepa` cannot both be enabled. Setting one to `true` implicitly
disables the other.
