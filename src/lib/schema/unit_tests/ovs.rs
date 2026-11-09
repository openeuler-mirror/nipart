// SPDX-License-Identifier: Apache-2.0

use crate::{
    BridgeVlanMode, Interface, InterfaceType, NetworkState, OvsBridgeBondMode,
    OvsDbIfaceConfig,
};

const OVS_STATE_YAML: &str = r#"---
interfaces:
  - name: eth1
    type: ethernet
  - name: ovs0
    type: ovs-interface
    state: up
    ipv4:
      enabled: true
      address:
        - ip: 192.0.2.1
          prefix-length: 24
  - name: patch0
    type: ovs-interface
    state: up
    patch:
      peer: patch1
    ovs-db:
      other_config:
        stp-path-cost: 3
        stp-path-priority: null
  - name: ovs-br0
    type: ovs-bridge
    state: up
    bridge:
      allow-extra-ports: true
      options:
        stp: true
        rstp: false
        mcast-snooping-enable: false
        fail-mode: secure
        datapath: netdev
      port:
        - name: eth1
          vlan:
            mode: access
            tag: 2
          ovs-db:
            other_config:
              stp-path-cost: "2"
        - name: ovs0
        - name: patch0
        - name: ovs-bond1
          link-aggregation:
            mode: balance-slb
            bond-updelay: 100
            bond-downdelay: 200
            port:
              - name: eth2
              - name: eth3
ovs-db:
  other_config:
    dpdk-init: "true"
  external_ids:
    owner: nipart
"#;

#[test]
fn test_ovs_state_deserialize() {
    let state = NetworkState::new_from_yaml(OVS_STATE_YAML).unwrap();

    let iface = state
        .ifaces
        .user_ifaces
        .get(&("ovs-br0".to_string(), InterfaceType::OvsBridge))
        .unwrap();
    let br = match iface {
        Interface::OvsBridge(br) => br,
        _ => panic!("Expecting OVS bridge"),
    };
    let br_conf = br.bridge.as_ref().unwrap();
    assert_eq!(br_conf.allow_extra_ports, Some(true));
    let options = br_conf.options.as_ref().unwrap();
    assert_eq!(
        options.stp.as_ref().and_then(|s| s.enabled),
        Some(true)
    );
    assert_eq!(options.rstp, Some(false));
    assert_eq!(options.mcast_snooping_enable, Some(false));
    assert_eq!(options.fail_mode.as_deref(), Some("secure"));
    assert_eq!(options.datapath.as_deref(), Some("netdev"));

    let ports = br_conf.ports.as_ref().unwrap();
    assert_eq!(ports.len(), 4);
    let eth1 = ports.iter().find(|p| p.name == "eth1").unwrap();
    let vlan = eth1.vlan.as_ref().unwrap();
    assert_eq!(vlan.mode, Some(BridgeVlanMode::Access));
    assert_eq!(vlan.tag, Some(2));
    let eth1_db = eth1.ovsdb.as_ref().unwrap();
    assert_eq!(
        eth1_db
            .other_config
            .as_ref()
            .unwrap()
            .get("stp-path-cost")
            .cloned()
            .flatten()
            .as_deref(),
        Some("2")
    );

    let bond = ports
        .iter()
        .find(|p| p.name == "ovs-bond1")
        .unwrap()
        .bond
        .as_ref()
        .unwrap();
    assert_eq!(bond.mode, Some(OvsBridgeBondMode::BalanceSlb));
    assert_eq!(bond.bond_updelay, Some(100));
    assert_eq!(bond.bond_downdelay, Some(200));
    assert_eq!(bond.ports(), vec!["eth2", "eth3"]);
}

#[test]
fn test_ovs_interface_patch_and_db() {
    let state = NetworkState::new_from_yaml(OVS_STATE_YAML).unwrap();
    let iface = state
        .ifaces
        .kernel_ifaces
        .get("patch0")
        .expect("patch0 should be a kernel/user interface");
    let ovs_iface = match iface {
        Interface::OvsInterface(ovs_iface) => ovs_iface,
        _ => panic!("Expecting OVS interface"),
    };
    assert_eq!(
        ovs_iface.patch.as_ref().map(|p| p.peer.as_str()),
        Some("patch1")
    );
    let db = ovs_iface.base.ovsdb.as_ref().unwrap();
    let other_config = db.other_config.as_ref().unwrap();
    assert_eq!(
        other_config.get("stp-path-cost").and_then(|v| v.as_deref()),
        Some("3")
    );
    assert_eq!(other_config.get("stp-path-priority"), Some(&None));
}

#[test]
fn test_ovs_global_db() {
    let state = NetworkState::new_from_yaml(OVS_STATE_YAML).unwrap();
    let ovsdb = state.ovsdb.as_ref().unwrap();
    assert_eq!(
        ovsdb
            .other_config
            .as_ref()
            .unwrap()
            .get("dpdk-init")
            .cloned()
            .flatten()
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        ovsdb
            .external_ids
            .as_ref()
            .unwrap()
            .get("owner")
            .cloned()
            .flatten()
            .as_deref(),
        Some("nipart")
    );
}

#[test]
fn test_ovs_state_yaml_round_trip() {
    let state = NetworkState::new_from_yaml(OVS_STATE_YAML).unwrap();
    let serialized = rmsd_yaml::to_string(&state).unwrap();
    let reparsed = NetworkState::new_from_yaml(&serialized).unwrap();
    assert_eq!(state, reparsed);
}

#[test]
fn test_ovs_db_value_conversion() {
    let conf: OvsDbIfaceConfig = rmsd_yaml::from_str(
        r#"---
external_ids:
  int: 12
  bool: true
  str: hello
  remove: null
other_config: {}
"#,
    )
    .unwrap();
    let external_ids = conf.external_ids.unwrap();
    assert_eq!(external_ids.get("int"), Some(&Some("12".into())));
    assert_eq!(external_ids.get("bool"), Some(&Some("true".into())));
    assert_eq!(external_ids.get("str"), Some(&Some("hello".into())));
    assert_eq!(external_ids.get("remove"), Some(&None));
    assert_eq!(conf.other_config, Some(Default::default()));
}

#[test]
fn test_ovs_db_rejects_unknown_section() {
    let result: Result<OvsDbIfaceConfig, _> =
        rmsd_yaml::from_str("unknown: 1\n");
    assert!(result.is_err());
}

#[test]
fn test_ovs_bridge_ports_alias() {
    let state = NetworkState::new_from_yaml(
        r#"---
interfaces:
  - name: ovs-br0
    type: ovs-bridge
    bridge:
      ports:
        - name: eth1
"#,
    )
    .unwrap();
    let serialized = rmsd_yaml::to_string(&state).unwrap();
    assert!(serialized.contains("port:"));
    assert!(!serialized.contains("ports:"));
}
