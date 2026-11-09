// SPDX-License-Identifier: Apache-2.0

use crate::{
    BaseInterface, ErrorKind, Interface, InterfaceState, InterfaceType,
    IpVlanConfig, IpVlanInterface, IpVlanMode, NipartInterface,
};

fn ipvlan_iface(
    name: &str,
    base_iface: Option<&str>,
    mode: Option<IpVlanMode>,
    private: Option<bool>,
    vepa: Option<bool>,
) -> IpVlanInterface {
    IpVlanInterface {
        base: BaseInterface {
            name: name.to_string(),
            iface_type: InterfaceType::IpVlan,
            state: InterfaceState::Up,
            ..Default::default()
        },
        ipvlan: Some(IpVlanConfig {
            base_iface: base_iface.map(str::to_string),
            mode,
            private,
            vepa,
        }),
    }
}

fn sanitize_ipvlan(
    iface: &IpVlanInterface,
    current: Option<&IpVlanInterface>,
) -> Result<IpVlanInterface, crate::NipartError> {
    let mut for_save = iface.clone();
    let mut for_apply = iface.clone();
    let mut for_verify = iface.clone();
    let mut merged = iface.clone();
    iface.sanitize(
        current,
        &mut for_save,
        &mut for_apply,
        &mut for_verify,
        &mut merged,
    )?;
    Ok(for_apply)
}

#[test]
fn test_deserialize_ipvlan_interface() {
    let iface: Interface = rmsd_yaml::from_str(
        r#"---
name: ipvlan0
type: ipvlan
state: up
ipvlan:
  base-iface: eth1
  mode: l2
  private: "true"
  vepa: false
"#,
    )
    .unwrap();

    let Interface::IpVlan(ipvlan_iface) = iface else {
        panic!("expected ipvlan interface");
    };
    assert_eq!(ipvlan_iface.base.iface_type, InterfaceType::IpVlan);
    let config = ipvlan_iface.ipvlan.unwrap();
    assert_eq!(config.base_iface.as_deref(), Some("eth1"));
    assert_eq!(config.mode, Some(IpVlanMode::L2));
    assert_eq!(config.private, Some(true));
    assert_eq!(config.vepa, Some(false));
}

#[test]
fn test_ipvlan_mode_default() {
    assert_eq!(IpVlanMode::default(), IpVlanMode::L3);
}

#[test]
fn test_ipvlan_parent() {
    let iface = ipvlan_iface("ipvlan0", Some("eth1"), None, None, None);
    assert_eq!(iface.parent(), Some("eth1"));
    assert!(
        ipvlan_iface("ipvlan0", None, None, None, None)
            .parent()
            .is_none()
    );
}

#[test]
fn test_ipvlan_rejects_private_and_vepa() {
    let iface = ipvlan_iface(
        "ipvlan0",
        Some("eth1"),
        Some(IpVlanMode::L2),
        Some(true),
        Some(true),
    );
    let error = sanitize_ipvlan(&iface, None)
        .expect_err("private and vepa together must be rejected");
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
}

#[test]
fn test_ipvlan_requires_base_iface_on_create() {
    let iface = ipvlan_iface("ipvlan0", None, Some(IpVlanMode::L2), None, None);
    let error = sanitize_ipvlan(&iface, None)
        .expect_err("base-iface must be required on create");
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);

    let iface = IpVlanInterface {
        base: BaseInterface {
            name: "ipvlan0".to_string(),
            iface_type: InterfaceType::IpVlan,
            state: InterfaceState::Up,
            ..Default::default()
        },
        ipvlan: None,
    };
    let error = sanitize_ipvlan(&iface, None)
        .expect_err("ipvlan config must be required on create");
    assert_eq!(error.kind(), ErrorKind::InvalidArgument);
}

#[test]
fn test_ipvlan_sanitize_fills_current_config() {
    let current = ipvlan_iface(
        "ipvlan0",
        Some("eth1"),
        Some(IpVlanMode::L2),
        Some(false),
        Some(true),
    );
    let desired = ipvlan_iface("ipvlan0", None, None, Some(true), None);
    let for_apply = sanitize_ipvlan(&desired, Some(&current)).unwrap();
    let config = for_apply.ipvlan.unwrap();
    assert_eq!(config.base_iface.as_deref(), Some("eth1"));
    assert_eq!(config.mode, Some(IpVlanMode::L2));
    assert_eq!(config.private, Some(true));
    assert_eq!(config.vepa, Some(false));
}

#[test]
fn test_ipvlan_need_delete_before_change() {
    let current =
        ipvlan_iface("ipvlan0", Some("eth1"), Some(IpVlanMode::L2), None, None);
    let same =
        ipvlan_iface("ipvlan0", Some("eth1"), Some(IpVlanMode::L3), None, None);
    let changed =
        ipvlan_iface("ipvlan0", Some("eth2"), Some(IpVlanMode::L2), None, None);
    assert!(!same.need_delete_before_change(&current));
    assert!(changed.need_delete_before_change(&current));
}
