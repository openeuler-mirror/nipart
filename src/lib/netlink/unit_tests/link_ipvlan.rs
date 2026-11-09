// SPDX-License-Identifier: Apache-2.0

use rtnetlink::packet_route::link::{
    InfoData, InfoIpVlan, InfoKind, IpVlanFlags, IpVlanMode as NlIpVlanMode,
    LinkAttribute, LinkFlags, LinkLayerType, LinkMessage,
};

use super::fixtures::{link_info_attribute, link_message};
use crate::{
    Interface, InterfaceType, IpVlanInterface, IpVlanMode, NipartInterface,
    netlink::link::LinkState,
};

fn parse_ipvlan_interface(messages: &[LinkMessage]) -> IpVlanInterface {
    let mut interfaces = LinkState::from_messages(messages).into_interfaces();
    let interface = interfaces
        .drain(..)
        .find(|interface| interface.name() == "ipvlan0")
        .expect("IPVLAN interface not found");
    assert_eq!(interface.iface_type(), &InterfaceType::IpVlan);
    if let Interface::IpVlan(ipvlan) = interface {
        *ipvlan
    } else {
        panic!("Not an IPVLAN interface");
    }
}

fn eth0() -> LinkMessage {
    link_message(2, "eth0", LinkLayerType::Ether, LinkFlags::Up)
}

#[test]
fn test_parse_ipvlan() {
    let mut message =
        link_message(4, "ipvlan0", LinkLayerType::Ether, LinkFlags::Up);
    message.attributes.push(LinkAttribute::Link(2));
    message.attributes.push(link_info_attribute(
        InfoKind::IpVlan,
        Some(InfoData::IpVlan(vec![
            InfoIpVlan::Mode(NlIpVlanMode::L2),
            InfoIpVlan::Flags(IpVlanFlags::Private),
        ])),
    ));
    let ipvlan = parse_ipvlan_interface(&[eth0(), message]);
    let config = ipvlan.ipvlan.expect("IPVLAN config missing");
    assert_eq!(config.base_iface.as_deref(), Some("eth0"));
    assert_eq!(config.mode, Some(IpVlanMode::L2));
    assert_eq!(config.private, Some(true));
    assert_eq!(config.vepa, Some(false));
}

#[test]
fn test_parse_ipvlan_defaults() {
    let mut message =
        link_message(4, "ipvlan0", LinkLayerType::Ether, LinkFlags::Up);
    message.attributes.push(link_info_attribute(
        InfoKind::IpVlan,
        Some(InfoData::IpVlan(Vec::new())),
    ));
    let ipvlan = parse_ipvlan_interface(&[message]);
    let config = ipvlan.ipvlan.expect("IPVLAN config missing");
    assert_eq!(config.base_iface.as_deref(), Some(""));
    assert_eq!(config.mode, Some(IpVlanMode::L3));
    assert_eq!(config.private, Some(false));
    assert_eq!(config.vepa, Some(false));
}
