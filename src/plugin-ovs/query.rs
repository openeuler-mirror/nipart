// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nmstate project(https://nmstate.io/) which
// is under license of Apache 2.0, authors of nmstate origin file are:
//  * Gris Ge <fge@redhat.com>
//  * Fernando Fernandez Mancera <ffmancera@riseup.net>
//  * Miguel Duarte Barroso <mdbarroso@redhat.com>

use std::collections::HashMap;

use nipart::{
    BaseInterface, BridgeVlanTrunkTag, BridgeVlanConfig, BridgeVlanMode,
    BridgeVlanRange, Interface, InterfaceType, Interfaces, NetworkState,
    NipartError, NipartInterface, NipartQueryOption, OvsBridgeBondConfig,
    OvsBridgeBondMode, OvsBridgeBondPortConfig, OvsBridgeConfig,
    OvsBridgeInterface, OvsBridgeOptions, OvsBridgePortConfig,
    OvsBridgeStpOptions, OvsDbIfaceConfig, OvsDpdkConfig, OvsInterface,
    OvsPatchConfig,
};
use serde_json::Value;

use super::db::{OvsDbConnection, OvsDbEntry};

pub(crate) async fn query_ovs_state(
    _opt: NipartQueryOption,
    cur_net_state: &NetworkState,
) -> Result<NetworkState, NipartError> {
    let mut net_state = NetworkState::default();

    let mut cli = match OvsDbConnection::new().await {
        Ok(c) => c,
        Err(_) => {
            log::debug!("OVS daemon is not running");
            return Ok(net_state);
        }
    };
    if !cli.check_connection().await {
        log::debug!("OVS daemon is not responding");
        return Ok(net_state);
    }

    let ovsdb_ifaces = cli.get_ovs_ifaces().await?;
    let ovsdb_brs = cli.get_ovs_bridges().await?;
    let ovsdb_ports = cli.get_ovs_ports().await?;

    for ovsdb_br in ovsdb_brs.values() {
        let mut base_iface = BaseInterface::new(
            ovsdb_br.name.to_string(),
            InterfaceType::OvsBridge,
        );
        base_iface.ovsdb = Some(parse_ovs_db_conf(
            &ovsdb_br.external_ids,
            &ovsdb_br.other_config,
        ));
        let bridge_conf =
            parse_ovs_bridge_conf(ovsdb_br, &ovsdb_ports, &ovsdb_ifaces);
        net_state.ifaces.push(Interface::OvsBridge(Box::new(
            OvsBridgeInterface::new(base_iface, Some(bridge_conf)),
        )));
    }

    let mut port_to_ctrl: HashMap<String, String> = HashMap::new();
    for iface in net_state
        .ifaces
        .user_ifaces
        .values()
        .filter(|i| i.iface_type() == &InterfaceType::OvsBridge)
    {
        if let Some(ports) = iface.ports() {
            for port in ports {
                port_to_ctrl.insert(
                    port.to_string(),
                    iface.kernel_iface_name().to_string(),
                );
            }
        }
    }

    for ovsdb_iface in ovsdb_ifaces.values() {
        fill_ovs_iface(
            ovsdb_iface,
            &port_to_ctrl,
            &mut net_state.ifaces,
            cur_net_state,
        );
    }

    net_state.ovsdb = Some(cli.get_global_conf().await?);
    Ok(net_state)
}

fn fill_ovs_iface(
    ovsdb_iface: &OvsDbEntry,
    port_to_ctrl: &HashMap<String, String>,
    ifaces: &mut Interfaces,
    cur_net_state: &NetworkState,
) {
    let Some(ctrl) = port_to_ctrl.get(&ovsdb_iface.name) else {
        log::warn!(
            "Failed to find OVS bridge for interface {}",
            ovsdb_iface.name
        );
        return;
    };

    match ovsdb_iface.iface_type.as_str() {
        "system" => {
            // "system" type OVS interfaces are physical kernel interfaces
            // (e.g. Ethernet, Bond). Copy from current kernel state and
            // set the controller. These kernel interfaces will be replaced
            // during the merge with the full state from the no-daemon query.
            if let Some(cur_iface) =
                cur_net_state.ifaces.kernel_ifaces.get(&ovsdb_iface.name)
            {
                let mut iface = cur_iface.clone_name_type_only();
                iface.base_iface_mut().controller = Some(ctrl.to_string());
                iface.base_iface_mut().controller_type =
                    Some(InterfaceType::OvsBridge);
                if let Some(ovsdb) = parse_ovs_iface_db_conf(ovsdb_iface) {
                    iface.base_iface_mut().ovsdb = Some(ovsdb);
                }
                ifaces.push(iface);
            }
        }
        "internal" => {
            if let Some(cur_iface) =
                cur_net_state.ifaces.kernel_ifaces.get(&ovsdb_iface.name)
            {
                let mut iface = cur_iface.clone_name_type_only();
                iface.base_iface_mut().controller = Some(ctrl.to_string());
                iface.base_iface_mut().controller_type =
                    Some(InterfaceType::OvsBridge);
                if let Some(ovsdb) = parse_ovs_iface_db_conf(ovsdb_iface) {
                    iface.base_iface_mut().ovsdb = Some(ovsdb);
                }
                ifaces.push(iface);
            } else {
                log::debug!(
                    "OVSDB has internal interface {}, creating OvsInterface \
                     entry",
                    ovsdb_iface.name
                );
                ifaces.push(Interface::OvsInterface(Box::new(
                    ovs_iface_with_ctrl(ovsdb_iface, ctrl),
                )));
            }
        }
        "patch" => {
            let mut ovs_iface = ovs_iface_with_ctrl(ovsdb_iface, ctrl);
            ovs_iface.patch = parse_ovs_patch_conf(ovsdb_iface);
            ifaces.push(Interface::OvsInterface(Box::new(ovs_iface)));
        }
        "dpdk" => {
            let mut ovs_iface = ovs_iface_with_ctrl(ovsdb_iface, ctrl);
            ovs_iface.dpdk = parse_ovs_iface_dpdk_conf(ovsdb_iface);
            // DPDK interface does not have kernel representative, the MTU is
            // set in ovsdb.
            ovs_iface.base.mtu = get_dpdk_mtu(ovsdb_iface);
            ifaces.push(Interface::OvsInterface(Box::new(ovs_iface)));
        }
        i => {
            log::debug!("Unknown OVS interface type '{i}'");
        }
    }
}

fn ovs_iface_with_ctrl(ovsdb_iface: &OvsDbEntry, ctrl: &str) -> OvsInterface {
    let mut base = BaseInterface::new(
        ovsdb_iface.name.to_string(),
        InterfaceType::OvsInterface,
    );
    base.controller = Some(ctrl.to_string());
    base.controller_type = Some(InterfaceType::OvsBridge);
    base.ovsdb = parse_ovs_iface_db_conf(ovsdb_iface);
    OvsInterface::new(base)
}

fn parse_ovs_bridge_conf(
    ovsdb_br: &OvsDbEntry,
    ovsdb_ports: &HashMap<String, OvsDbEntry>,
    ovsdb_ifaces: &HashMap<String, OvsDbEntry>,
) -> OvsBridgeConfig {
    let mut ret = OvsBridgeConfig::default();
    let mut port_confs = Vec::new();
    for port_uuid in ovsdb_br.ports.as_slice() {
        if let Some(ovsdb_port) = ovsdb_ports.get(port_uuid) {
            let mut port_conf = OvsBridgePortConfig::default();
            // OVS bond will have multiple ports where its logical(in-database)
            // name should be used instead of kernel interface name.
            if ovsdb_port.ports.len() == 1 {
                // The port name is not kernel interface name, so we use
                // Interface table for kernel interface name if found.
                if let Some(ovsdb_iface) =
                    ovsdb_ifaces.get(ovsdb_port.ports.first().unwrap())
                {
                    port_conf.name.clone_from(&ovsdb_iface.name);
                } else {
                    port_conf.name.clone_from(&ovsdb_port.name);
                }
            } else {
                port_conf.name.clone_from(&ovsdb_port.name);
            }
            if ovsdb_port.ports.len() > 1 {
                port_conf.bond =
                    Some(parse_ovs_bond_conf(ovsdb_port, ovsdb_ifaces));
            } else {
                port_conf.ovsdb = parse_ovs_port_db_conf(ovsdb_port);
            }
            port_conf.vlan = parse_ovs_vlan_conf(ovsdb_port);
            port_confs.push(port_conf);
        }
    }
    ret.options = Some(parse_ovs_bridge_options(&ovsdb_br.options));
    port_confs.sort_unstable_by(|a, b| {
        (a.bond.is_some(), a.name.as_str())
            .cmp(&(b.bond.is_some(), b.name.as_str()))
    });
    ret.ports = Some(port_confs);
    ret
}

fn parse_ovs_bridge_options(
    ovsdb_opts: &HashMap<String, Value>,
) -> OvsBridgeOptions {
    let mut ret = OvsBridgeOptions::default();
    if let Some(Value::String(v)) = ovsdb_opts.get("fail_mode") {
        ret.fail_mode = Some(v.to_string());
    } else {
        ret.fail_mode = Some(String::new());
    }
    if let Some(Value::Bool(v)) = ovsdb_opts.get("stp_enable") {
        ret.stp = Some(OvsBridgeStpOptions::new_enabled(*v));
    }
    if let Some(Value::Bool(v)) = ovsdb_opts.get("rstp_enable") {
        ret.rstp = Some(*v);
    }
    if let Some(Value::Bool(v)) = ovsdb_opts.get("mcast_snooping_enable") {
        ret.mcast_snooping_enable = Some(*v);
    }
    if let Some(Value::String(v)) = ovsdb_opts.get("datapath_type") {
        ret.datapath = Some(v.to_string());
    }
    ret
}

fn parse_ovs_bond_conf(
    ovsdb_port: &OvsDbEntry,
    ovsdb_ifaces: &HashMap<String, OvsDbEntry>,
) -> OvsBridgeBondConfig {
    let mut bond_conf = OvsBridgeBondConfig::default();
    let mut bond_port_confs = Vec::new();
    for bond_port_uuid in ovsdb_port.ports.as_slice() {
        if let Some(ovsdb_iface) = ovsdb_ifaces.get(bond_port_uuid) {
            let mut bond_port_conf = OvsBridgeBondPortConfig::default();
            bond_port_conf.name.clone_from(&ovsdb_iface.name);
            bond_port_confs.push(bond_port_conf);
        }
    }
    bond_port_confs
        .sort_unstable_by(|a, b| a.name.as_str().cmp(b.name.as_str()));
    if let Some(Value::String(bond_mode)) = ovsdb_port.options.get("bond_mode")
    {
        match bond_mode.as_str() {
            "active-backup" => {
                bond_conf.mode = Some(OvsBridgeBondMode::ActiveBackup);
            }
            "balance-slb" => {
                bond_conf.mode = Some(OvsBridgeBondMode::BalanceSlb);
            }
            "balance-tcp" => {
                bond_conf.mode = Some(OvsBridgeBondMode::BalanceTcp);
            }
            v => {
                log::warn!("Unknown OVS bond mode {v}");
            }
        }
    }

    if bond_conf.mode.is_none()
        && let Some(Value::String(lacp)) = ovsdb_port.options.get("lacp")
        && lacp.as_str() == "active"
    {
        bond_conf.mode = Some(OvsBridgeBondMode::Lacp);
    }

    if let Some(Value::Number(v)) = ovsdb_port.options.get("bond_updelay")
        && let Some(v) = v.as_u64()
    {
        bond_conf.bond_updelay = if v == 0 { None } else { Some(v as u32) };
    }
    if let Some(Value::Number(v)) = ovsdb_port.options.get("bond_downdelay")
        && let Some(v) = v.as_u64()
    {
        bond_conf.bond_downdelay = if v == 0 { None } else { Some(v as u32) };
    }
    bond_conf.ovsdb = parse_ovs_port_db_conf(ovsdb_port);
    bond_conf.ports = Some(bond_port_confs);
    bond_conf
}

fn parse_ovs_db_conf(
    external_ids: &HashMap<String, String>,
    other_config: &HashMap<String, String>,
) -> OvsDbIfaceConfig {
    let mut ret = OvsDbIfaceConfig::default();
    ret.external_ids = Some(convert_map(external_ids));
    ret.other_config = Some(convert_map(other_config));
    ret
}

fn parse_ovs_iface_db_conf(
    ovsdb_iface: &OvsDbEntry,
) -> Option<OvsDbIfaceConfig> {
    if ovsdb_iface.external_ids.is_empty()
        && ovsdb_iface.other_config.is_empty()
    {
        None
    } else {
        Some(parse_ovs_db_conf(
            &ovsdb_iface.external_ids,
            &ovsdb_iface.other_config,
        ))
    }
}

fn parse_ovs_port_db_conf(ovsdb_port: &OvsDbEntry) -> Option<OvsDbIfaceConfig> {
    if ovsdb_port.external_ids.is_empty() && ovsdb_port.other_config.is_empty()
    {
        None
    } else {
        Some(parse_ovs_db_conf(
            &ovsdb_port.external_ids,
            &ovsdb_port.other_config,
        ))
    }
}

fn convert_map(
    data: &HashMap<String, String>,
) -> HashMap<String, Option<String>> {
    data.iter()
        .map(|(k, v)| (k.to_string(), Some(v.to_string())))
        .collect()
}

fn parse_ovs_vlan_conf(
    ovsdb_port: &OvsDbEntry,
) -> Option<BridgeVlanConfig> {
    if let Some(Value::String(mode)) = ovsdb_port.options.get("vlan_mode") {
        let mut ret = BridgeVlanConfig::default();
        let mode = match mode.as_str() {
            "access" => BridgeVlanMode::Access,
            "trunk" => BridgeVlanMode::Trunk,
            _ => {
                log::warn!("Unknown OVS VLAN mode {mode}");
                return None;
            }
        };
        ret.mode = Some(mode);
        if let Some(Value::Number(vlan_id)) = ovsdb_port.options.get("tag") {
            ret.tag = vlan_id.as_u64().map(|t| t as u16);
            if mode == BridgeVlanMode::Trunk {
                ret.enable_native = Some(true);
            }
        }
        if ret.tag.is_none() {
            ret.tag = Some(0);
        }
        if mode == BridgeVlanMode::Trunk {
            if let Some(Value::Array(trunk_tags)) =
                ovsdb_port.options.get("trunks")
            {
                if let Some(Value::Array(trunk_tags)) = trunk_tags.get(1) {
                    ret.trunk_tags = Some(compress_vlan_trunk_tags(trunk_tags));
                }
            } else if let Some(Value::Number(trunk_tag)) =
                ovsdb_port.options.get("trunks")
                && let Some(tag) = trunk_tag.as_u64()
            {
                ret.trunk_tags =
                    Some(vec![BridgeVlanTrunkTag::Id(tag as u16)]);
            }
        }
        Some(ret)
    } else {
        None
    }
}

fn compress_vlan_trunk_tags(tags: &[Value]) -> Vec<BridgeVlanTrunkTag> {
    let mut ranges: Vec<BridgeVlanRange> = Vec::new();
    for tag in tags {
        if let Value::Number(tag) = tag {
            let tag = if let Some(tag) = tag.as_u64() {
                tag as u16
            } else {
                continue;
            };
            let mut found_match = false;
            for exist_range in &mut ranges {
                if tag == exist_range.min - 1 {
                    exist_range.min -= 1;
                    found_match = true;
                    break;
                }
                if tag == exist_range.max + 1 {
                    exist_range.max += 1;
                    found_match = true;
                    break;
                }
            }
            if !found_match {
                let mut range = BridgeVlanRange::default();
                range.min = tag;
                range.max = tag;
                ranges.push(range);
            }
        }
    }

    let mut ret = Vec::new();
    for range in ranges {
        if range.min == range.max {
            ret.push(BridgeVlanTrunkTag::Id(range.min));
        } else {
            ret.push(BridgeVlanTrunkTag::IdRange(range));
        }
    }

    ret
}

fn parse_ovs_patch_conf(ovsdb_iface: &OvsDbEntry) -> Option<OvsPatchConfig> {
    if let Some(Value::Array(v)) = ovsdb_iface.options.get("options") {
        let options = super::db::parse_str_map(v);
        if let Some(peer) = options.get("peer") {
            let mut conf = OvsPatchConfig::default();
            conf.peer.clone_from(peer);
            return Some(conf);
        }
    }
    None
}

fn parse_ovs_iface_dpdk_conf(
    ovsdb_iface: &OvsDbEntry,
) -> Option<OvsDpdkConfig> {
    if let Some(Value::Array(v)) = ovsdb_iface.options.get("options") {
        let options = super::db::parse_str_map(v);
        if let Some(devargs) = options.get("dpdk-devargs") {
            let mut conf = OvsDpdkConfig::default();
            conf.devargs.clone_from(devargs);
            if let Some(n_rxq) = options.get("n_rxq")
                && let Ok(i) = n_rxq.parse::<u32>()
            {
                conf.rx_queue = Some(i);
            }
            if let Some(n_rxq_desc) = options.get("n_rxq_desc")
                && let Ok(i) = n_rxq_desc.parse::<u32>()
            {
                conf.n_rxq_desc = Some(i);
            }
            if let Some(n_txq_desc) = options.get("n_txq_desc")
                && let Ok(i) = n_txq_desc.parse::<u32>()
            {
                conf.n_txq_desc = Some(i);
            }
            if let Some(lsc_interrupt) = options.get("dpdk-lsc-interrupt") {
                conf.lsc_interrupt = match lsc_interrupt.as_str() {
                    "true" => Some(true),
                    "false" => Some(false),
                    _ => None,
                };
            }
            return Some(conf);
        }
    }
    None
}

fn get_dpdk_mtu(ovsdb_iface: &OvsDbEntry) -> Option<u64> {
    if let Some(Value::Number(v)) = ovsdb_iface.options.get("mtu") {
        v.as_u64()
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn entry(name: &str) -> OvsDbEntry {
        let mut ret = OvsDbEntry::default();
        ret.name = name.to_string();
        ret
    }

    fn range(min: u16, max: u16) -> BridgeVlanRange {
        let mut ret = BridgeVlanRange::default();
        ret.min = min;
        ret.max = max;
        ret
    }

    fn options(mut pairs: Vec<(&str, Value)>) -> Value {
        let data: Vec<Value> = pairs
            .drain(..)
            .map(|(k, v)| json!([k, v]))
            .collect();
        json!(["map", data])
    }

    #[test]
    fn test_parse_ovs_bridge_options_and_ports() {
        let mut br = entry("br0");
        br.ports = vec!["p1".to_string(), "p2".to_string()];
        br.options.insert("stp_enable".to_string(), json!(true));
        br.options.insert("rstp_enable".to_string(), json!(false));
        br.options.insert("mcast_snooping_enable".to_string(), json!(false));
        br.options.insert("fail_mode".to_string(), json!("secure"));
        br.options.insert("datapath_type".to_string(), json!("netdev"));

        let mut p1 = entry("eth1");
        p1.ports = vec!["i1".to_string()];
        p1.options.insert("vlan_mode".to_string(), json!("access"));
        p1.options.insert("tag".to_string(), json!(10));
        p1.other_config
            .insert("stp-path-cost".to_string(), "2".to_string());

        let mut p2 = entry("bond1");
        p2.ports = vec!["i2".to_string(), "i3".to_string()];
        p2.options
            .insert("bond_mode".to_string(), json!("balance-tcp"));
        p2.options.insert("bond_updelay".to_string(), json!(100));
        p2.options.insert("bond_downdelay".to_string(), json!(0));
        p2.external_ids
            .insert("owner".to_string(), "nipart".to_string());

        let ports = HashMap::from([
            ("p1".to_string(), p1),
            ("p2".to_string(), p2),
        ]);
        let ifaces = HashMap::from([
            ("i1".to_string(), entry("eth1")),
            ("i2".to_string(), entry("eth2")),
            ("i3".to_string(), entry("eth3")),
        ]);

        let conf = parse_ovs_bridge_conf(&br, &ports, &ifaces);
        let options = conf.options.unwrap();
        assert_eq!(options.stp.unwrap().enabled, Some(true));
        assert_eq!(options.rstp, Some(false));
        assert_eq!(options.mcast_snooping_enable, Some(false));
        assert_eq!(options.fail_mode.as_deref(), Some("secure"));
        assert_eq!(options.datapath.as_deref(), Some("netdev"));

        let port_confs = conf.ports.unwrap();
        assert_eq!(port_confs[0].name, "eth1");
        let vlan = port_confs[0].vlan.as_ref().unwrap();
        assert_eq!(vlan.mode, Some(BridgeVlanMode::Access));
        assert_eq!(vlan.tag, Some(10));
        assert_eq!(
            port_confs[0]
                .ovsdb
                .as_ref()
                .unwrap()
                .other_config
                .as_ref()
                .unwrap()
                .get("stp-path-cost"),
            Some(&Some("2".to_string()))
        );

        let bond = port_confs[1].bond.as_ref().unwrap();
        assert_eq!(bond.mode, Some(OvsBridgeBondMode::BalanceTcp));
        assert_eq!(bond.bond_updelay, Some(100));
        assert_eq!(bond.bond_downdelay, None);
        assert_eq!(bond.ports(), vec!["eth2", "eth3"]);
        assert_eq!(
            bond.ovsdb
                .as_ref()
                .unwrap()
                .external_ids
                .as_ref()
                .unwrap()
                .get("owner"),
            Some(&Some("nipart".to_string()))
        );
    }

    #[test]
    fn test_parse_ovs_trunk_vlan() {
        let mut port = entry("eth1");
        port.ports = vec!["i1".to_string()];
        port.options.insert("vlan_mode".to_string(), json!("trunk"));
        port.options.insert("tag".to_string(), json!(5));
        port.options.insert(
            "trunks".to_string(),
            json!(["set", [1, 2, 10, 11]]),
        );
        let ports = HashMap::from([("p1".to_string(), port)]);
        let mut br = entry("br0");
        br.ports = vec!["p1".to_string()];
        let ifaces = HashMap::from([("i1".to_string(), entry("eth1"))]);

        let conf = parse_ovs_bridge_conf(&br, &ports, &ifaces);
        let vlan = conf.ports.unwrap()[0].vlan.clone().unwrap();
        assert_eq!(vlan.mode, Some(BridgeVlanMode::Trunk));
        assert_eq!(vlan.tag, Some(5));
        assert_eq!(vlan.enable_native, Some(true));
        let tags = vlan.trunk_tags.unwrap();
        assert_eq!(
            tags,
            vec![
                BridgeVlanTrunkTag::IdRange(range(1, 2)),
                BridgeVlanTrunkTag::IdRange(range(10, 11)),
            ]
        );
    }

    #[test]
    fn test_parse_ovs_patch_and_dpdk() {
        let mut patch = entry("patch0");
        patch.iface_type = "patch".to_string();
        patch
            .options
            .insert("options".to_string(), options(vec![("peer", json!("patch1"))]));
        assert_eq!(
            parse_ovs_patch_conf(&patch).unwrap().peer.as_str(),
            "patch1"
        );

        let mut dpdk = entry("dpdk0");
        dpdk.iface_type = "dpdk".to_string();
        dpdk.options.insert(
            "options".to_string(),
            options(vec![
                ("dpdk-devargs", json!("0000:00:00.1")),
                ("n_rxq", json!("4")),
                ("n_rxq_desc", json!("512")),
                ("dpdk-lsc-interrupt", json!("true")),
            ]),
        );
        dpdk.options.insert("mtu".to_string(), json!(9000));
        let conf = parse_ovs_iface_dpdk_conf(&dpdk).unwrap();
        assert_eq!(conf.devargs, "0000:00:00.1");
        assert_eq!(conf.rx_queue, Some(4));
        assert_eq!(conf.n_rxq_desc, Some(512));
        assert_eq!(conf.n_txq_desc, None);
        assert_eq!(conf.lsc_interrupt, Some(true));
        assert_eq!(get_dpdk_mtu(&dpdk), Some(9000));
    }
}
