// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    process::{Command, Output},
};

use nipart::{
    BridgeVlanConfig, BridgeVlanTrunkTag, ErrorKind, Interface, InterfaceState,
    NetworkState, NipartError, NipartInterface, OvsBridgeBondMode,
    OvsBridgeInterface, OvsBridgePortConfig, OvsDbIfaceConfig, OvsInterface,
};

const OVS_VSCTL: &str = "ovs-vsctl";

#[derive(Debug, Default)]
struct OvsVsctl {
    args: Vec<String>,
}

impl OvsVsctl {
    fn cmd(&mut self, args: &[&str]) {
        self.cmd_owned(args.iter().map(|a| a.to_string()).collect());
    }

    fn cmd_owned(&mut self, args: Vec<String>) {
        if args.is_empty() {
            return;
        }
        if !self.args.is_empty() {
            self.args.push("--".to_string());
        }
        self.args.extend(args);
    }

    fn run(self) -> Result<(), NipartError> {
        if self.args.is_empty() {
            return Ok(());
        }
        log::debug!("Applying OVS state via ovs-vsctl: {:?}", self.args);
        let output = Command::new(OVS_VSCTL)
            .args(&self.args)
            .output()
            .map_err(|e| {
                NipartError::new(
                    ErrorKind::DependencyError,
                    format!("Failed to execute {OVS_VSCTL}: {e}"),
                )
            })?;
        if output.status.success() {
            Ok(())
        } else {
            Err(vsctl_error(&self.args, &output))
        }
    }
}

fn vsctl_error(args: &[String], output: &Output) -> NipartError {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let detail = if !stderr.is_empty() { stderr } else { stdout };
    NipartError::new(
        ErrorKind::PluginFailure,
        format!("ovs-vsctl {:?} failed: {detail}", args),
    )
}

pub(crate) async fn apply_ovs_state(
    desired: &NetworkState,
) -> Result<(), NipartError> {
    let mut vs = OvsVsctl::default();

    if let Some(global_conf) = desired.ovsdb.as_ref() {
        let mut db_conf = OvsDbIfaceConfig::default();
        db_conf.external_ids = global_conf.external_ids.clone();
        db_conf.other_config = global_conf.other_config.clone();
        apply_db_conf(&mut vs, "Open_vSwitch", ".", &db_conf);
    }

    let mut ovs_ifaces: HashMap<&str, &OvsInterface> = HashMap::new();
    for iface in desired.ifaces.iter() {
        if let Interface::OvsInterface(ovs_iface) = iface {
            ovs_ifaces.insert(ovs_iface.base.name.as_str(), ovs_iface);
        }
    }

    for iface in desired.ifaces.iter() {
        if let Interface::OvsBridge(ovs_bridge) = iface {
            apply_ovs_bridge(&mut vs, ovs_bridge, &ovs_ifaces)?;
        }
    }

    for iface in desired.ifaces.iter() {
        if let Interface::OvsInterface(ovs_iface) = iface {
            apply_ovs_iface(&mut vs, ovs_iface)?;
        }
    }

    // OVS database settings on system ports are carried by their kernel
    // interface entry (e.g. ethernet or bond), which is not an OVS type.
    for iface in desired.ifaces.iter() {
        if matches!(iface, Interface::OvsBridge(_) | Interface::OvsInterface(_))
        {
            continue;
        }
        if let Some(db_conf) = iface.base_iface().ovsdb.as_ref() {
            apply_db_conf(&mut vs, "Interface", iface.name(), db_conf);
        }
    }

    vs.run()
}

fn apply_ovs_bridge(
    vs: &mut OvsVsctl,
    ovs_bridge: &OvsBridgeInterface,
    ovs_ifaces: &HashMap<&str, &OvsInterface>,
) -> Result<(), NipartError> {
    let bridge_name = ovs_bridge.base.name.as_str();
    if ovs_bridge.base.state == InterfaceState::Absent {
        vs.cmd(&["--if-exists", "del-br", bridge_name]);
        return Ok(());
    }

    vs.cmd(&["--may-exist", "add-br", bridge_name]);

    if let Some(bridge_conf) = ovs_bridge.bridge.as_ref() {
        if let Some(port_confs) = bridge_conf.ports.as_ref() {
            let current_ports = list_ports(bridge_name)?;
            let desired_names: HashSet<&str> = port_confs
                .iter()
                .map(|port_conf| port_conf.name.as_str())
                .collect();
            for current_port in current_ports {
                if !desired_names.contains(current_port.as_str()) {
                    vs.cmd(&[
                        "--if-exists",
                        "del-port",
                        bridge_name,
                        current_port.as_str(),
                    ]);
                }
            }
            for port_conf in port_confs {
                apply_ovs_port(vs, bridge_name, port_conf, ovs_ifaces)?;
            }
        }

        if let Some(options) = bridge_conf.options.as_ref() {
            let mut sets: Vec<String> = Vec::new();
            if let Some(enabled) =
                options.stp.as_ref().and_then(|stp| stp.enabled)
            {
                sets.push(format!("stp_enable={enabled}"));
            }
            if let Some(rstp) = options.rstp {
                sets.push(format!("rstp_enable={rstp}"));
            }
            if let Some(mcast_snooping) = options.mcast_snooping_enable {
                sets.push(format!("mcast_snooping_enable={mcast_snooping}"));
            }
            if let Some(fail_mode) = options.fail_mode.as_ref()
                && !fail_mode.is_empty()
            {
                sets.push(format!("fail_mode={fail_mode}"));
            }
            if let Some(datapath) = options.datapath.as_ref()
                && !datapath.is_empty()
            {
                sets.push(format!("datapath_type={datapath}"));
            }
            if !sets.is_empty() {
                let mut args = vec!["set".to_string(), "Bridge".to_string()];
                args.push(bridge_name.to_string());
                args.extend(sets);
                vs.cmd_owned(args);
            }
        }
    }

    if let Some(db_conf) = ovs_bridge.base.ovsdb.as_ref() {
        apply_db_conf(vs, "Bridge", bridge_name, db_conf);
    }
    Ok(())
}

fn apply_ovs_port(
    vs: &mut OvsVsctl,
    bridge_name: &str,
    port_conf: &OvsBridgePortConfig,
    ovs_ifaces: &HashMap<&str, &OvsInterface>,
) -> Result<(), NipartError> {
    let port_name = port_conf.name.as_str();
    if let Some(bond_conf) = port_conf.bond.as_ref() {
        let bond_ports = bond_conf.ports();
        if bond_ports.is_empty() {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "OVS bond port {port_name} of bridge {bridge_name} has no \
                     member port"
                ),
            ));
        }

        // Recreate the OVS port so its member list matches the desired state
        // and stale port options are dropped.
        vs.cmd(&["--if-exists", "del-port", bridge_name, port_name]);
        let mut add_args = vec![
            "--may-exist".to_string(),
            "add-bond".to_string(),
            bridge_name.to_string(),
            port_name.to_string(),
        ];
        add_args.extend(bond_ports.iter().map(|p| p.to_string()));
        vs.cmd_owned(add_args);

        let mut sets: Vec<String> = Vec::new();
        if let Some(bond_mode) = bond_conf.mode.as_ref() {
            match bond_mode {
                OvsBridgeBondMode::Lacp => {
                    sets.push("lacp=active".to_string());
                }
                OvsBridgeBondMode::BalanceTcp => {
                    sets.push("lacp=active".to_string());
                    sets.push("bond_mode=balance-tcp".to_string());
                }
                OvsBridgeBondMode::ActiveBackup
                | OvsBridgeBondMode::BalanceSlb => {
                    sets.push("lacp=off".to_string());
                    sets.push(format!("bond_mode={bond_mode}"));
                }
                _ => {}
            }
        }
        if let Some(bond_updelay) = bond_conf.bond_updelay {
            sets.push(format!("bond_updelay={bond_updelay}"));
        }
        if let Some(bond_downdelay) = bond_conf.bond_downdelay {
            sets.push(format!("bond_downdelay={bond_downdelay}"));
        }
        apply_port_sets(vs, port_name, sets, &port_conf.vlan);

        if let Some(db_conf) =
            port_conf.ovsdb.as_ref().or(bond_conf.ovsdb.as_ref())
        {
            apply_db_conf(vs, "Port", port_name, db_conf);
        }
    } else {
        // The bridge local port already exists and cannot be added again.
        if port_name != bridge_name {
            vs.cmd(&["--may-exist", "add-port", bridge_name, port_name]);
        }
        if let Some(ovs_iface) = ovs_ifaces.get(port_name) {
            apply_ovs_iface(vs, ovs_iface)?;
        }
        apply_port_sets(vs, port_name, Vec::new(), &port_conf.vlan);
        if let Some(db_conf) = port_conf.ovsdb.as_ref() {
            apply_db_conf(vs, "Port", port_name, db_conf);
        }
    }
    Ok(())
}

fn apply_port_sets(
    vs: &mut OvsVsctl,
    port_name: &str,
    mut sets: Vec<String>,
    vlan_conf: &Option<BridgeVlanConfig>,
) {
    if let Some(vlan_conf) = vlan_conf {
        let is_trunk = vlan_conf.mode == Some(nipart::BridgeVlanMode::Trunk);
        if let Some(mode) = vlan_conf.mode.as_ref() {
            sets.push(format!("vlan_mode={mode}"));
        }
        if is_trunk {
            let native = vlan_conf.enable_native == Some(true);
            if native && vlan_conf.tag.is_some_and(|tag| tag != 0) {
                sets.push(format!("tag={}", vlan_conf.tag.unwrap()));
            } else {
                vs.cmd(&["clear", "Port", port_name, "tag"]);
            }
            if let Some(trunk_tags) = vlan_conf.trunk_tags.as_ref() {
                let ids = expand_trunk_tags(trunk_tags);
                if ids.is_empty() {
                    vs.cmd(&["clear", "Port", port_name, "trunks"]);
                } else {
                    sets.push(format!("trunks={}", ids.join(",")));
                }
            }
        } else if let Some(tag) = vlan_conf.tag
            && tag != 0
        {
            sets.push(format!("tag={tag}"));
        } else {
            vs.cmd(&["clear", "Port", port_name, "tag"]);
        }
    }

    if !sets.is_empty() {
        let mut args =
            vec!["set".to_string(), "Port".to_string(), port_name.to_string()];
        args.extend(sets);
        vs.cmd_owned(args);
    }
}

fn expand_trunk_tags(trunk_tags: &[BridgeVlanTrunkTag]) -> Vec<String> {
    let mut ids: Vec<u16> = Vec::new();
    for trunk_tag in trunk_tags {
        match trunk_tag {
            BridgeVlanTrunkTag::Id(id) => ids.push(*id),
            BridgeVlanTrunkTag::IdRange(range) => {
                for id in range.min..=range.max {
                    ids.push(id);
                }
            }
            _ => {}
        }
    }
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter().map(|id| id.to_string()).collect()
}

fn apply_ovs_iface(
    vs: &mut OvsVsctl,
    ovs_iface: &OvsInterface,
) -> Result<(), NipartError> {
    let iface_name = ovs_iface.base.name.as_str();
    if ovs_iface.base.state == InterfaceState::Absent {
        vs.cmd(&["--if-exists", "del-port", iface_name]);
        return Ok(());
    }

    let mut sets: Vec<String> = Vec::new();
    if let Some(patch_conf) = ovs_iface.patch.as_ref() {
        vs.cmd(&["clear", "Interface", iface_name, "options"]);
        sets.push("type=patch".to_string());
        sets.push(format!("options:peer={}", patch_conf.peer));
    } else if let Some(dpdk_conf) = ovs_iface.dpdk.as_ref() {
        vs.cmd(&["clear", "Interface", iface_name, "options"]);
        sets.push("type=dpdk".to_string());
        sets.push(format!("options:dpdk-devargs={}", dpdk_conf.devargs));
        if let Some(rx_queue) = dpdk_conf.rx_queue {
            sets.push(format!("options:n_rxq={rx_queue}"));
        }
        if let Some(n_rxq_desc) = dpdk_conf.n_rxq_desc {
            sets.push(format!("options:n_rxq_desc={n_rxq_desc}"));
        }
        if let Some(n_txq_desc) = dpdk_conf.n_txq_desc {
            sets.push(format!("options:n_txq_desc={n_txq_desc}"));
        }
        if let Some(lsc_interrupt) = dpdk_conf.lsc_interrupt {
            sets.push(format!("options:dpdk-lsc-interrupt={lsc_interrupt}"));
        }
    } else {
        sets.push("type=internal".to_string());
    }
    if let Some(mtu) = ovs_iface.base.mtu {
        sets.push(format!("mtu={mtu}"));
    }
    if !sets.is_empty() {
        let mut args = vec![
            "set".to_string(),
            "Interface".to_string(),
            iface_name.to_string(),
        ];
        args.extend(sets);
        vs.cmd_owned(args);
    }

    if let Some(db_conf) = ovs_iface.base.ovsdb.as_ref() {
        apply_db_conf(vs, "Interface", iface_name, db_conf);
    }
    Ok(())
}

fn apply_db_conf(
    vs: &mut OvsVsctl,
    table: &str,
    record: &str,
    db_conf: &OvsDbIfaceConfig,
) {
    for (column, map_opt) in [
        ("external_ids", db_conf.external_ids.as_ref()),
        ("other_config", db_conf.other_config.as_ref()),
    ] {
        let Some(map) = map_opt else {
            continue;
        };
        if map.is_empty() {
            vs.cmd(&["clear", table, record, column]);
            continue;
        }

        let mut remove_args = vec![
            "remove".to_string(),
            table.to_string(),
            record.to_string(),
            column.to_string(),
        ];
        remove_args.extend(map.keys().map(|key| key.to_string()));
        vs.cmd_owned(remove_args);

        let mut sets: Vec<String> = Vec::new();
        for (key, value) in map {
            if let Some(value) = value {
                sets.push(format!("{column}:{key}={value}"));
            }
        }
        if !sets.is_empty() {
            let mut args =
                vec!["set".to_string(), table.to_string(), record.to_string()];
            args.extend(sets);
            vs.cmd_owned(args);
        }
    }
}

fn list_ports(bridge_name: &str) -> Result<Vec<String>, NipartError> {
    let output = Command::new(OVS_VSCTL)
        .arg("list-ports")
        .arg(bridge_name)
        .output()
        .map_err(|e| {
            NipartError::new(
                ErrorKind::DependencyError,
                format!("Failed to execute {OVS_VSCTL}: {e}"),
            )
        })?;
    if output.status.success() {
        Ok(String::from_utf8_lossy(&output.stdout)
            .lines()
            .map(|line| line.trim().to_string())
            .filter(|line| !line.is_empty())
            .collect())
    } else {
        // The bridge does not exist yet.
        Ok(Vec::new())
    }
}

#[cfg(test)]
mod tests {
    use nipart::{BridgeVlanMode, BridgeVlanRange};

    use super::*;

    #[test]
    fn test_expand_trunk_tags() {
        let mut range = BridgeVlanRange::default();
        range.min = 10;
        range.max = 12;
        let tags = vec![
            BridgeVlanTrunkTag::Id(3),
            BridgeVlanTrunkTag::Id(1),
            BridgeVlanTrunkTag::IdRange(range),
        ];
        assert_eq!(expand_trunk_tags(&tags), vec!["1", "3", "10", "11", "12"]);
    }

    #[test]
    fn test_apply_db_conf_sets_and_removes_keys() {
        let mut db_conf = OvsDbIfaceConfig::default();
        db_conf.external_ids = Some(HashMap::from([(
            "owner".to_string(),
            Some("nipart".to_string()),
        )]));
        let mut vs = OvsVsctl::default();
        apply_db_conf(&mut vs, "Bridge", "br0", &db_conf);
        assert_eq!(
            vs.args,
            vec![
                "remove",
                "Bridge",
                "br0",
                "external_ids",
                "owner",
                "--",
                "set",
                "Bridge",
                "br0",
                "external_ids:owner=nipart",
            ]
        );
    }

    #[test]
    fn test_apply_db_conf_empty_map_clears_column() {
        let mut db_conf = OvsDbIfaceConfig::default();
        db_conf.other_config = Some(HashMap::new());
        let mut vs = OvsVsctl::default();
        apply_db_conf(&mut vs, "Port", "eth1", &db_conf);
        assert_eq!(vs.args, vec!["clear", "Port", "eth1", "other_config"]);
    }

    #[test]
    fn test_apply_port_sets_access_vlan() {
        let mut vlan = BridgeVlanConfig::default();
        vlan.mode = Some(BridgeVlanMode::Access);
        vlan.tag = Some(7);
        let mut vs = OvsVsctl::default();
        apply_port_sets(&mut vs, "eth1", Vec::new(), &Some(vlan));
        assert_eq!(
            vs.args,
            vec!["set", "Port", "eth1", "vlan_mode=access", "tag=7"]
        );
    }

    #[test]
    fn test_apply_port_sets_trunk_vlan() {
        let mut range = BridgeVlanRange::default();
        range.min = 10;
        range.max = 12;
        let mut vlan = BridgeVlanConfig::default();
        vlan.mode = Some(BridgeVlanMode::Trunk);
        vlan.tag = Some(5);
        vlan.enable_native = Some(true);
        vlan.trunk_tags = Some(vec![
            BridgeVlanTrunkTag::Id(1),
            BridgeVlanTrunkTag::IdRange(range),
        ]);
        let mut vs = OvsVsctl::default();
        apply_port_sets(&mut vs, "eth1", Vec::new(), &Some(vlan));
        assert_eq!(
            vs.args,
            vec![
                "set",
                "Port",
                "eth1",
                "vlan_mode=trunk",
                "tag=5",
                "trunks=1,10,11,12",
            ]
        );
    }
}
