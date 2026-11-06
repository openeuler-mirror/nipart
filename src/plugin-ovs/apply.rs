// SPDX-License-Identifier: Apache-2.0

use std::collections::{HashMap, HashSet};

use nipart::{
    BridgeVlanConfig, BridgeVlanMode, BridgeVlanTrunkTag, ErrorKind, Interface,
    InterfaceState, NetworkState, NipartError, NipartInterface,
    OvsBridgeBondMode, OvsBridgeInterface, OvsBridgeOptions,
    OvsBridgePortConfig, OvsDbIfaceConfig, OvsInterface,
};
use serde_json::{Value, json};

use super::{
    db::{OVS_DB_NAME, OvsDbCondition, OvsDbConnection, OvsDbEntry},
    method::OvsDbMethodTransact,
    operation::{
        OvsDbInsert, OvsDbMutate, OvsDbMutation, OvsDbOperation, OvsDbUpdate,
    },
};

pub(crate) async fn apply_ovs_state(
    desired: &NetworkState,
) -> Result<(), NipartError> {
    let mut cli = OvsDbConnection::new().await?;
    let current_bridges = cli.get_ovs_bridges().await?;
    let current_ports = cli.get_ovs_ports().await?;
    let current_ifaces = cli.get_ovs_ifaces().await?;

    let mut apply =
        OvsDbApply::new(current_bridges, current_ports, current_ifaces);
    apply.apply(desired)?;
    let operations = apply.into_operations();
    if operations.is_empty() {
        log::debug!("No OVSDB changes");
        return Ok(());
    }
    log::debug!(
        "Applying {} OVSDB operations in one transaction: {:?}",
        operations.len(),
        operations
    );
    cli.transact(&OvsDbMethodTransact {
        db_name: OVS_DB_NAME.to_string(),
        operations,
    })
    .await?;
    Ok(())
}

struct OvsDbApply {
    ops: Vec<OvsDbOperation>,
    current_bridges: HashMap<String, OvsDbEntry>,
    current_ports: HashMap<String, OvsDbEntry>,
    current_ifaces: HashMap<String, OvsDbEntry>,
    bridge_names: HashMap<String, String>,
    port_names: HashMap<String, String>,
    iface_names: HashMap<String, String>,
    open_vswitch_bridges: Vec<Value>,
    open_vswitch_bridges_changed: bool,
    handled_ifaces: HashSet<String>,
    named_seq: u64,
}

impl OvsDbApply {
    fn new(
        current_bridges: HashMap<String, OvsDbEntry>,
        current_ports: HashMap<String, OvsDbEntry>,
        current_ifaces: HashMap<String, OvsDbEntry>,
    ) -> Self {
        let bridge_names = current_bridges
            .iter()
            .map(|(uuid, entry)| (entry.name.clone(), uuid.clone()))
            .collect();
        let port_names = current_ports
            .iter()
            .map(|(uuid, entry)| (entry.name.clone(), uuid.clone()))
            .collect();
        let iface_names = current_ifaces
            .iter()
            .map(|(uuid, entry)| (entry.name.clone(), uuid.clone()))
            .collect();
        let open_vswitch_bridges =
            current_bridges.keys().map(|uuid| uuid_ref(uuid)).collect();
        Self {
            ops: Vec::new(),
            current_bridges,
            current_ports,
            current_ifaces,
            bridge_names,
            port_names,
            iface_names,
            open_vswitch_bridges,
            open_vswitch_bridges_changed: false,
            handled_ifaces: HashSet::new(),
            named_seq: 0,
        }
    }

    fn into_operations(mut self) -> Vec<OvsDbOperation> {
        if self.open_vswitch_bridges_changed {
            let mut row = HashMap::new();
            row.insert(
                "bridges".to_string(),
                set_value(self.open_vswitch_bridges.clone()),
            );
            self.ops.push(OvsDbOperation::Update(OvsDbUpdate {
                table: "Open_vSwitch".to_string(),
                conditions: Vec::new(),
                row,
            }));
        }
        self.ops
    }

    fn apply(&mut self, desired: &NetworkState) -> Result<(), NipartError> {
        if let Some(global_conf) = desired.ovsdb.as_ref() {
            let mut db_conf = OvsDbIfaceConfig::default();
            db_conf.external_ids = global_conf.external_ids.clone();
            db_conf.other_config = global_conf.other_config.clone();
            self.apply_db_conf("Open_vSwitch", Vec::new(), &db_conf);
        }

        let mut ovs_ifaces: HashMap<&str, &OvsInterface> = HashMap::new();
        for iface in desired.ifaces.iter() {
            if let Interface::OvsInterface(ovs_iface) = iface {
                ovs_ifaces.insert(ovs_iface.base.name.as_str(), ovs_iface);
            }
        }

        let mut deleted_bridges: HashSet<String> = HashSet::new();
        for iface in desired.ifaces.iter() {
            if let Interface::OvsBridge(ovs_bridge) = iface {
                if ovs_bridge.base.state == InterfaceState::Absent {
                    deleted_bridges.insert(ovs_bridge.base.name.clone());
                    self.delete_bridge(&ovs_bridge.base.name);
                } else {
                    self.apply_bridge(ovs_bridge, &ovs_ifaces)?;
                }
            }
        }

        for iface in desired.ifaces.iter() {
            if let Interface::OvsInterface(ovs_iface) = iface {
                if ovs_iface.base.state == InterfaceState::Absent {
                    if !deleted_bridges.contains(&ovs_iface.base.name) {
                        self.delete_interface(&ovs_iface.base.name);
                    }
                } else if !self.handled_ifaces.contains(&ovs_iface.base.name) {
                    self.apply_standalone_interface(ovs_iface);
                }
            }
        }

        for iface in desired.ifaces.iter() {
            if matches!(
                iface,
                Interface::OvsBridge(_) | Interface::OvsInterface(_)
            ) {
                continue;
            }
            if let Some(db_conf) = iface.base_iface().ovsdb.as_ref()
                && self.current_iface(iface.name()).is_some()
            {
                self.apply_db_conf(
                    "Interface",
                    name_conditions(iface.name()),
                    db_conf,
                );
            }
        }

        Ok(())
    }

    fn apply_bridge(
        &mut self,
        ovs_bridge: &OvsBridgeInterface,
        ovs_ifaces: &HashMap<&str, &OvsInterface>,
    ) -> Result<(), NipartError> {
        let bridge_name = ovs_bridge.base.name.as_str();
        let bridge_exists = self.current_bridge(bridge_name).is_some();
        let mut row: HashMap<String, Value> = HashMap::new();

        let mut ports_changed = false;
        let mut port_refs: Vec<Value> = Vec::new();
        if let Some(bridge_conf) = ovs_bridge.bridge.as_ref() {
            if let Some(port_confs) = bridge_conf.ports.as_ref() {
                ports_changed = true;
                for port_conf in port_confs {
                    port_refs.push(self.ensure_port(
                        bridge_name,
                        port_conf,
                        ovs_ifaces,
                    )?);
                }
            }
            if let Some(options) = bridge_conf.options.as_ref() {
                row.extend(bridge_options_row(options));
            }
        }

        if bridge_exists {
            if ports_changed {
                row.insert("ports".to_string(), set_value(port_refs));
            }
            self.push_update("Bridge", name_conditions(bridge_name), row);
            if let Some(db_conf) = ovs_bridge.base.ovsdb.as_ref() {
                self.apply_db_conf(
                    "Bridge",
                    name_conditions(bridge_name),
                    db_conf,
                );
            }
        } else {
            if !ports_changed {
                let mut local_port = OvsBridgePortConfig::default();
                local_port.name = bridge_name.to_string();
                port_refs.push(self.ensure_port(
                    bridge_name,
                    &local_port,
                    ovs_ifaces,
                )?);
            }
            row.insert("name".to_string(), json!(bridge_name));
            row.insert("ports".to_string(), set_value(port_refs));
            if let Some(db_conf) = ovs_bridge.base.ovsdb.as_ref() {
                insert_db_fields(&mut row, db_conf);
            }
            let bridge_uuid = self.new_named_uuid("bridge");
            self.push_insert("Bridge", &bridge_uuid, row);
            self.open_vswitch_bridges.push(named_ref(&bridge_uuid));
            self.open_vswitch_bridges_changed = true;
        }
        Ok(())
    }

    fn ensure_port(
        &mut self,
        bridge_name: &str,
        port_conf: &OvsBridgePortConfig,
        ovs_ifaces: &HashMap<&str, &OvsInterface>,
    ) -> Result<Value, NipartError> {
        let port_name = port_conf.name.as_str();
        let mut iface_refs = Vec::new();
        if let Some(bond_conf) = port_conf.bond.as_ref() {
            let bond_ports = bond_conf.ports();
            if bond_ports.is_empty() {
                return Err(NipartError::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "OVS bond port {port_name} of bridge {bridge_name} \
                         has no member port"
                    ),
                ));
            }
            for bond_port in bond_ports {
                iface_refs.push(self.ensure_interface(
                    bond_port,
                    ovs_ifaces.get(bond_port).copied(),
                    "",
                    false,
                ));
            }
        } else {
            let is_local = port_name == bridge_name;
            iface_refs.push(self.ensure_interface(
                port_name,
                ovs_ifaces.get(port_name).copied(),
                if is_local { "internal" } else { "" },
                is_local,
            ));
        }

        let mut row: HashMap<String, Value> = HashMap::new();
        row.insert("interfaces".to_string(), set_value(iface_refs));
        if let Some(vlan_conf) = port_conf.vlan.as_ref() {
            row.extend(vlan_row(vlan_conf));
        }
        if let Some(bond_conf) = port_conf.bond.as_ref() {
            row.extend(bond_row(bond_conf));
        }

        if let Some(current) = self.current_port(port_name) {
            let uuid = current.uuid.clone();
            self.push_update("Port", name_conditions(port_name), row);
            if let Some(db_conf) = port_conf
                .ovsdb
                .as_ref()
                .or(port_conf.bond.as_ref().and_then(|b| b.ovsdb.as_ref()))
            {
                self.apply_db_conf("Port", name_conditions(port_name), db_conf);
            }
            Ok(uuid_ref(&uuid))
        } else {
            row.insert("name".to_string(), json!(port_name));
            if let Some(db_conf) = port_conf
                .ovsdb
                .as_ref()
                .or(port_conf.bond.as_ref().and_then(|b| b.ovsdb.as_ref()))
            {
                insert_db_fields(&mut row, db_conf);
            }
            let port_uuid = self.new_named_uuid("port");
            self.push_insert("Port", &port_uuid, row);
            Ok(named_ref(&port_uuid))
        }
    }

    fn ensure_interface(
        &mut self,
        iface_name: &str,
        desired: Option<&OvsInterface>,
        default_type: &str,
        is_local: bool,
    ) -> Value {
        if let Some(current) = self.current_iface(iface_name) {
            let uuid = current.uuid.clone();
            if let Some(desired) = desired {
                self.push_update(
                    "Interface",
                    name_conditions(iface_name),
                    iface_row(desired),
                );
                if let Some(db_conf) = desired.base.ovsdb.as_ref() {
                    self.apply_db_conf(
                        "Interface",
                        name_conditions(iface_name),
                        db_conf,
                    );
                }
                self.handled_ifaces.insert(iface_name.to_string());
            } else if is_local {
                let mut row = HashMap::new();
                row.insert("type".to_string(), json!("internal"));
                self.push_update("Interface", name_conditions(iface_name), row);
            }
            uuid_ref(&uuid)
        } else {
            let mut row = HashMap::new();
            row.insert("name".to_string(), json!(iface_name));
            if let Some(desired) = desired {
                row.extend(iface_row(desired));
                if let Some(db_conf) = desired.base.ovsdb.as_ref() {
                    insert_db_fields(&mut row, db_conf);
                }
                self.handled_ifaces.insert(iface_name.to_string());
            } else {
                row.insert("type".to_string(), json!(default_type));
            }
            let iface_uuid = self.new_named_uuid("iface");
            self.push_insert("Interface", &iface_uuid, row);
            named_ref(&iface_uuid)
        }
    }

    fn apply_standalone_interface(&mut self, ovs_iface: &OvsInterface) {
        let iface_name = ovs_iface.base.name.as_str();
        if self.current_iface(iface_name).is_none() {
            log::debug!(
                "Skip creating standalone OVS interface {iface_name} without \
                 a port"
            );
            return;
        }
        self.push_update(
            "Interface",
            name_conditions(iface_name),
            iface_row(ovs_iface),
        );
        if let Some(db_conf) = ovs_iface.base.ovsdb.as_ref() {
            self.apply_db_conf(
                "Interface",
                name_conditions(iface_name),
                db_conf,
            );
        }
    }

    fn delete_bridge(&mut self, bridge_name: &str) {
        let Some(bridge_uuid) = self.bridge_names.get(bridge_name).cloned()
        else {
            return;
        };
        self.open_vswitch_bridges
            .retain(|value| *value != uuid_ref(&bridge_uuid));
        self.open_vswitch_bridges_changed = true;
    }

    fn delete_interface(&mut self, iface_name: &str) {
        let Some(iface_uuid) = self.iface_names.get(iface_name).cloned() else {
            return;
        };
        let Some((port_uuid, port_entry)) = self
            .current_ports
            .iter()
            .find(|(_, port)| port.ports.contains(&iface_uuid))
            .map(|(uuid, port)| (uuid.clone(), port.clone()))
        else {
            return;
        };

        let new_iface_refs: Vec<Value> = port_entry
            .ports
            .iter()
            .filter(|uuid| **uuid != iface_uuid)
            .map(|uuid| uuid_ref(uuid))
            .collect();

        if new_iface_refs.is_empty() {
            if let Some((_, bridge_entry)) = self
                .current_bridges
                .iter()
                .find(|(_, bridge)| bridge.ports.contains(&port_uuid))
            {
                let new_port_refs: Vec<Value> = bridge_entry
                    .ports
                    .iter()
                    .filter(|uuid| **uuid != port_uuid)
                    .map(|uuid| uuid_ref(uuid))
                    .collect();
                let mut row = HashMap::new();
                row.insert("ports".to_string(), set_value(new_port_refs));
                self.push_update(
                    "Bridge",
                    name_conditions(&bridge_entry.name),
                    row,
                );
            }
        } else {
            let mut row = HashMap::new();
            row.insert("interfaces".to_string(), set_value(new_iface_refs));
            self.push_update("Port", name_conditions(&port_entry.name), row);
        }
    }

    fn apply_db_conf(
        &mut self,
        table: &str,
        conditions: Vec<OvsDbCondition>,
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
                let mut row = HashMap::new();
                row.insert(column.to_string(), json!(["map", []]));
                self.push_update(table, conditions.clone(), row);
                continue;
            }

            let mut mutations = Vec::new();
            let keys: Vec<Value> = map.keys().map(|key| json!(key)).collect();
            mutations.push(OvsDbMutation {
                column: column.to_string(),
                mutator: "delete".to_string(),
                value: set_value(keys),
            });
            let inserts: Vec<Value> = map
                .iter()
                .filter_map(|(key, value)| {
                    value.as_ref().map(|value| json!([key, value]))
                })
                .collect();
            if !inserts.is_empty() {
                mutations.push(OvsDbMutation {
                    column: column.to_string(),
                    mutator: "insert".to_string(),
                    value: json!(["map", inserts]),
                });
            }
            self.ops.push(OvsDbOperation::Mutate(OvsDbMutate {
                table: table.to_string(),
                conditions: conditions.clone(),
                mutations,
            }));
        }
    }

    fn push_insert(
        &mut self,
        table: &str,
        uuid_name: &str,
        row: HashMap<String, Value>,
    ) {
        self.ops.push(OvsDbOperation::Insert(OvsDbInsert {
            table: table.to_string(),
            uuid_name: uuid_name.to_string(),
            row,
        }));
    }

    fn push_update(
        &mut self,
        table: &str,
        conditions: Vec<OvsDbCondition>,
        row: HashMap<String, Value>,
    ) {
        self.ops.push(OvsDbOperation::Update(OvsDbUpdate {
            table: table.to_string(),
            conditions,
            row,
        }));
    }

    fn new_named_uuid(&mut self, prefix: &str) -> String {
        self.named_seq += 1;
        format!("nipart_{prefix}_{}", self.named_seq)
    }

    fn current_bridge(&self, name: &str) -> Option<&OvsDbEntry> {
        self.bridge_names
            .get(name)
            .and_then(|uuid| self.current_bridges.get(uuid))
    }

    fn current_port(&self, name: &str) -> Option<&OvsDbEntry> {
        self.port_names
            .get(name)
            .and_then(|uuid| self.current_ports.get(uuid))
    }

    fn current_iface(&self, name: &str) -> Option<&OvsDbEntry> {
        self.iface_names
            .get(name)
            .and_then(|uuid| self.current_ifaces.get(uuid))
    }
}

fn name_conditions(name: &str) -> Vec<OvsDbCondition> {
    vec![OvsDbCondition::new("name", "==", json!(name))]
}

fn uuid_ref(uuid: &str) -> Value {
    json!(["uuid", uuid])
}

fn named_ref(name: &str) -> Value {
    json!(["named-uuid", name])
}

fn set_value(items: Vec<Value>) -> Value {
    json!(["set", items])
}

fn map_value(map: &HashMap<String, Option<String>>) -> Value {
    let entries: Vec<Value> = map
        .iter()
        .filter_map(|(key, value)| {
            value.as_ref().map(|value| json!([key, value]))
        })
        .collect();
    json!(["map", entries])
}

fn insert_db_fields(
    row: &mut HashMap<String, Value>,
    db_conf: &OvsDbIfaceConfig,
) {
    if let Some(external_ids) = db_conf.external_ids.as_ref() {
        row.insert("external_ids".to_string(), map_value(external_ids));
    }
    if let Some(other_config) = db_conf.other_config.as_ref() {
        row.insert("other_config".to_string(), map_value(other_config));
    }
}

fn bridge_options_row(options: &OvsBridgeOptions) -> HashMap<String, Value> {
    let mut row = HashMap::new();
    if let Some(enabled) = options.stp.as_ref().and_then(|stp| stp.enabled) {
        row.insert("stp_enable".to_string(), json!(enabled));
    }
    if let Some(rstp) = options.rstp {
        row.insert("rstp_enable".to_string(), json!(rstp));
    }
    if let Some(mcast_snooping) = options.mcast_snooping_enable {
        row.insert("mcast_snooping_enable".to_string(), json!(mcast_snooping));
    }
    if let Some(fail_mode) = options.fail_mode.as_ref()
        && !fail_mode.is_empty()
    {
        row.insert("fail_mode".to_string(), json!(fail_mode));
    }
    if let Some(datapath) = options.datapath.as_ref()
        && !datapath.is_empty()
    {
        row.insert("datapath_type".to_string(), json!(datapath));
    }
    row
}

fn vlan_row(vlan_conf: &BridgeVlanConfig) -> HashMap<String, Value> {
    let mut row = HashMap::new();
    let mode = vlan_conf.mode.or_else(|| {
        vlan_conf.trunk_tags.as_ref().map(|_| BridgeVlanMode::Trunk)
    });
    let mode_str = mode.map(|mode| mode.to_string());
    row.insert(
        "vlan_mode".to_string(),
        optional_string(mode_str.as_deref()),
    );

    let effective_tag = if mode == Some(BridgeVlanMode::Trunk) {
        if vlan_conf.enable_native == Some(true) {
            vlan_conf.tag.filter(|tag| *tag != 0)
        } else {
            None
        }
    } else {
        vlan_conf.tag.filter(|tag| *tag != 0)
    };
    row.insert(
        "tag".to_string(),
        optional_number(effective_tag.map(u64::from)),
    );

    let trunks = if mode == Some(BridgeVlanMode::Trunk) {
        vlan_conf
            .trunk_tags
            .as_ref()
            .map(|tags| expand_trunk_tags(tags))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    row.insert(
        "trunks".to_string(),
        set_value(trunks.into_iter().map(|id| json!(id)).collect()),
    );
    row
}

fn bond_row(bond_conf: &nipart::OvsBridgeBondConfig) -> HashMap<String, Value> {
    let mut row = HashMap::new();
    if let Some(bond_mode) = bond_conf.mode.as_ref() {
        let (lacp, mode) = match bond_mode {
            OvsBridgeBondMode::Lacp => (Some("active"), None),
            OvsBridgeBondMode::BalanceTcp => {
                (Some("active"), Some("balance-tcp"))
            }
            OvsBridgeBondMode::ActiveBackup => {
                (Some("off"), Some("active-backup"))
            }
            OvsBridgeBondMode::BalanceSlb => (Some("off"), Some("balance-slb")),
            _ => (None, None),
        };
        row.insert("lacp".to_string(), optional_string(lacp));
        row.insert("bond_mode".to_string(), optional_string(mode));
    }
    if let Some(bond_updelay) = bond_conf.bond_updelay {
        row.insert("bond_updelay".to_string(), json!(bond_updelay));
    }
    if let Some(bond_downdelay) = bond_conf.bond_downdelay {
        row.insert("bond_downdelay".to_string(), json!(bond_downdelay));
    }
    row
}

fn iface_row(ovs_iface: &OvsInterface) -> HashMap<String, Value> {
    let mut row = HashMap::new();
    let (iface_type, options) = if let Some(patch_conf) =
        ovs_iface.patch.as_ref()
    {
        (
            "patch",
            json!(["map", [["peer", patch_conf.peer.as_str()]]]),
        )
    } else if let Some(dpdk_conf) = ovs_iface.dpdk.as_ref() {
        let mut options: Vec<Value> = Vec::new();
        options.push(json!(["dpdk-devargs", dpdk_conf.devargs.as_str()]));
        if let Some(rx_queue) = dpdk_conf.rx_queue {
            options.push(json!(["n_rxq", rx_queue.to_string()]));
        }
        if let Some(n_rxq_desc) = dpdk_conf.n_rxq_desc {
            options.push(json!(["n_rxq_desc", n_rxq_desc.to_string()]));
        }
        if let Some(n_txq_desc) = dpdk_conf.n_txq_desc {
            options.push(json!(["n_txq_desc", n_txq_desc.to_string()]));
        }
        if let Some(lsc_interrupt) = dpdk_conf.lsc_interrupt {
            options
                .push(json!(["dpdk-lsc-interrupt", lsc_interrupt.to_string()]));
        }
        ("dpdk", json!(["map", options]))
    } else {
        ("internal", json!(["map", []]))
    };
    row.insert("type".to_string(), json!(iface_type));
    row.insert("options".to_string(), options);
    if let Some(mtu) = ovs_iface.base.mtu {
        row.insert("mtu_request".to_string(), json!(mtu));
    }
    row
}

fn optional_string(value: Option<&str>) -> Value {
    match value {
        Some(value) if !value.is_empty() => json!(value),
        _ => json!(["set", []]),
    }
}

fn optional_number(value: Option<u64>) -> Value {
    match value {
        Some(value) => json!(value),
        None => json!(["set", []]),
    }
}

fn expand_trunk_tags(trunk_tags: &[BridgeVlanTrunkTag]) -> Vec<u16> {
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
    ids
}

#[cfg(test)]
mod tests {
    use nipart::{BridgeVlanRange, OvsBridgeBondConfig};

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
        assert_eq!(expand_trunk_tags(&tags), vec![1, 3, 10, 11, 12]);
    }

    #[test]
    fn test_vlan_access_row() {
        let mut vlan = BridgeVlanConfig::default();
        vlan.mode = Some(BridgeVlanMode::Access);
        vlan.tag = Some(7);
        let row = vlan_row(&vlan);
        assert_eq!(row.get("vlan_mode"), Some(&json!("access")));
        assert_eq!(row.get("tag"), Some(&json!(7)));
        assert_eq!(row.get("trunks"), Some(&json!(["set", []])));
    }

    #[test]
    fn test_vlan_trunk_row() {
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
        let row = vlan_row(&vlan);
        assert_eq!(row.get("vlan_mode"), Some(&json!("trunk")));
        assert_eq!(row.get("tag"), Some(&json!(5)));
        assert_eq!(row.get("trunks"), Some(&json!(["set", [1, 10, 11, 12]])));
    }

    #[test]
    fn test_bond_row() {
        let mut bond = OvsBridgeBondConfig::default();
        bond.mode = Some(OvsBridgeBondMode::BalanceTcp);
        bond.bond_updelay = Some(100);
        let row = bond_row(&bond);
        assert_eq!(row.get("lacp"), Some(&json!("active")));
        assert_eq!(row.get("bond_mode"), Some(&json!("balance-tcp")));
        assert_eq!(row.get("bond_updelay"), Some(&json!(100)));
    }

    #[test]
    fn test_iface_patch_row() {
        let mut iface = OvsInterface::default();
        iface.base.name = "patch0".to_string();
        let mut patch = nipart::OvsPatchConfig::default();
        patch.peer = "patch1".to_string();
        iface.patch = Some(patch);
        let row = iface_row(&iface);
        assert_eq!(row.get("type"), Some(&json!("patch")));
        assert_eq!(
            row.get("options"),
            Some(&json!(["map", [["peer", "patch1"]]]))
        );
    }
}
