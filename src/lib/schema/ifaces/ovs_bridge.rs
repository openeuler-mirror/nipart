// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nmstate project(https://nmstate.io/) which
// is under license of Apache 2.0, authors of original file are:
//  * Gris Ge <fge@redhat.com>
//  * Fernando Fernandez Mancera <ffmancera@riseup.net>
//  * Ales Musil <amusil@redhat.com>
//  * Jan Vaclav <jvaclav@redhat.com>

use serde::{Deserialize, Deserializer, Serialize, de};

use crate::{
    BaseInterface, BridgeVlanConfig, ErrorKind, InterfaceType, JsonDisplay,
    LinuxBridgeStpOptions, NipartError, NipartInterface, OvsDbIfaceConfig,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplay)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
/// OpenvSwitch Bridge
pub struct OvsBridgeInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bridge: Option<OvsBridgeConfig>,
}

impl OvsBridgeInterface {
    pub(crate) fn change_port_name(
        &mut self,
        org_port_name: &str,
        new_port_name: String,
    ) -> Result<(), NipartError> {
        if let Some(br_conf) = self.bridge.as_mut()
            && let Some(ports) = br_conf.ports.as_mut()
        {
            for port in ports.iter_mut() {
                if port.name == org_port_name {
                    port.name = new_port_name;
                    return Ok(());
                }
                if let Some(bond_conf) = port.bond.as_mut()
                    && let Some(bond_ports) = bond_conf.ports.as_mut()
                {
                    for bond_port in bond_ports {
                        if bond_port.name == org_port_name {
                            bond_port.name = new_port_name;
                            return Ok(());
                        }
                    }
                }
            }
        }
        Err(NipartError::new(
            ErrorKind::InvalidArgument,
            format!(
                "Port {} not found in OVS bridge {}",
                org_port_name,
                self.base.name.as_str()
            ),
        ))
    }

    pub fn new(base: BaseInterface, bridge: Option<OvsBridgeConfig>) -> Self {
        Self { base, bridge }
    }

    #[allow(dead_code)]
    pub(crate) fn port_confs(&self) -> Vec<&OvsBridgePortConfig> {
        self.bridge
            .as_ref()
            .and_then(|br_conf| br_conf.ports.as_ref())
            .map(|ports| ports.iter().collect())
            .unwrap_or_default()
    }

    pub(crate) fn sort_ports(&mut self) {
        if let Some(br_conf) = self.bridge.as_mut()
            && let Some(port_confs) = br_conf.ports.as_mut()
        {
            port_confs
                .sort_unstable_by_key(|p| (p.bond.is_some(), p.name.clone()));
            for port_conf in port_confs {
                if let Some(bond_conf) = port_conf.bond.as_mut() {
                    bond_conf.sort_ports();
                }
            }
        }
    }
}

impl Default for OvsBridgeInterface {
    fn default() -> Self {
        Self {
            base: BaseInterface {
                iface_type: InterfaceType::OvsBridge,
                ..Default::default()
            },
            bridge: None,
        }
    }
}

impl NipartInterface for OvsBridgeInterface {
    fn base_iface(&self) -> &BaseInterface {
        &self.base
    }

    fn base_iface_mut(&mut self) -> &mut BaseInterface {
        &mut self.base
    }

    fn is_virtual(&self) -> bool {
        true
    }

    fn hide_secrets(&mut self) {}

    fn sanitize(
        &self,
        _current: Option<&Self>,
        for_save: &mut Self,
        for_apply: &mut Self,
        for_verify: &mut Self,
        merged: &mut Self,
    ) -> Result<(), NipartError> {
        for iface in [for_save, for_apply, for_verify, merged] {
            iface.sort_ports();
        }
        Ok(())
    }

    fn include_diff_context(&mut self, _desired: &Self, _current: &Self) {
        // TODO(Gris Ge): Include full port config if any changed
    }

    fn include_revert_context(&mut self, _desired: &Self, _pre_apply: &Self) {
        // TODO(Gris Ge): Include full port config if any changed
    }

    fn ports(&self) -> Option<Vec<&str>> {
        if let Some(br_conf) = &self.bridge
            && let Some(port_confs) = &br_conf.ports
        {
            let mut port_names = Vec::new();
            for port_conf in port_confs {
                if let Some(bond_conf) = &port_conf.bond {
                    port_names.extend(bond_conf.ports());
                } else {
                    port_names.push(port_conf.name.as_str());
                }
            }
            return Some(port_names);
        }
        None
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsBridgeConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Only validate for applying, when set to `true`, extra OVS patch ports
    /// will not fail the verification. Default is false.
    pub allow_extra_patch_ports: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Only validate for applying, when set to `true`, ignore extra ports
    /// attached to the bridge. Default is false.
    pub allow_extra_ports: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub options: Option<OvsBridgeOptions>,
    /// Serialize to 'port'. Deserialize from `port` or `ports`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "port",
        alias = "ports"
    )]
    pub ports: Option<Vec<OvsBridgePortConfig>>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsBridgeOptions {
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "ovs_stp_deserializer"
    )]
    pub stp: Option<OvsBridgeStpOptions>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub rstp: Option<bool>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    /// Deserialize and serialize from/to `mcast-snooping-enable`.
    pub mcast_snooping_enable: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Deserialize and serialize from/to `fail-mode`.
    pub fail_mode: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    /// Set to `netdev` for DPDK.
    /// Deserialize and serialize from/to `datapath`.
    pub datapath: Option<String>,
}

pub type OvsBridgeStpOptions = LinuxBridgeStpOptions;

impl OvsBridgeStpOptions {
    pub fn new_enabled(enabled: bool) -> Self {
        Self {
            enabled: Some(enabled),
            ..Default::default()
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsBridgePortConfig {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none", rename = "ovs-db")]
    /// Settings for the OVS `Port` table. For OVS bonds, these settings are
    /// shown under `link-aggregation.ovs-db`.
    pub ovsdb: Option<OvsDbIfaceConfig>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "link-aggregation",
        alias = "bond"
    )]
    pub bond: Option<OvsBridgeBondConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub vlan: Option<BridgeVlanConfig>,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsBridgeBondConfig {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<OvsBridgeBondMode>,
    /// Serialize to 'port'. Deserialize from `port` or `ports`.
    #[serde(
        skip_serializing_if = "Option::is_none",
        rename = "port",
        alias = "ports"
    )]
    pub ports: Option<Vec<OvsBridgeBondPortConfig>>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_u32_or_string",
        rename = "bond-downdelay"
    )]
    pub bond_downdelay: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_u32_or_string",
        rename = "bond-updelay"
    )]
    pub bond_updelay: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none", rename = "ovs-db")]
    pub ovsdb: Option<OvsDbIfaceConfig>,
}

impl OvsBridgeBondConfig {
    pub fn ports(&self) -> Vec<&str> {
        self.ports
            .as_ref()
            .map(|ports| ports.iter().map(|p| p.name.as_str()).collect())
            .unwrap_or_default()
    }

    pub(crate) fn sort_ports(&mut self) {
        if let Some(ports) = self.ports.as_mut() {
            ports.sort_unstable_by_key(|p| p.name.clone());
        }
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsBridgeBondPortConfig {
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplay)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
#[derive(Default)]
pub enum OvsBridgeBondMode {
    /// Deserialize and serialize from/to `active-backup`.
    ActiveBackup,
    /// Deserialize and serialize from/to `balance-slb`.
    #[default]
    BalanceSlb,
    /// Deserialize and serialize from/to `balance-tcp`.
    BalanceTcp,
    /// Deserialize and serialize from/to `lacp`.
    Lacp,
}

impl std::str::FromStr for OvsBridgeBondMode {
    type Err = NipartError;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "active-backup" => Ok(Self::ActiveBackup),
            "balance-slb" => Ok(Self::BalanceSlb),
            "balance-tcp" => Ok(Self::BalanceTcp),
            "lacp" => Ok(Self::Lacp),
            _ => Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!("Unsupported OVS Bond mode {value}"),
            )),
        }
    }
}

impl TryFrom<&str> for OvsBridgeBondMode {
    type Error = NipartError;

    fn try_from(value: &str) -> Result<Self, Self::Error> {
        std::str::FromStr::from_str(value)
    }
}

fn ovs_stp_deserializer<'de, D>(
    deserializer: D,
) -> Result<Option<OvsBridgeStpOptions>, D::Error>
where
    D: Deserializer<'de>,
{
    let v = serde_json::Value::deserialize(deserializer)?;

    match v {
        serde_json::Value::Bool(enabled) => {
            Ok(Some(OvsBridgeStpOptions::new_enabled(enabled)))
        }
        serde_json::Value::String(v) => match v.to_lowercase().as_str() {
            "1" | "true" | "yes" | "on" | "y" => {
                Ok(Some(OvsBridgeStpOptions::new_enabled(true)))
            }
            "0" | "false" | "no" | "off" | "n" => {
                Ok(Some(OvsBridgeStpOptions::new_enabled(false)))
            }
            _ => Err(de::Error::custom(
                "Need to be boolean: 1|0|true|false|yes|no|on|off|y|n",
            )),
        },
        serde_json::Value::Object(_) => Ok(Some(
            OvsBridgeStpOptions::deserialize(v)
                .map_err(serde::de::Error::custom)?,
        )),
        _ => Err(de::Error::custom(
            "Need to be boolean or map like {enabled: true}",
        )),
    }
}
