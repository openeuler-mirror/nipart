// SPDX-License-Identifier: Apache-2.0

use serde::{Deserialize, Serialize};

use crate::{
    CUR_SCHEMA_VERSION, DnsResolver, ErrorKind, Interfaces,
    JsonDisplayHideSecrets, NipartError, NipartWaitOnline, OvsDbGlobalConfig,
    RouteRules, Routes,
};

#[derive(
    Clone, Debug, PartialEq, Eq, Deserialize, Serialize, JsonDisplayHideSecrets,
)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct NetworkState {
    /// Please set it to 1 explicitly
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    /// Description for the whole desire state.
    pub description: Option<String>,
    /// Daemon wait-online configuration, if undefined, wait IPv4 or IPv6
    /// default gateway been set on a carrier-up interface or previous saved
    /// configuration. If defined, override previous saved configuration.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        rename = "wait-online"
    )]
    pub wait_online: Option<NipartWaitOnline>,
    /// Routes
    #[serde(default)]
    pub routes: Routes,
    /// Route rules
    #[serde(
        default,
        rename = "route-rules",
        skip_serializing_if = "RouteRules::is_empty"
    )]
    pub route_rules: RouteRules,
    /// DNS resolver configuration
    #[serde(
        default,
        rename = "dns-resolver",
        skip_serializing_if = "DnsResolver::is_empty"
    )]
    pub dns_resolver: DnsResolver,
    /// Network interfaces
    #[serde(default, rename = "interfaces")]
    pub ifaces: Interfaces,
    /// OpenvSwitch global database configuration.
    #[serde(
        default,
        rename = "ovs-db",
        skip_serializing_if = "Option::is_none"
    )]
    pub ovsdb: Option<OvsDbGlobalConfig>,
}

impl Default for NetworkState {
    fn default() -> Self {
        Self {
            version: Some(CUR_SCHEMA_VERSION),
            description: None,
            wait_online: None,
            ifaces: Default::default(),
            routes: Default::default(),
            route_rules: Default::default(),
            dns_resolver: Default::default(),
            ovsdb: None,
        }
    }
}

impl NetworkState {
    /// Secret hidden by nipart
    pub const HIDE_SECRET_STR: &str = "<_hidden_>";
    /// Nipart cannot retrieve secret
    pub const UNKNOWN_SECRET_STR: &str = "<_unknown_>";

    /// Return a network state with secrets only leaving self without any
    /// secrets(replaced by [Self::HIDE_SECRET_STR].
    pub fn hide_secrets(&mut self) {
        self.ifaces.hide_secrets();
    }

    /// Validate schema level constraints of the state.
    pub(crate) fn validate(&self) -> Result<(), NipartError> {
        self.dns_resolver.validate()
    }

    /// Return a network state with secrets only leaving self without any
    /// secrets.
    pub fn extract_secrets(&mut self) -> Result<Self, NipartError> {
        let original = self.clone();
        // Secrets only exist in interfaces for now, so the returned state only
        // carries interface secrets (plus the schema version). Copying
        // the unchanged non-interface sections into the root-owned
        // secrets file would let a stale copy override a later manual
        // edit of `applied.yml`, e.g. disabling the DNS cache.
        self.ifaces.hide_secrets();
        Ok(Self {
            ifaces: original.ifaces.gen_diff(&self.ifaces)?,
            ..Default::default()
        })
    }

    pub fn is_empty(&self) -> bool {
        self == &Self {
            version: self.version,
            ..Default::default()
        } || (self.ifaces.is_empty()
            && self.routes.is_empty()
            && self.route_rules.is_empty()
            && self.wait_online.is_none()
            && self.dns_resolver.is_empty()
            && self.ovsdb.as_ref().is_none_or(|o| o.is_none()))
    }

    pub fn new() -> Self {
        Self::default()
    }

    // TODO(Gris): Use `rmsd-yml` to show error location in YAML.
    /// Wrapping function of [rmsd_yaml::from_str()] with error mapped to
    /// [NipartError].
    pub fn new_from_yaml(net_state_yaml: &str) -> Result<Self, NipartError> {
        match rmsd_yaml::from_str(net_state_yaml) {
            Ok(s) => Ok(s),
            Err(e) => Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!("Invalid YAML string: {e}"),
            )),
        }
    }
}
