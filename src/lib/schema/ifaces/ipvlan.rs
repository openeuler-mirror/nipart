// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nmstate project(https://nmstate.io/) which
// is under license of Apache 2.0, authors of original file
// (rust/src/lib/ifaces/ipvlan.rs) are:
//  * Fernando Fernandez Mancera <ffmancera@riseup.net>

use serde::{Deserialize, Serialize};

use crate::{
    BaseInterface, ErrorKind, InterfaceType, JsonDisplay, NipartError,
    NipartInterface,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplay)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
/// Linux kernel IPVLAN interface. The example YAML output of a
/// [crate::NetworkState] with an IPVLAN interface would be:
/// ```yaml
/// ---
/// interfaces:
///   - name: ipvlan0
///     type: ipvlan
///     state: up
///     ipvlan:
///       base-iface: eth1
///       mode: l3
///       private: true
/// ```
pub struct IpVlanInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ipvlan: Option<IpVlanConfig>,
}

impl IpVlanInterface {
    pub fn new(name: String, ipvlan: IpVlanConfig) -> Self {
        Self {
            base: BaseInterface {
                name,
                iface_type: InterfaceType::IpVlan,
                ..Default::default()
            },
            ipvlan: Some(ipvlan),
        }
    }
}

impl Default for IpVlanInterface {
    fn default() -> Self {
        Self {
            base: BaseInterface {
                iface_type: InterfaceType::IpVlan,
                ..Default::default()
            },
            ipvlan: None,
        }
    }
}

impl NipartInterface for IpVlanInterface {
    fn base_iface(&self) -> &BaseInterface {
        &self.base
    }

    fn base_iface_mut(&mut self) -> &mut BaseInterface {
        &mut self.base
    }

    fn is_virtual(&self) -> bool {
        true
    }

    fn parent(&self) -> Option<&str> {
        self.ipvlan
            .as_ref()
            .and_then(|conf| conf.base_iface.as_deref())
            .filter(|base_iface| !base_iface.is_empty())
    }

    /// * `ipvlan` configuration is mandatory for creating new IPVLAN.
    /// * `ipvlan.base-iface` is mandatory for creating new IPVLAN.
    /// * `private` and `vepa` cannot be enabled at the same time.
    /// * Missing properties are filled from the current state.
    fn sanitize(
        &self,
        current: Option<&Self>,
        for_save: &mut Self,
        for_apply: &mut Self,
        _for_verify: &mut Self,
        merged: &mut Self,
    ) -> Result<(), NipartError> {
        let desired = self;

        if desired.is_absent() {
            return Ok(());
        }

        if desired.ipvlan.is_none() && current.is_none() {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "`ipvlan` configuration is mandatory for creating new \
                     IPVLAN {}",
                    desired.name()
                ),
            ));
        }

        if current.is_none()
            && let Some(des_conf) = desired.ipvlan.as_ref()
            && des_conf
                .base_iface
                .as_deref()
                .unwrap_or_default()
                .is_empty()
        {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "`ipvlan.base-iface` is mandatory for creating new IPVLAN \
                     {}",
                    desired.name()
                ),
            ));
        }

        if let Some(des_conf) = desired.ipvlan.as_ref()
            && des_conf.private == Some(true)
            && des_conf.vepa == Some(true)
        {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "Both `ipvlan.private` and `ipvlan.vepa` cannot be \
                     enabled at the same time for interface {}",
                    desired.name()
                ),
            ));
        }

        let cur_conf = current.and_then(|cur| cur.ipvlan.as_ref());
        let des_private = desired.ipvlan.as_ref().and_then(|conf| conf.private);
        let des_vepa = desired.ipvlan.as_ref().and_then(|conf| conf.vepa);
        if let Some(cur_conf) = cur_conf {
            for conf in [for_apply.ipvlan.as_mut(), for_save.ipvlan.as_mut()]
                .into_iter()
                .flatten()
            {
                if conf.base_iface.as_deref().unwrap_or_default().is_empty() {
                    conf.base_iface.clone_from(&cur_conf.base_iface);
                }
                if conf.mode.is_none() {
                    conf.mode = cur_conf.mode;
                }
                if conf.private.is_none() {
                    conf.private = cur_conf.private;
                }
                if conf.vepa.is_none() {
                    conf.vepa = cur_conf.vepa;
                }
            }
        }

        // Enabling one flag implies disabling the other one, the kernel
        // refuses to enable both at the same time.
        if des_private == Some(true) {
            for conf in [
                for_apply.ipvlan.as_mut(),
                for_save.ipvlan.as_mut(),
                merged.ipvlan.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                conf.vepa = Some(false);
            }
        }
        if des_vepa == Some(true) {
            for conf in [
                for_apply.ipvlan.as_mut(),
                for_save.ipvlan.as_mut(),
                merged.ipvlan.as_mut(),
            ]
            .into_iter()
            .flatten()
            {
                conf.private = Some(false);
            }
        }

        if let Some(conf) = merged.ipvlan.as_mut()
            && let Some(cur_conf) = cur_conf
        {
            if conf.base_iface.as_deref().unwrap_or_default().is_empty() {
                conf.base_iface.clone_from(&cur_conf.base_iface);
            }
            if conf.mode.is_none() {
                conf.mode = cur_conf.mode;
            }
            if conf.private.is_none() {
                conf.private = cur_conf.private;
            }
            if conf.vepa.is_none() {
                conf.vepa = cur_conf.vepa;
            }
        }

        Ok(())
    }

    /// Include `base-iface` as context when the IPVLAN configuration changed.
    fn include_diff_context(&mut self, desired: &Self, current: &Self) {
        let diff = self;
        if let Some(des_conf) = desired.ipvlan.as_ref()
            && let Some(cur_conf) = current.ipvlan.as_ref()
            && des_conf != cur_conf
        {
            let mut diff_conf = des_conf.clone();
            if diff_conf.base_iface.is_none() {
                diff_conf.base_iface.clone_from(&cur_conf.base_iface);
            }
            diff.ipvlan = Some(diff_conf);
        }
    }

    /// The kernel cannot move an existing IPVLAN to another base interface,
    /// delete and recreate the interface instead.
    fn need_delete_before_change(&self, current: &Self) -> bool {
        let desired = self;
        if let Some(des) = desired.ipvlan.as_ref()
            && let Some(cur) = current.ipvlan.as_ref()
        {
            let des_base = des.base_iface.as_deref().unwrap_or_default();
            let cur_base = cur.base_iface.as_deref().unwrap_or_default();
            if !des_base.is_empty()
                && !cur_base.is_empty()
                && des_base != cur_base
            {
                return true;
            }
        }
        false
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default, JsonDisplay,
)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
pub struct IpVlanConfig {
    /// The parent interface used by the IPVLAN interface. Changing it on an
    /// existing IPVLAN interface will cause the interface to be deleted and
    /// recreated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_iface: Option<String>,
    /// IPVLAN operation mode, `l2`, `l3` or `l3s`. Default to `l3`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub mode: Option<IpVlanMode>,
    /// Whether the IPVLAN is in private mode.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub private: Option<bool>,
    /// Whether the IPVLAN is in VEPA mode.
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_bool_or_string"
    )]
    pub vepa: Option<bool>,
}

#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default,
)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum IpVlanMode {
    /// Deserialize and serialize from/to `l2`.
    L2,
    /// Deserialize and serialize from/to `l3`.
    #[default]
    L3,
    #[serde(rename = "l3s")]
    /// Deserialize and serialize from/to `l3s`.
    L3S,
}

impl std::fmt::Display for IpVlanMode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}",
            match self {
                Self::L2 => "l2",
                Self::L3 => "l3",
                Self::L3S => "l3s",
            }
        )
    }
}
