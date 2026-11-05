// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nmstate project(https://nmstate.io/) which
// is under license of Apache 2.0, authors of original file are:
//  * Gris Ge <fge@redhat.com>
//  * Fernando Fernandez Mancera <ffmancera@riseup.net>
//  * Ales Musil <amusil@redhat.com>
//  * Jan Vaclav <jvaclav@redhat.com>

use serde::{Deserialize, Serialize};

use crate::{
    BaseInterface, InterfaceType, JsonDisplay, NipartError, NipartInterface,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonDisplay)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
#[non_exhaustive]
/// OpenvSwitch Internal Interface
pub struct OvsInterface {
    #[serde(flatten)]
    pub base: BaseInterface,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub patch: Option<OvsPatchConfig>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub dpdk: Option<OvsDpdkConfig>,
}

impl OvsInterface {
    pub fn new(base: BaseInterface) -> Self {
        Self {
            base,
            patch: None,
            dpdk: None,
        }
    }

    pub(crate) fn new_with_name_and_ctrl(name: &str, ctrl_name: &str) -> Self {
        let base = BaseInterface {
            name: name.to_string(),
            iface_type: InterfaceType::OvsInterface,
            controller: Some(ctrl_name.to_string()),
            controller_type: Some(InterfaceType::OvsBridge),
            ..Default::default()
        };
        Self::new(base)
    }

    #[allow(dead_code)]
    pub(crate) fn is_ovs_patch_port(&self) -> bool {
        self.patch.is_some()
    }
}

impl Default for OvsInterface {
    fn default() -> Self {
        Self {
            base: BaseInterface {
                iface_type: InterfaceType::OvsInterface,
                ..Default::default()
            },
            patch: None,
            dpdk: None,
        }
    }
}

impl NipartInterface for OvsInterface {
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
        _for_save: &mut Self,
        _for_apply: &mut Self,
        _for_verify: &mut Self,
        _merged: &mut Self,
    ) -> Result<(), NipartError> {
        Ok(())
    }
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsPatchConfig {
    pub peer: String,
}

#[derive(
    Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, JsonDisplay,
)]
#[serde(deny_unknown_fields)]
#[non_exhaustive]
pub struct OvsDpdkConfig {
    pub devargs: String,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_u32_or_string",
        alias = "n_rxq",
        rename = "rx-queue"
    )]
    /// Deserialize and serialize from/to `rx-queue`. You may also use
    /// OVS terminology `n_rxq` for this property.
    pub rx_queue: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    /// Specifies the rx queue size (number rx descriptors) for dpdk ports.
    /// Must be power of 2 in the range of 1 to 4096.
    pub n_rxq_desc: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_u32_or_string"
    )]
    /// Specifies the tx queue size (number tx descriptors) for dpdk ports.
    /// Must be power of 2 in the range of 1 to 4096.
    pub n_txq_desc: Option<u32>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        deserialize_with = "crate::deserializer::option_bool_or_string",
        rename = "lsc-interrupt",
        alias = "dpdk-lsc-interrupt"
    )]
    /// Configures the Link State Change (LSC) detection mode for dpdk ports.
    pub lsc_interrupt: Option<bool>,
}
