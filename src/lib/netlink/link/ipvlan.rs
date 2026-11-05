// SPDX-License-Identifier: Apache-2.0

// This file is based on the work of nispor project
// (https://github.com/nispor/nispor) and nmstate project
// (https://nmstate.io/) which are under license of Apache 2.0.

use rtnetlink::{
    Handle, LinkIpVlan, LinkMessageBuilder,
    packet_route::link::{
        InfoData, InfoIpVlan, IpVlanFlags as NlIpVlanFlags,
        IpVlanMode as NlIpVlanMode,
    },
};

use super::get_iface_index;
use crate::{
    ErrorKind, IpVlanConfig, IpVlanInterface, IpVlanMode, NipartError,
};

impl From<NlIpVlanMode> for IpVlanMode {
    fn from(value: NlIpVlanMode) -> Self {
        match value {
            NlIpVlanMode::L2 => Self::L2,
            NlIpVlanMode::L3 => Self::L3,
            NlIpVlanMode::L3S => Self::L3S,
            value => {
                log::warn!("Unknown IPVLAN mode {value:?}, using l3");
                Self::L3
            }
        }
    }
}

impl From<IpVlanMode> for NlIpVlanMode {
    fn from(value: IpVlanMode) -> Self {
        match value {
            IpVlanMode::L2 => Self::L2,
            IpVlanMode::L3 => Self::L3,
            IpVlanMode::L3S => Self::L3S,
        }
    }
}

pub(crate) fn parse_ipvlan(data: &InfoData) -> Option<IpVlanConfig> {
    let InfoData::IpVlan(nlas) = data else {
        return None;
    };
    let mut config = IpVlanConfig {
        base_iface: Some(String::new()),
        mode: Some(IpVlanMode::L3),
        private: Some(false),
        vepa: Some(false),
    };
    for nla in nlas {
        match nla {
            InfoIpVlan::Mode(mode) => {
                config.mode = Some((*mode).into());
            }
            InfoIpVlan::Flags(flags) => {
                config.private = Some(flags.contains(NlIpVlanFlags::Private));
                config.vepa = Some(flags.contains(NlIpVlanFlags::Vepa));
            }
            _ => (),
        }
    }
    Some(config)
}

fn ipvlan_flags(config: &IpVlanConfig) -> Option<NlIpVlanFlags> {
    if config.private.is_none() && config.vepa.is_none() {
        return None;
    }
    let mut flags = NlIpVlanFlags::empty();
    if config.private == Some(true) {
        flags |= NlIpVlanFlags::Private;
    }
    if config.vepa == Some(true) {
        flags |= NlIpVlanFlags::Vepa;
    }
    Some(flags)
}

/// Build the link message of an IPVLAN interface. The caller applies the
/// resulting messages through [rtnetlink].
pub(crate) async fn ipvlan_link_builder(
    handle: &Handle,
    iface: &IpVlanInterface,
    cur_iface: Option<&IpVlanInterface>,
) -> Result<LinkMessageBuilder<LinkIpVlan>, NipartError> {
    let name = iface.base.name.as_str();

    if cur_iface.is_none() {
        let Some(config) = iface.ipvlan.as_ref() else {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!("IPVLAN {name} requires `ipvlan` configuration"),
            ));
        };
        let base_iface = config.base_iface.as_deref().unwrap_or_default();
        if base_iface.is_empty() {
            return Err(NipartError::new(
                ErrorKind::InvalidArgument,
                format!("IPVLAN {name} requires `ipvlan.base-iface`"),
            ));
        }
        let base_index = get_iface_index(handle, base_iface).await?;
        let mode = config.mode.unwrap_or_default();
        let mut builder = LinkIpVlan::new(name, base_index, mode.into());
        if let Some(flags) = ipvlan_flags(config) {
            builder = builder.flag(flags);
        }
        return Ok(builder);
    }

    let index = get_iface_index(handle, name).await?;
    // The base interface cannot be changed, so only the mode and flags are
    // sent. RTM_NEWLINK is required for the kernel to process IFLA_INFO_DATA.
    let mut builder = LinkMessageBuilder::<LinkIpVlan>::new(name).index(index);
    if let Some(config) = iface.ipvlan.as_ref() {
        if let Some(mode) = config.mode {
            builder = builder.mode(mode.into());
        }
        if let Some(flags) = ipvlan_flags(config) {
            builder = builder.flag(flags);
        }
    }
    Ok(builder)
}
