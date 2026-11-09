// SPDX-License-Identifier: Apache-2.0

use nipart::{
    NetworkState, NipartApplyOption, NipartError, NipartInterface,
    NipartPluginClient, NipartPluginInfo, NipartQueryOption,
    NipartWifiConnectErrorOption, NipartWifiControl, NipartWifiScanOption,
    WifiScanResult,
};

#[derive(Debug, Clone)]
pub(crate) struct NipartDaemonPlugin {
    pub(crate) name: String,
    pub(crate) plugin_info: NipartPluginInfo,
    pub(crate) socket_path: String,
}

impl NipartDaemonPlugin {
    const WIFI_IFACE_TYPES: [nipart::InterfaceType; 2] = [
        nipart::InterfaceType::WifiCfg,
        nipart::InterfaceType::WifiPhy,
    ];

    pub(crate) fn is_wifi_plugin(&self) -> bool {
        self.plugin_info
            .iface_types
            .iter()
            .any(|t| Self::WIFI_IFACE_TYPES.contains(t))
    }
    // TODO(Gris Ge):
    // * Timeout
    // * Ignore failure of plugins
    pub(crate) async fn query_network_state(
        &self,
        opt: &NipartQueryOption,
        cur_net_state: &NetworkState,
    ) -> Result<NetworkState, NipartError> {
        let mut cli = NipartPluginClient::new(&self.socket_path).await?;
        cli.query_network_state(opt.clone(), cur_net_state).await
    }

    // TODO(Gris Ge):
    // * Timeout
    // * Ignore failure of plugins
    pub(crate) async fn apply_network_state(
        &self,
        apply_state: &NetworkState,
        opt: &NipartApplyOption,
    ) -> Result<(), NipartError> {
        let mut new_state = NetworkState::new();
        new_state.ovsdb = apply_state.ovsdb.clone();
        // Include only interfaces supported by plugin. Interfaces carrying
        // OVS database settings are included so the OVS plugin can apply them
        // even when the interface type is owned by another plugin.
        for iface in apply_state.ifaces.iter() {
            if self.plugin_info.iface_types.contains(iface.iface_type())
                || iface.base_iface().ovsdb.is_some()
            {
                new_state.ifaces.push(iface.clone());
            }
        }
        if new_state.is_empty() {
            log::trace!("No state require {} to apply", self.name);
            Ok(())
        } else {
            log::trace!(
                "Plugin {} apply_network_state {}",
                self.name,
                new_state
            );

            let mut cli = NipartPluginClient::new(&self.socket_path).await?;
            cli.apply_network_state(new_state, opt.clone()).await
        }
    }

    pub(crate) async fn wifi_scan(
        &self,
        opt: &NipartWifiScanOption,
    ) -> Result<Vec<WifiScanResult>, NipartError> {
        let mut cli = NipartPluginClient::new(&self.socket_path).await?;
        cli.wifi_scan(opt.clone()).await
    }

    pub(crate) async fn wifi_control(
        &self,
        control: NipartWifiControl,
    ) -> Result<(), NipartError> {
        let mut cli = NipartPluginClient::new(&self.socket_path).await?;
        cli.wifi_control(control).await
    }

    pub(crate) async fn wifi_connect_error(
        &self,
        opt: &NipartWifiConnectErrorOption,
    ) -> Result<(), NipartError> {
        let mut cli = NipartPluginClient::new(&self.socket_path).await?;
        cli.wifi_connect_error(opt.clone()).await
    }

    pub(crate) async fn system_resume(&self) -> Result<(), NipartError> {
        let mut cli = NipartPluginClient::new(&self.socket_path).await?;
        cli.system_resume().await
    }
}
