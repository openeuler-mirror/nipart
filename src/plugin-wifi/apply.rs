// SPDX-License-Identifier: Apache-2.0

use std::{
    collections::{HashMap, HashSet},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

use nipart::{
    ErrorKind, Interface, InterfaceType, NipartError, NipartInterface,
    NipartWifiControl, WifiConfig,
};
use shuli_wifi::{
    KnownBss as ShuliKnownBss, NetworkConfig as ShuliNetworkConfig,
    NetworkConfigHints as ShuliNetworkConfigHints, WifiClient,
    WifiConfig as ShuliWifiConfig, WifiState,
};

use crate::hints;

/// Per-interface metadata kept by the plugin while the single shuli
/// `WifiClient` owns the actual connection state machines.
#[derive(Debug, Default)]
pub(crate) struct WifiIfaceState {
    /// Kernel if_index of the phy the client was bound to at creation.
    /// When the phy is recreated (e.g. wifi driver module reload), the
    /// cached client binding for this name targets a device that no
    /// longer exists, so this value is compared against the current
    /// kernel if_index on each apply and the interface is removed from
    /// and re-added to the live client on mismatch.
    if_index: u32,
    desired_networks: Vec<ShuliNetworkConfig>,
}

/// Live connection state of one wifi-phy, updated by the apply worker and
/// read by `query_network_state()`.
#[derive(Debug, Clone, Default)]
pub(crate) struct WifiLiveState {
    pub(crate) ssid: String,
    pub(crate) bssid: Option<String>,
}

/// A connection error the shuli client reported for one interface/SSID
/// (e.g. `NoSupport: TKIP WPA2 is not supported`).
///
/// Latched by the apply worker and answered by
/// [`nipart::NipartPlugin::wifi_connect_error`] so the daemon can abort
/// a connection wait with the real reason instead of a timeout.
#[derive(Debug, Clone)]
pub(crate) struct WifiConnectError {
    pub(crate) ssid: String,
    pub(crate) error: NipartError,
}

/// Look up a latched connection error for `iface_name`/`ssid`.
///
/// A latched error is only returned when it belongs to the queried
/// interface *and* SSID: a stale error of another network must not fail
/// a fresh connection wait.
pub(crate) fn latched_connect_error(
    errors: &HashMap<String, WifiConnectError>,
    iface_name: &str,
    ssid: &str,
) -> Option<NipartError> {
    errors
        .get(iface_name)
        .filter(|latched| latched.ssid == ssid)
        .map(|latched| latched.error.clone())
}

/// Map a fatal shuli connection error to the error a daemon wait should
/// report.
///
/// `None` means shuli will keep retrying the connection and a wait must
/// not fail on the error. The conditions worth latching are the ones
/// where retrying is futile until the AP or the operator changes
/// something: an unsupported security mode and rejected credentials
/// (e.g. a wrong WIFI password).
fn nipart_error_from_shuli(
    error: &shuli_wifi::WifiError,
) -> Option<NipartError> {
    let kind = match error.kind {
        shuli_wifi::ErrorKind::NoSupport => ErrorKind::NoSupport,
        shuli_wifi::ErrorKind::WrongPassword
        | shuli_wifi::ErrorKind::AuthFailed => ErrorKind::AuthenticationError,
        _ => return None,
    };
    Some(NipartError::new(kind, error.msg.clone()))
}

/// Drop latched connection errors for the SSIDs a new apply carries.
///
/// Called when the apply reaches the plugin (before the apply worker
/// processes it), so the daemon's connection wait - which starts after
/// the apply was acknowledged - can never fail on an error of a previous
/// attempt (e.g. the AP was reconfigured since then).
pub(crate) fn clear_applied_connect_errors(
    errors: &mut HashMap<String, WifiConnectError>,
    ifaces: &[Interface],
) {
    let applied_ssids: Vec<&str> = ifaces
        .iter()
        .filter_map(|iface| match iface {
            Interface::WifiCfg(cfg) => {
                cfg.wifi.as_ref().map(|wifi| wifi.ssid.as_str())
            }
            Interface::WifiPhy(phy) => {
                phy.wifi.as_ref().map(|wifi| wifi.ssid.as_str())
            }
            _ => None,
        })
        .collect();
    errors.retain(|_, latched| {
        !applied_ssids.iter().any(|ssid| *ssid == latched.ssid)
    });
}

/// The plugin-side wifi state: one shuli `WifiClient` for all wifi-phy
/// interfaces plus the per-interface metadata the apply flow needs.
pub(crate) struct WifiClientState {
    client: Option<WifiClient>,
    ifaces: HashMap<String, WifiIfaceState>,
    live_ifaces: Arc<Mutex<HashMap<String, WifiLiveState>>>,
    connect_errors: Arc<Mutex<HashMap<String, WifiConnectError>>>,
    enabled: bool,
    enabled_flag: Arc<AtomicBool>,
    connected: bool,
}

impl WifiClientState {
    pub(crate) fn new(
        enabled_flag: Arc<AtomicBool>,
        live_ifaces: Arc<Mutex<HashMap<String, WifiLiveState>>>,
        connect_errors: Arc<Mutex<HashMap<String, WifiConnectError>>>,
    ) -> Self {
        Self {
            client: None,
            ifaces: HashMap::new(),
            live_ifaces,
            connect_errors,
            enabled: true,
            enabled_flag,
            connected: false,
        }
    }

    fn clear_live_ifaces(&self) {
        if let Ok(mut live_ifaces) = self.live_ifaces.lock() {
            live_ifaces.clear();
        }
    }

    fn set_live_connected(&mut self, iface_name: &str, live: WifiLiveState) {
        if let Ok(mut live_ifaces) = self.live_ifaces.lock() {
            live_ifaces.insert(iface_name.to_string(), live);
            self.connected = true;
        }
    }

    fn clear_live_iface(&mut self, iface_name: &str) {
        if let Ok(mut live_ifaces) = self.live_ifaces.lock() {
            live_ifaces.remove(iface_name);
            self.connected = !live_ifaces.is_empty();
        }
    }

    /// Latch a connection error for `iface_name` so
    /// `NipartPlugin::wifi_connect_error()` can report it to the daemon
    /// while a connection wait is still running.
    fn set_connect_error(&self, iface_name: &str, error: WifiConnectError) {
        if let Ok(mut errors) = self.connect_errors.lock() {
            errors.insert(iface_name.to_string(), error);
        }
    }

    /// Forget the latched error of one interface after a fresh attempt
    /// or a successful connection.
    fn clear_connect_error(&self, iface_name: &str) {
        if let Ok(mut errors) = self.connect_errors.lock() {
            errors.remove(iface_name);
        }
    }

    /// Forget every latched error (client restart, WIFI off, shutdown).
    fn clear_all_connect_errors(&self) {
        if let Ok(mut errors) = self.connect_errors.lock() {
            errors.clear();
        }
    }

    pub(crate) fn has_client(&self) -> bool {
        self.client.is_some()
    }

    /// Notify the live shuli client that the host resumed from suspend.
    ///
    /// The notification only bumps an internal generation counter; the
    /// client re-checks the kernel association on its next drive cycle,
    /// so a connection lost over suspend is retried without waiting out
    /// the retry backoff.
    pub(crate) fn notify_resume(&self) {
        if let Some(client) = self.client.as_ref() {
            client.notify_resume();
        }
    }

    /// Enable or disable all WIFI actions.
    ///
    /// Disabling disconnects the shuli client and prevents future scans,
    /// connects, and client-driven passive scans.  Enabling only re-enables
    /// the WIFI function; the next explicit wifi apply (`npt wifi connect`
    /// or `npt up` on a wifi interface) starts the client again with the
    /// saved desired networks.
    pub(crate) async fn set_control(
        &mut self,
        control: NipartWifiControl,
    ) -> Result<(), NipartError> {
        match control {
            NipartWifiControl::Off => {
                log::info!("Disabling WIFI");
                // TODO: Also block the radio via rfkill when supported.
                // The `enabled` state should then reflect the actual
                // rfkill state, and `npt wifi on` must unblock the radio
                // before the shuli client is started.
                self.enabled = false;
                self.enabled_flag.store(false, Ordering::Release);
                self.connected = false;
                self.shutdown().await;
                self.clear_live_ifaces();
                self.client = None;
            }
            NipartWifiControl::On => {
                let was_enabled = self.enabled;
                log::info!("Enabling WIFI");
                // TODO: Unblock the radio via rfkill when supported and
                // keep `enabled` in sync with the actual radio state.
                self.enabled = true;
                self.enabled_flag.store(true, Ordering::Release);
                // An explicit wifi-on after WIFI was off must not wait for
                // a long shuli backoff (e.g. `Failed` with 300s retry):
                // restart the client so the saved networks are scanned
                // immediately.  Idempotent wifi-on while already enabled
                // keeps the current connection.
                if !was_enabled || self.client.is_none() {
                    self.restart_client().await;
                }
            }
            _ => {
                return Err(NipartError::new(
                    ErrorKind::Bug,
                    format!("Unsupported WIFI control {control}"),
                ));
            }
        }
        Ok(())
    }

    /// Drive the single client until one interface reports a state
    /// change. Returns immediately when no client exists yet.
    pub(crate) async fn run_once(&mut self) -> Result<(), NipartError> {
        let Some(client) = self.client.as_mut() else {
            return Ok(());
        };
        let result = match client.run().await {
            Ok(result) => result,
            Err(e) => {
                // A persistent condition shuli already diagnosed (e.g.
                // the AP's unsupported TKIP security or a wrong
                // password) is latched so the daemon's connection wait
                // can return it instead of timing out. The client keeps
                // retrying in the background; a later success clears
                // the latch.
                if let Some(error) = nipart_error_from_shuli(&e) {
                    let iface_name = e.iface_name.clone().unwrap_or_default();
                    let ssid = e
                        .ssid
                        .clone()
                        .filter(|ssid| !ssid.is_empty())
                        .unwrap_or_else(|| {
                            client
                                .current_ssid(&iface_name)
                                .unwrap_or_default()
                                .to_string()
                        });
                    log::warn!("WIFI {iface_name} reports: {e}");
                    self.set_connect_error(
                        &iface_name,
                        WifiConnectError { ssid, error },
                    );
                    return Ok(());
                }
                return Err(NipartError::new(
                    ErrorKind::PluginFailure,
                    format!("WIFI client run failed: {e}"),
                ));
            }
        };
        let iface_name = &result.iface_name;
        match result.state {
            WifiState::ConnectedWithoutOffloadRekey
            | WifiState::ConnectedWithOffloadRekey => {
                let ssid = client
                    .current_ssid(iface_name)
                    .unwrap_or("unknown")
                    .to_string();
                let bssid = client
                    .current_bssid(iface_name)
                    .filter(|mac| *mac != [0; 6]);
                // Record the BSS in the per-SSID quick-start hints so
                // the next boot can restrict its first scan to the
                // known channels. Best effort.
                let hints = client.export_hints(iface_name);
                save_quick_start_hints(&ssid, hints.as_ref());
                log::info!(
                    "WIFI connected on {iface_name}: SSID {ssid}, BSSID {}",
                    bssid
                        .map(|mac| mac_to_string(&mac))
                        .as_deref()
                        .unwrap_or("00:00:00:00:00:00")
                );
                self.clear_connect_error(iface_name);
                self.set_live_connected(
                    iface_name,
                    WifiLiveState {
                        ssid,
                        bssid: bssid.map(|mac| mac_to_string(&mac)),
                    },
                );
            }
            WifiState::Failed => {
                self.clear_live_iface(iface_name);
                log::warn!("WIFI {iface_name} connection failed, retrying");
            }
            WifiState::FailedAuthentication => {
                let ssid = client
                    .current_ssid(iface_name)
                    .unwrap_or_default()
                    .to_string();
                self.clear_live_iface(iface_name);
                log::error!(
                    "WIFI {iface_name} authentication failed, retrying"
                );
                // Make the rejected credentials visible to the daemon's
                // connection wait: retrying them is futile until the
                // AP or the operator changes something.
                self.set_connect_error(
                    iface_name,
                    WifiConnectError {
                        ssid: ssid.clone(),
                        error: NipartError::new(
                            ErrorKind::AuthenticationError,
                            format!("authentication failed for SSID '{ssid}'"),
                        ),
                    },
                );
            }
            state => {
                self.clear_live_iface(iface_name);
                log::trace!("WIFI {iface_name} state: {state:?}");
            }
        }
        Ok(())
    }

    pub(crate) fn is_connected(&self) -> bool {
        self.connected
    }

    /// Cleanly disconnect every managed interface.
    pub(crate) async fn shutdown(&mut self) {
        if let Some(client) = self.client.as_mut() {
            client.shutdown().await;
        }
        self.connected = false;
        self.clear_all_connect_errors();
        self.clear_live_ifaces();
    }

    /// Drop the current shuli client and start a fresh one with the
    /// desired networks. Used when the client is known to be stuck
    /// (e.g. `run_once()` timeout) or when an explicit wifi-on must not
    /// wait for a long backoff.
    pub(crate) async fn restart_client(&mut self) {
        if let Some(client) = self.client.as_mut() {
            client.shutdown().await;
        }
        self.client = None;
        self.connected = false;
        self.clear_live_ifaces();
        self.start_client().await;
    }

    pub(crate) async fn apply(
        &mut self,
        ifaces: &[Interface],
        force: bool,
    ) -> Result<(), NipartError> {
        // An explicit wifi up request carrying an SSID (e.g.
        // `npt wifi connect` or `npt up <wifi-phy|wifi-cfg>`)
        // automatically restores WIFI even when it was previously turned
        // off.  Down/absent-only applies and background wifi-phy IP
        // applies must not silently re-enable it.
        let has_wifi_up_request = has_wifi_ssid_up_request(ifaces);
        if !self.enabled && has_wifi_up_request {
            log::info!("WIFI is off; explicit wifi up request restores WIFI");
            self.enabled = true;
            self.enabled_flag.store(true, Ordering::Release);
        }

        // Map of wifi-phy name to its current kernel if_index, used to
        // detect a phy that was recreated (e.g. wifi driver module
        // reload): the cached shuli client is then bound to a dead
        // device and must be restarted.
        let mut wifi_phys_if_index: HashMap<String, u32> = HashMap::new();
        for info in nipart::get_wifi_ifaces().await {
            wifi_phys_if_index.insert(info.name, info.if_index);
        }

        // Group every desired wifi config by the phy it binds to. All
        // SSIDs of one phy go into a single shuli network list.
        let mut desired: HashMap<String, Vec<&WifiConfig>> = HashMap::new();
        let mut iface_names_to_delete: HashSet<&str> = HashSet::new();
        let mut ssids_to_delete: HashSet<&str> = HashSet::new();
        // A `wifi-cfg` without `base-iface` binds to any eligible phy:
        // target every wifi-phy this apply brings up, never an arbitrary
        // one (a transient `mac80211_hwsim` radio could otherwise take the
        // only slot and leave the real wifi-phy without the profile).
        let up_wifi_phys = up_wifi_phys(ifaces);
        // `state: ignore` wifi-phys are unmanaged: never bind a profile to
        // them and never treat them as an eligible phy.  The daemon adds a
        // marker interface with `state: ignore` per ignored wifi-phy to the
        // apply state.
        let ignored_wifi_phys: HashSet<String> = ifaces
            .iter()
            .filter(|iface| {
                iface.is_ignore()
                    && iface.iface_type() == &InterfaceType::WifiPhy
            })
            .map(|iface| iface.kernel_iface_name().to_string())
            .collect();
        // An apply which only carries saved `wifi-cfg` profiles (e.g. the
        // event worker handing the saved WIFI picture to the plugin when a
        // new wifi-phy appears) brings up no phy name itself: fall back to
        // every phy present in the kernel for unbound profiles, excluding
        // the ignored ones.
        let mut present_wifi_phys: Vec<String> = wifi_phys_if_index
            .keys()
            .filter(|name| !ignored_wifi_phys.contains(*name))
            .cloned()
            .collect();
        present_wifi_phys.sort_unstable();

        for iface in ifaces {
            if iface.is_ignore() {
                continue;
            }
            let wifi_cfg = match iface {
                Interface::WifiCfg(iface) => iface.wifi.as_ref(),
                Interface::WifiPhy(iface) => iface.wifi.as_ref(),
                _ => continue,
            };
            if iface.is_absent() || iface.is_down() {
                if iface.iface_type() == &InterfaceType::WifiPhy {
                    iface_names_to_delete.insert(iface.kernel_iface_name());
                } else if let Some(wifi_cfg) = wifi_cfg {
                    // wifi-cfg removal: drop the SSID from every phy
                    // that currently has it configured.
                    ssids_to_delete.insert(wifi_cfg.ssid.as_str());
                    hints::remove(&wifi_cfg.ssid);
                } else {
                    // An absent wifi-cfg strips its wifi section; the
                    // profile name is the SSID it was created for.
                    ssids_to_delete.insert(iface.name());
                    hints::remove(iface.name());
                }
                continue;
            } else if !iface.is_up() {
                return Err(NipartError::new(
                    ErrorKind::Bug,
                    format!(
                        "NipartWpaConn::apply(): Got invalid interface state: \
                         {iface}"
                    ),
                ));
            }
            let Some(wifi_cfg) = wifi_cfg else {
                continue;
            };
            log::trace!("Applying {wifi_cfg}");
            let phy_names = wifi_cfg_phy_names(
                iface,
                wifi_cfg,
                &up_wifi_phys,
                &present_wifi_phys,
            );
            if phy_names.is_empty() {
                if let Some(base_iface) = wifi_cfg
                    .base_iface
                    .as_deref()
                    .filter(|base_iface| !base_iface.is_empty())
                {
                    log::debug!(
                        "WifiCfg interface {} is bound to WIFI interface \
                         {base_iface} which is not present, deferring",
                        iface.name()
                    );
                } else {
                    log::warn!(
                        "WifiCfg interface {} has no base_iface specified, no \
                         wifi-phy available to bind to",
                        iface.name()
                    );
                }
                continue;
            }
            for phy_name in phy_names {
                desired.entry(phy_name).or_default().push(wifi_cfg);
            }
        }

        // Quick-start hints per SSID (one load per SSID even when it is
        // configured on several phys). The hints narrow shuli's first
        // scan and let it prefer the BSSes the client already knows;
        // shuli falls back to a full scan when they miss.
        let mut hint_map: HashMap<String, hints::LoadedHints> = HashMap::new();
        for wifi_cfgs in desired.values() {
            for wifi_cfg in wifi_cfgs {
                hint_map
                    .entry(wifi_cfg.ssid.clone())
                    .or_insert_with(|| hints::load_hints(&wifi_cfg.ssid));
            }
        }
        hint_map.retain(|_, loaded| !loaded.is_empty());

        let mut recreate = false;

        // Remove clients for phys explicitly absent/down in this apply.
        // Only the named interfaces are disconnected: the single shuli
        // client stays alive for every other phy.
        for iface_name in &iface_names_to_delete {
            if self.ifaces.remove(*iface_name).is_some() {
                log::info!("Disconnecting WIFI on {iface_name}");
                if let Some(client) = self.client.as_mut()
                    && let Err(e) = client.remove_iface(iface_name).await
                {
                    log::warn!(
                        "WIFI {iface_name} failed to remove interface from \
                         client: {e}"
                    );
                }
                self.clear_live_iface(iface_name);
            }
        }

        // A `state: ignore` wifi-phy is unmanaged: an interface the plugin
        // was already managing (e.g. one connected before the ignore was
        // applied) must be disconnected and dropped here. Keeping it in
        // the managed set would let a later client restart (`npt wifi on`,
        // driver reload, phy re-creation) or the saved-profile fallback
        // adopt it again.
        for iface_name in &ignored_wifi_phys {
            if self.ifaces.remove(iface_name).is_some() {
                log::info!(
                    "Disconnecting WIFI on {iface_name} (state: ignore)"
                );
                if let Some(client) = self.client.as_mut()
                    && let Err(e) = client.remove_iface(iface_name).await
                {
                    log::warn!(
                        "WIFI {iface_name} failed to remove interface from \
                         client: {e}"
                    );
                }
                self.clear_live_iface(iface_name);
                self.clear_connect_error(iface_name);
            }
        }

        // Update the per-interface desired state. A phy that was
        // recreated (or is gone) has its stale client binding dropped
        // here; a still-present phy is re-added below from the desired
        // state, so the other phys keep their connection.
        let iface_names: Vec<String> = self.ifaces.keys().cloned().collect();
        let mut pending_networks: HashMap<String, Vec<ShuliNetworkConfig>> =
            HashMap::new();
        for iface_name in iface_names {
            let Some(iface_state) = self.ifaces.get_mut(&iface_name) else {
                continue;
            };
            if wifi_phys_if_index
                .get(&iface_name)
                .is_none_or(|if_index| *if_index != iface_state.if_index)
            {
                log::warn!(
                    "WIFI {iface_name} device changed or gone, re-adding it"
                );
                self.ifaces.remove(&iface_name);
                if let Some(client) = self.client.as_mut()
                    && let Err(e) = client.remove_iface(&iface_name).await
                {
                    log::warn!(
                        "WIFI {iface_name} failed to remove interface from \
                         client: {e}"
                    );
                }
                self.clear_live_iface(&iface_name);
                continue;
            }
            // An apply that does not mention this phy (e.g. the daemon
            // re-applying the IP config of a wifi-phy after link up)
            // must not tear the connection down: only explicit
            // absent/down wifi-cfg entries remove SSIDs.
            // An explicit `npt up <SSID>` (a forced apply carrying exactly
            // one up wifi-cfg) must not drop the other saved networks from
            // the shuli client.  Keep the existing in-memory list and only
            // mark the requested SSID as preferred, so shuli tries it first
            // but can still fall back to the remaining saved networks when
            // it is unavailable or too weak.  Non-forced applies (boot's
            // full saved wifi-cfg set, `npt apply`) still replace the list
            // with exactly the requested set.
            let networks = match desired.get(&iface_name) {
                Some(wifi_cfgs) if force && wifi_cfgs.len() == 1 => {
                    merge_preferred_networks(
                        &iface_state.desired_networks,
                        wifi_cfgs,
                        &hint_map,
                    )?
                }
                Some(wifi_cfgs) => build_shuli_networks(wifi_cfgs, &hint_map)?,
                None => {
                    let mut networks = iface_state.desired_networks.clone();
                    networks.retain(|network| {
                        !ssids_to_delete.contains(network.ssid.as_str())
                    });
                    networks
                }
            };
            // A forced single-SSID apply (e.g. `npt up`) records the
            // requested network as preferred. A later non-forced re-apply of
            // the same saved profile (e.g. the boot new-phy event) must not
            // clear that preference and restart the client.
            let network_list_changed = if force {
                iface_state.desired_networks != networks
            } else {
                !same_saved_networks_ignoring_prefered(
                    &iface_state.desired_networks,
                    &networks,
                )
            };
            if network_list_changed || (force && !networks.is_empty()) {
                pending_networks.insert(iface_name.clone(), networks);
            } else if !force {
                // Only the loaded hints differ (a new BSS was recorded
                // while connected): adopt them in the stored list used
                // on the next client start, without resetting the live
                // client.
                refresh_hints(&mut iface_state.desired_networks, &networks);
            }
        }

        // Start managing phys that appear in the desired state for the
        // first time.
        for (iface_name, wifi_cfgs) in &desired {
            if self.ifaces.contains_key(iface_name) {
                continue;
            }
            // The phy may be absent even though the desired state names it
            // (e.g. a stale link event during a driver/namespace
            // transition, or a phy not created yet).  Starting a shuli
            // client for it would fail with `interface-not-found` and drop
            // the client of every other phy; the event worker hands the
            // saved profiles over once the phy really appears.
            let Some(if_index) = wifi_phys_if_index.get(iface_name).copied()
            else {
                log::debug!(
                    "WIFI interface {iface_name} is not present, deferring \
                     its profiles until it appears"
                );
                continue;
            };
            let networks = if force && wifi_cfgs.len() == 1 {
                merge_preferred_networks(&[], wifi_cfgs, &hint_map)?
            } else {
                build_shuli_networks(wifi_cfgs, &hint_map)?
            };
            // With a live client, add the phy to it: the shared nl80211
            // socket and event dispatcher keep every other phy's
            // connection untouched. Without a client (first apply or
            // after a restart) the phy is recorded and the whole client
            // is started below.
            match self.client.as_mut() {
                Some(client) => {
                    let mut config = ShuliWifiConfig::new(iface_name);
                    config.networks = networks.clone();
                    if let Err(e) = client.add_iface(config).await {
                        log::warn!(
                            "WIFI {iface_name} failed to add interface to \
                             client: {e}"
                        );
                        continue;
                    }
                    self.clear_connect_error(iface_name);
                }
                None => recreate = true,
            }
            self.ifaces.insert(
                iface_name.clone(),
                WifiIfaceState {
                    if_index,
                    desired_networks: networks,
                },
            );
        }

        // No phy left to manage: stop the client instead of leaving a
        // client without interfaces (whose `run()` always errors).
        if self.ifaces.is_empty() && self.client.is_some() {
            log::info!("No WIFI interface left, shutting down the client");
            self.shutdown().await;
            self.client = None;
            return Ok(());
        }

        // While WIFI is disabled, keep the desired network bookkeeping up
        // to date (so `npt wifi on` or a later explicit up can restore the
        // right profiles) but never start or drive the shuli client.
        if !self.enabled {
            for (iface_name, networks) in pending_networks.drain() {
                if let Some(iface_state) = self.ifaces.get_mut(&iface_name) {
                    iface_state.desired_networks = networks;
                }
            }
            return Ok(());
        }

        if self.client.is_none() && !self.ifaces.is_empty() {
            recreate = true;
        }

        if recreate {
            for (iface_name, networks) in pending_networks.drain() {
                if let Some(iface_state) = self.ifaces.get_mut(&iface_name) {
                    iface_state.desired_networks = networks;
                }
            }
            self.start_client().await;
            return Ok(());
        }

        // Only network lists or preferences changed: update the existing
        // client in place, leaving every live connection alone.
        let preferred_ssids: HashMap<String, Option<String>> = desired
            .iter()
            .filter(|(_, wifi_cfgs)| force && wifi_cfgs.len() == 1)
            .map(|(iface_name, wifi_cfgs)| {
                (iface_name.clone(), Some(wifi_cfgs[0].ssid.clone()))
            })
            .collect();
        let force_reconnects: HashMap<String, bool> = pending_networks
            .iter()
            .map(|(iface_name, networks)| {
                let live_ssid = self.live_ssid(iface_name);
                let preferred_ssid = preferred_ssids
                    .get(iface_name)
                    .and_then(|ssid| ssid.as_deref());
                (
                    iface_name.clone(),
                    should_reconnect_to_networks(
                        live_ssid.as_deref(),
                        networks,
                        force,
                        preferred_ssid,
                    ),
                )
            })
            .collect();
        // A new apply is a fresh connection attempt: drop the latched
        // errors of the interfaces it updates so a stale "unsupported
        // security" cannot fail the new connection wait.
        let updated_ifaces: Vec<String> =
            pending_networks.keys().cloned().collect();
        for iface_name in &updated_ifaces {
            self.clear_connect_error(iface_name);
        }
        if let Some(client) = self.client.as_mut() {
            for (iface_name, networks) in pending_networks {
                if force_reconnects.get(&iface_name).copied().unwrap_or(false) {
                    log::info!(
                        "Restarting WIFI on {iface_name} to force connection"
                    );
                    if let Err(e) =
                        client.update_networks(&iface_name, Vec::new()).await
                    {
                        log::warn!(
                            "WIFI {iface_name} failed to update networks: {e}"
                        );
                        continue;
                    }
                }
                if networks.is_empty() {
                    log::info!(
                        "No WIFI network desired on {iface_name}, \
                         disconnecting"
                    );
                }
                if let Err(e) =
                    client.update_networks(&iface_name, networks.clone()).await
                {
                    log::warn!(
                        "WIFI {iface_name} failed to update networks: {e}"
                    );
                    continue;
                }
                if let Some(iface_state) = self.ifaces.get_mut(&iface_name) {
                    iface_state.desired_networks = networks;
                }
            }
        }

        Ok(())
    }

    fn live_ssid(&self, iface_name: &str) -> Option<String> {
        if let Ok(live_ifaces) = self.live_ifaces.lock() {
            live_ifaces.get(iface_name).map(|live| live.ssid.clone())
        } else {
            None
        }
    }

    async fn start_client(&mut self) {
        self.connected = false;
        self.clear_all_connect_errors();
        self.clear_live_ifaces();
        if self.ifaces.is_empty() {
            self.client = None;
            return;
        }
        // A fresh client starts disconnected; keep the watchdog on the
        // short timeout until the first connect state is reported.
        if let Some(client) = self.client.as_mut() {
            client.shutdown().await;
        }
        let configs: Vec<ShuliWifiConfig> = self
            .ifaces
            .iter()
            .map(|(iface_name, iface_state)| {
                let mut config = ShuliWifiConfig::new(iface_name);
                config.networks = iface_state.desired_networks.clone();
                config
            })
            .collect();
        log::info!(
            "Starting WIFI client on {}",
            configs
                .iter()
                .map(|config| config.iface_name.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        );
        match WifiClient::init(configs).await {
            Ok(client) => self.client = Some(client),
            Err(e) => {
                log::error!("WIFI init failed: {e}");
                self.client = None;
            }
        }
    }
}

/// Record a successful shuli connection in the per-SSID quick-start
/// hints. Best effort: a failure is logged, never propagated.
fn save_quick_start_hints(ssid: &str, hints: Option<&ShuliNetworkConfigHints>) {
    let Some((bssid, freq_mhz)) =
        hints.and_then(|hints| hints.bssid.zip(hints.frequency_mhz))
    else {
        return;
    };
    if let Err(e) = hints::record_bss(ssid, &bssid, freq_mhz) {
        log::warn!("Failed to save WIFI quick-start hints for {ssid}: {e}");
    }
}

fn has_wifi_ssid_up_request(ifaces: &[Interface]) -> bool {
    ifaces.iter().any(|iface| {
        if !iface.is_up() {
            return false;
        }
        let wifi_cfg = match iface {
            Interface::WifiCfg(iface) => iface.wifi.as_ref(),
            Interface::WifiPhy(iface) => iface.wifi.as_ref(),
            _ => None,
        };
        wifi_cfg.is_some_and(|cfg| !cfg.ssid.is_empty())
    })
}

/// Whether an apply can change anything this plugin manages.
///
/// When a wifi-phy's link comes up, the daemon re-applies the whole
/// network state to install its IP config. Such an apply carries the
/// wifi-phy without a wifi section and is a no-op for this plugin.
/// Enqueuing it is still harmful: the apply worker polls the request
/// channel with `select!`, so the request cancels the shuli client's
/// in-flight `run()` future - right in the middle of the 4-way
/// handshake in the worst case. Skip it here, before it reaches the
/// worker.
///
/// Real wifi work is: a wifi config (WifiCfg/WifiPhy with a `wifi`
/// section), an absent/down/ignored wifi interface (removal or
/// disconnect), an explicit `npt up <SSID>`, or a forced apply.
pub(crate) fn apply_changes_wifi(ifaces: &[Interface], force: bool) -> bool {
    if force || has_wifi_ssid_up_request(ifaces) {
        return true;
    }
    ifaces.iter().any(|iface| match iface {
        Interface::WifiCfg(cfg) => {
            cfg.wifi.is_some()
                || iface.is_absent()
                || iface.is_down()
                || iface.is_ignore()
        }
        Interface::WifiPhy(phy) => {
            phy.wifi.is_some()
                || iface.is_absent()
                || iface.is_down()
                || iface.is_ignore()
        }
        _ => false,
    })
}

/// Kernel names of the up `wifi-phy` interfaces carried by this apply.
///
/// A `wifi-cfg` without `base-iface` binds to any eligible wifi-phy, so it
/// must be configured on every phy this apply brings up instead of one
/// arbitrary phy.
fn up_wifi_phys(ifaces: &[Interface]) -> Vec<String> {
    ifaces
        .iter()
        .filter(|iface| {
            iface.iface_type() == &InterfaceType::WifiPhy && iface.is_up()
        })
        .map(|iface| iface.kernel_iface_name().to_string())
        .collect()
}

/// Kernel names of the wifi phys a desired wifi config targets:
/// its own phy for a `wifi-phy`, the explicit `base-iface` for a bound
/// `wifi-cfg`, or every eligible `wifi-phy` for an unbound `wifi-cfg`.
///
/// An unbound `wifi-cfg` normally targets the up wifi-phys carried by the
/// same apply. An apply carrying none (e.g. the event worker handing the
/// saved profiles to the plugin for a newly appeared phy) falls back to
/// every present phy so the profile is not lost.
fn wifi_cfg_phy_names(
    iface: &Interface,
    wifi_cfg: &WifiConfig,
    up_wifi_phys: &[String],
    present_wifi_phys: &[String],
) -> Vec<String> {
    if iface.iface_type() == &InterfaceType::WifiPhy {
        vec![iface.kernel_iface_name().to_string()]
    } else if let Some(base_iface) = wifi_cfg
        .base_iface
        .as_ref()
        .filter(|base_iface| !base_iface.is_empty())
    {
        // An explicit base-iface must exist in the kernel or be brought up
        // by this apply.  A profile bound to an absent phy is deferred
        // (the event worker hands it to the plugin once that phy appears):
        // creating a shuli client for a non-existent interface would fail
        // the whole client (and disconnect every other phy).
        if present_wifi_phys.iter().any(|phy| phy == base_iface)
            || up_wifi_phys.contains(base_iface)
        {
            vec![base_iface.clone()]
        } else {
            Vec::new()
        }
    } else if !up_wifi_phys.is_empty() {
        up_wifi_phys.to_vec()
    } else {
        present_wifi_phys.to_vec()
    }
}

fn mac_to_string(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Convert nipart wifi configs into one shuli network list, keeping the
/// order of the desired interfaces and de-duplicating SSIDs. Conflicting
/// credentials or BSSID pins for the same SSID on the same phy are an
/// error.
///
/// `hint_map` carries the per-SSID quick-start hints (frequencies and
/// known BSSes) loaded from the hint files; SSIDs without hints stay
/// hint-free.
fn build_shuli_networks(
    wifi_cfgs: &[&WifiConfig],
    hint_map: &HashMap<String, hints::LoadedHints>,
) -> Result<Vec<ShuliNetworkConfig>, NipartError> {
    let mut ret: Vec<ShuliNetworkConfig> = Vec::new();
    for wifi_cfg in wifi_cfgs {
        let network =
            build_shuli_network(wifi_cfg, hint_map.get(&wifi_cfg.ssid))?;
        if let Some(existing) = ret.iter().find(|n| n.ssid == network.ssid) {
            if existing.password != network.password
                || existing.bssid != network.bssid
            {
                return Err(NipartError::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "Conflicting WIFI config for SSID {} on the same \
                         interface",
                        network.ssid
                    ),
                ));
            }
            log::debug!("Ignoring duplicate WIFI SSID {}", network.ssid);
            continue;
        }
        ret.push(network);
    }
    Ok(ret)
}

/// Whether two network lists carry the same saved configuration.
///
/// `prefered` is a per-connection hint, not a saved property: nipart may
/// mark the requested SSID of a forced `npt up` as preferred, and a later
/// re-apply of the same saved profiles must not treat that as a change.
///
/// The frequency `hints` are a boot-time optimization loaded from the
/// hint files, not a saved property either: a new BSS recorded while
/// connected must not restart the live client.
///
/// The order of the entries is ignored as well: callers deliver the saved
/// profiles through hash-map-backed state whose iteration order is not
/// stable (a re-ordered re-apply must not be mistaken for a change and
/// reset an in-flight connection).
fn same_saved_networks_ignoring_prefered(
    current: &[ShuliNetworkConfig],
    desired: &[ShuliNetworkConfig],
) -> bool {
    if current.len() != desired.len() {
        return false;
    }
    let normalized = |networks: &[ShuliNetworkConfig]| {
        networks
            .iter()
            .cloned()
            .map(|mut network| {
                network.prefered = false;
                network.hints = ShuliNetworkConfigHints::new();
                network
            })
            .collect::<Vec<_>>()
    };
    let current = normalized(current);
    let desired = normalized(desired);
    // Match as a multiset so duplicate entries are compared correctly.
    let mut matched = vec![false; desired.len()];
    current.iter().all(|network| {
        let Some(index) = desired
            .iter()
            .enumerate()
            .position(|(index, other)| !matched[index] && other == network)
        else {
            return false;
        };
        matched[index] = true;
        true
    })
}

/// Whether a forced apply must restart shuli's scan selection by clearing
/// and re-adding the network list.
///
/// A forced single-SSID request (e.g. `npt up <SSID>`) restarts scan
/// selection when the phy is not already connected to the requested SSID,
/// so shuli switches to it.  A phy already connected to the requested SSID
/// keeps its link: an explicit up of a connected profile must not drop it
/// for a rescan (the rescan could pick another saved network and leave the
/// requested SSID unconnected).  Full-list and unrelated forced applies
/// keep an existing connection when the phy is already on one of the
/// desired networks: `update_networks()` refreshes the list without
/// dropping it.
fn should_reconnect_to_networks(
    live_ssid: Option<&str>,
    networks: &[ShuliNetworkConfig],
    force: bool,
    preferred_ssid: Option<&str>,
) -> bool {
    if !force || networks.is_empty() {
        return false;
    }
    if let Some(preferred_ssid) = preferred_ssid {
        return live_ssid != Some(preferred_ssid);
    }
    !live_ssid
        .is_some_and(|ssid| networks.iter().any(|network| network.ssid == ssid))
}

fn build_shuli_network(
    wifi_cfg: &WifiConfig,
    loaded_hints: Option<&hints::LoadedHints>,
) -> Result<ShuliNetworkConfig, NipartError> {
    let mut network = ShuliNetworkConfig::new(&wifi_cfg.ssid);
    network.set_hidden(wifi_cfg.hidden);
    if let Some(password) = wifi_cfg.password.as_deref() {
        network.set_password(password);
    }
    if let Some(bssid) = wifi_cfg.bssid.as_deref() {
        // `wifi-cfg.bssid` pins the profile to one AP: shuli never
        // fails over to another BSS of the same SSID.
        let mac = hints::mac_from_string(bssid).ok_or_else(|| {
            NipartError::new(
                ErrorKind::InvalidArgument,
                format!(
                    "Invalid BSSID {bssid} for WIFI SSID {}: expected \
                     aa:bb:cc:dd:ee:ff",
                    wifi_cfg.ssid
                ),
            )
        })?;
        network.set_bssid(Some(mac));
    }
    if let Some(loaded) = loaded_hints.filter(|hints| !hints.is_empty()) {
        // Frequency + known-BSS hints: they restrict the first scan to
        // the known channels and make shuli prefer the BSSes the client
        // already connected to. No complete BSS hint (security/RSNE) is
        // attached, so shuli's scan-free direct-auth path stays disabled
        // (see docs/english/design/wifi_quick_start.md).
        network.set_hints(
            ShuliNetworkConfigHints::new()
                .with_frequencies_mhz(loaded.frequencies_mhz.clone())
                .with_known_bss(
                    loaded
                        .known_bss
                        .iter()
                        .map(|(bssid, freq_mhz)| {
                            ShuliKnownBss::new(*bssid, *freq_mhz)
                        })
                        .collect(),
                ),
        );
    }
    Ok(network)
}

/// Copy freshly loaded hints into the stored network list without
/// treating the list as changed.
///
/// The live client is left alone; the refreshed hints are used on the
/// next client start (restart, reconnect after suspend, ...).
fn refresh_hints(
    current: &mut [ShuliNetworkConfig],
    desired: &[ShuliNetworkConfig],
) {
    for network in current {
        if let Some(fresh) =
            desired.iter().find(|fresh| fresh.ssid == network.ssid)
        {
            network.hints = fresh.hints.clone();
        }
    }
}

/// Merge an explicit single-SSID `npt up` request into the existing shuli
/// network list instead of replacing it: the requested SSID becomes
/// `prefered`, every other configured network is kept and demoted to
/// non-preferred (the latest request wins), and new SSIDs are appended.
///
/// The kept networks are fallbacks only, so their quick-start hints are
/// dropped: shuli builds the first scan's frequency restriction from the
/// hints of every configured network, and another profile's last-known
/// channel must not confine the search for the requested SSID (e.g. a
/// hidden 5 GHz network would never be probed while the only hint is a
/// 2.4 GHz one from a different profile).
fn merge_preferred_networks(
    existing: &[ShuliNetworkConfig],
    wifi_cfgs: &[&WifiConfig],
    hint_map: &HashMap<String, hints::LoadedHints>,
) -> Result<Vec<ShuliNetworkConfig>, NipartError> {
    let mut requested: Vec<ShuliNetworkConfig> = Vec::new();
    for wifi_cfg in wifi_cfgs {
        let mut network =
            build_shuli_network(wifi_cfg, hint_map.get(&wifi_cfg.ssid))?;
        if let Some(existing) =
            requested.iter().find(|n| n.ssid == network.ssid)
        {
            if existing.password != network.password
                || existing.bssid != network.bssid
            {
                return Err(NipartError::new(
                    ErrorKind::InvalidArgument,
                    format!(
                        "Conflicting WIFI config for SSID {} on the same \
                         interface",
                        network.ssid
                    ),
                ));
            }
            continue;
        }
        network.set_prefered(true);
        requested.push(network);
    }

    let mut ret: Vec<ShuliNetworkConfig> = Vec::new();
    for network in existing {
        match requested.iter().position(|n| n.ssid == network.ssid) {
            Some(idx) => ret.push(requested.remove(idx)),
            None => {
                let mut network = network.clone();
                network.prefered = false;
                network.hints = ShuliNetworkConfigHints::new();
                ret.push(network);
            }
        }
    }
    ret.extend(requested);
    Ok(ret)
}

#[cfg(test)]
#[path = "unit_tests/apply.rs"]
mod tests;
