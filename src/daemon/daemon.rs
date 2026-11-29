// SPDX-License-Identifier: Apache-2.0

use std::{fs::Permissions, os::unix::fs::PermissionsExt, sync::Arc};

use futures_channel::mpsc::{UnboundedReceiver, unbounded};
use futures_util::stream::StreamExt;
use nipart::{
    ErrorKind, InterfaceLinkEvent, NipartClient, NipartError,
    NipartIpcConnection, NipartIpcListener,
};
use tokio::{
    signal::unix::{Signal, SignalKind},
    sync::{Notify, SetOnce},
};

use super::{
    api::process_api_connection, commander::NipartCommander,
    dns_auto::AutoDnsSnapshot, lock::NipartLockManager,
    resume::NipartResumeMonitor,
};

pub(crate) static DAEMON_IS_ONLINE: SetOnce<()> = SetOnce::const_new();
const DAEMON_PID_FILE: &str = "/var/run/nipart/nipart.pid";

trait NipartResumeNotifier {
    async fn notify_dns_cache_network_change(
        &mut self,
    ) -> Result<(), NipartError>;
    async fn notify_system_resume(&mut self) -> Result<(), NipartError>;
}

impl NipartResumeNotifier for NipartCommander {
    async fn notify_dns_cache_network_change(
        &mut self,
    ) -> Result<(), NipartError> {
        NipartCommander::notify_dns_cache_network_change(self).await
    }

    async fn notify_system_resume(&mut self) -> Result<(), NipartError> {
        NipartCommander::notify_system_resume(self).await
    }
}

async fn notify_resume_components(notifier: &mut impl NipartResumeNotifier) {
    if let Err(e) = notifier.notify_dns_cache_network_change().await {
        log::warn!("Failed to notify the DNS cache about system resume: {e}");
    }
    if let Err(e) = notifier.notify_system_resume().await {
        log::warn!("Failed to notify plugins about system resume: {e}");
    }
}

#[derive(Debug, Clone)]
pub(crate) enum NipartManagerCmd {
    LinkEvent(Box<InterfaceLinkEvent>),
    /// A batch of link-state events produced by one link dump. The event
    /// worker coalesces them into a single apply.  `boot` marks the initial
    /// daemon-start dump whose apply performs boot activation (`memory_only`
    /// and DHCP clients restarted).
    LinkEvents {
        events: Box<[InterfaceLinkEvent]>,
        boot: bool,
    },
    /// A manager changed the host default gateway, e.g. the DHCP worker
    /// installed the default route of a new lease. The DNS cache is
    /// notified so the upstream groups which failed on the old network
    /// path are retried at once.
    GatewayChanged,
    /// A DHCPv4 lease was applied to the kernel interface, which may have
    /// removed kernel routes as a side effect of an expired address. The
    /// daemon re-applies the saved routes of this interface.
    DhcpV4LeaseApplied(String),
}

#[derive(Debug)]
pub(crate) struct NipartDaemon {
    api_ipc: NipartIpcListener,
    // For command send from managers of daemon.
    managers_ipc: UnboundedReceiver<NipartManagerCmd>,
    // Daemon will fork(tokio is controlling maximum threads) new thread for
    // each client connection, this commander will be cloned and move to all
    // forked threads.
    commander: NipartCommander,
    pid_file: String,
    sigterm: Signal,
    sigint: Signal,
    last_auto_dns: AutoDnsSnapshot,
    resume_monitor: NipartResumeMonitor,
    /// Signalled once the initial boot link-event batch has been applied.
    /// The boot task holds the transaction lock until then, so client
    /// transactions wait for boot activation instead of racing it.
    boot_applied: Arc<Notify>,
}

impl Drop for NipartDaemon {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.pid_file);
    }
}

impl NipartDaemon {
    pub(crate) async fn new() -> Result<Self, NipartError> {
        let sigterm = tokio::signal::unix::signal(SignalKind::terminate())
            .map_err(|e| {
                NipartError::new(
                    ErrorKind::DaemonFailure,
                    format!("Failed to register SIGTERM handler: {e}"),
                )
            })?;
        let sigint = tokio::signal::unix::signal(SignalKind::interrupt())
            .map_err(|e| {
                NipartError::new(
                    ErrorKind::DaemonFailure,
                    format!("Failed to register SIGINT handler: {e}"),
                )
            })?;

        let api_ipc =
            NipartIpcListener::new(NipartClient::DEFAULT_SOCKET_PATH)?;
        // Make the API IPC globally read and writable for non-root user to
        // query and ping
        std::fs::set_permissions(
            NipartClient::DEFAULT_SOCKET_PATH,
            Permissions::from_mode(0o0666),
        )
        .map_err(|e| {
            NipartError::new(
                ErrorKind::Bug,
                format!(
                    "Failed to set permission of {} to 0666: {e}",
                    NipartClient::DEFAULT_SOCKET_PATH
                ),
            )
        })?;

        let (sender, receiver) = unbounded::<NipartManagerCmd>();

        let commander = NipartCommander::new(sender).await?;
        // The boot pass applies the non-NIC saved state (virtual
        // interfaces, global routes/rules) and then starts the interface
        // monitor, whose initial link dump is applied by the event worker as
        // one batch.  The transaction lock is held until that first batch
        // apply finishes, so a client `apply`, `up`, `down` or `wifi`
        // issued right after `npt ping` succeeds waits for boot activation
        // instead of racing it.
        let boot_lock =
            NipartLockManager::lock(std::process::id() as i32).await;
        let boot_applied = Arc::new(Notify::new());
        let boot_applied_wait = boot_applied.clone();
        // Start a thread to run boot activation instead of hanging
        let mut new_commander = commander.clone();
        tokio::spawn(async move {
            let _boot_lock = boot_lock;
            match new_commander.boot_apply().await {
                Ok(()) => {
                    // The monitor was started and will send the initial
                    // batch (possibly empty); wait for the event worker to
                    // apply it before releasing the lock.  The daemon logs
                    // the batch result itself.
                    boot_applied_wait.notified().await;
                }
                Err(e) => {
                    log::error!(
                        "Failed to apply boot saved state: {e}, starting with \
                         empty state"
                    );
                }
            }
        });

        std::fs::create_dir_all(
            std::path::Path::new(DAEMON_PID_FILE)
                .parent()
                .unwrap_or_else(|| std::path::Path::new("/var/run")),
        )
        .map_err(|e| {
            NipartError::new(
                ErrorKind::Bug,
                format!("Failed to create pid file dir: {e}"),
            )
        })?;
        std::fs::write(DAEMON_PID_FILE, format!("{}\n", std::process::id()))
            .map_err(|e| {
                NipartError::new(
                    ErrorKind::Bug,
                    format!("Failed to write pid file {DAEMON_PID_FILE}: {e}"),
                )
            })?;

        Ok(Self {
            api_ipc,
            commander,
            managers_ipc: receiver,
            pid_file: DAEMON_PID_FILE.to_string(),
            sigterm,
            sigint,
            last_auto_dns: AutoDnsSnapshot::default(),
            resume_monitor: NipartResumeMonitor::new(),
            boot_applied,
        })
    }

    /// Please run this function in a thread
    pub(crate) async fn run(&mut self) {
        loop {
            tokio::select! {
                result = self.api_ipc.accept() => {
                    self.handle_api_connection(result).await;
                },
                cmd = self.managers_ipc.next() => {
                    if let Some(cmd) = cmd {
                        self.handle_manager_cmd(cmd).await;
                    }
                },
                _ = self.sigterm.recv() => {
                    log::info!("Received SIGTERM, shutting down");
                    break;
                },
                _ = self.sigint.recv() => {
                    log::info!("Received SIGINT, shutting down");
                    break;
                },
                suspended = self.resume_monitor.wait_for_resume() => {
                    log::info!(
                        "System resumed after {} seconds of suspend",
                        suspended.as_secs()
                    );
                    self.handle_system_resume().await;
                }
                else => break,
            }
        }
        log::info!("Shutting down workers");
        self.commander.shutdown().await;
    }

    /// Refresh the resolver and DNS cache `auto-dns` information when the
    /// DHCP learned DNS data changed.
    ///
    /// This is event driven: the DHCP worker notifies the daemon after a
    /// lease is applied (and the apply path re-reads the snapshot after
    /// stopping a DHCP client), so no periodic polling is required.
    async fn refresh_auto_dns(&mut self) {
        let saved_state = match self.commander.conf_manager.query_state().await
        {
            Ok(state) => state,
            Err(e) => {
                log::debug!("Failed to query saved state: {e}");
                return;
            }
        };
        let snapshot =
            match self.commander.auto_dns_snapshot(&saved_state, None).await {
                Ok(snapshot) => snapshot,
                Err(e) => {
                    log::debug!("Failed to query DHCP DNS information: {e}");
                    return;
                }
            };
        if snapshot == self.last_auto_dns {
            return;
        }
        self.last_auto_dns = snapshot.clone();
        if let Err(e) = self.commander.apply_auto_dns_snapshot(&snapshot).await
        {
            log::debug!("Failed to refresh auto DNS: {e}");
        }
    }

    /// Notify the DNS cache that the host default gateway changed.
    ///
    /// The apply, rollback and boot paths notify the cache from the
    /// commander (they know the routes before and after); this path covers
    /// the default routes installed by the DHCP workers.  A failure to
    /// notify must not take the daemon down: the cache then falls back to
    /// its own retry cooldown.
    async fn handle_gateway_changed(&mut self) {
        if let Err(e) = self.commander.notify_dns_cache_network_change().await {
            log::debug!(
                "Failed to notify DNS cache about the gateway change: {e}"
            );
        }
    }

    /// Notify resume-sensitive components that the host resumed.
    ///
    /// The DNS cache also treats resume as a network path change: the host
    /// may have moved to a different network while suspended, and stale
    /// upstream failure state must not delay recovering the cache.
    ///
    /// The wifi plugin forwards this to shuli, which re-checks whether
    /// the kernel association survived and cancels any retry backoff.
    /// A failure is logged independently for each component so one failure
    /// does not prevent the other resume action.
    async fn handle_system_resume(&mut self) {
        notify_resume_components(&mut self.commander).await;
    }

    async fn handle_api_connection(
        &mut self,
        result: Result<NipartIpcConnection, NipartError>,
    ) {
        match result {
            Ok(conn) => {
                let commander = self.commander.clone();
                tokio::spawn(async move {
                    process_api_connection(conn, commander).await
                });
            }
            Err(e) => {
                log::info!("Ignoring failure of accepting API connection: {e}");
            }
        }
    }

    async fn handle_manager_cmd(&mut self, cmd: NipartManagerCmd) {
        // Since event worker is single thread, the event will be processed
        // as the order of its arrival.
        log::trace!("Got command from manager {cmd:?}");
        match cmd {
            NipartManagerCmd::LinkEvent(event) => {
                if let Err(e) =
                    self.commander.event_manager.handle_event(*event).await
                {
                    log::error!("{e}");
                }
            }
            NipartManagerCmd::LinkEvents { events, boot } => {
                let result = self
                    .commander
                    .event_manager
                    .handle_events(events.into_vec(), boot)
                    .await;
                if boot {
                    // Release the boot transaction lock only after the
                    // initial batch has been applied (or failed).  Report
                    // the real outcome: the lock must be released either
                    // way, but a failed batch is not "applied".
                    match &result {
                        Ok(()) => log::info!("Boot saved state applied"),
                        Err(e) => {
                            log::error!("Failed to apply boot saved state: {e}")
                        }
                    }
                    self.boot_applied.notify_one();
                } else if let Err(e) = result {
                    log::error!("{e}");
                }
            }
            NipartManagerCmd::GatewayChanged => {
                self.handle_gateway_changed().await;
                self.update_daemon_online_state().await;
            }
            NipartManagerCmd::DhcpV4LeaseApplied(iface_name) => {
                if let Err(e) = self
                    .commander
                    .reconcile_saved_routes_for_dhcpv4_iface(&iface_name)
                    .await
                {
                    log::warn!(
                        "Failed to re-apply saved routes for interface \
                         {iface_name} after DHCPv4 lease: {e}"
                    );
                }
                self.refresh_auto_dns().await;
                self.update_daemon_online_state().await;
            }
        }
    }

    /// Re-evaluate the daemon online state after a DHCP notification that
    /// can install a default route without a link event.
    async fn update_daemon_online_state(&mut self) {
        if let Err(e) = self.commander.update_daemon_online_state().await {
            log::debug!("Failed to update daemon online state: {e}");
        }
    }
}

#[cfg(test)]
#[path = "unit_tests/daemon.rs"]
mod unit_tests;
