//! Background autonomous path-management tasks for [`crate::MultipathSession`]
//! and [`crate::Session`].

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use hodion_core::{
    EndpointFilterPolicy, ManagedPathInfo, MultipathStatusHint, PathAction, PathCost, PathId,
    PathManagerConfig, SessionState, plan_multipath_actions,
};
use hodion_net::{InterfaceEvent, InterfaceWatcher};
use hodion_transport::MultipathPathStatus;
use tokio::sync::{broadcast, watch};
use tokio::task::AbortHandle;

use crate::locator::PeerLocator;
use crate::multipath::{MultipathSession, WeakMultipathSession};
use crate::session::WeakSession;

const MIN_POLL_INTERVAL: Duration = Duration::from_millis(20);

/// Spawns the autonomous path manager task for a [`MultipathSession`].
///
/// Holds only a [`WeakMultipathSession`] so dropping all caller handles frees
/// the session and exits this task immediately.
pub(crate) fn spawn_multipath_path_manager(
    weak_session: WeakMultipathSession,
    mut state_rx: watch::Receiver<SessionState>,
    locator: Arc<dyn PeerLocator>,
    filter: EndpointFilterPolicy,
    config: PathManagerConfig,
) -> AbortHandle {
    let task = tokio::spawn(async move {
        let watcher = match InterfaceWatcher::start(config.interface_poll_interval) {
            Ok(w) => Some(w),
            Err(err) => {
                let session_id = weak_session.upgrade().map(|s| s.id());
                tracing::warn!(
                    ?session_id,
                    error = %err,
                    "interface watcher unavailable; running timer-only path manager"
                );
                None
            }
        };
        let mut iface_rx = watcher.as_ref().map(InterfaceWatcher::subscribe);
        let mut ticker = tokio::time::interval(config.health_poll_interval.max(MIN_POLL_INTERVAL));
        ticker.tick().await;

        let mut last_probed: BTreeMap<PathId, Instant> = BTreeMap::new();
        let mut last_tx_datagrams: BTreeMap<PathId, u64> = BTreeMap::new();
        let mut failed_candidate_until: BTreeMap<SocketAddr, Instant> = BTreeMap::new();

        loop {
            tokio::select! {
                _ = ticker.tick() => {}
                iface_event = recv_interface_event(iface_rx.as_mut()) => {
                    if let Some(event) = iface_event {
                        match event {
                            InterfaceEvent::Removed { .. } => {
                                let Some(session) = weak_session.upgrade() else {
                                    break;
                                };
                                // Accelerate failure detection on active paths after link removal.
                                for snap in session.path_snapshots() {
                                    let _ = session.ping_path(snap.id);
                                    last_probed.insert(snap.id, Instant::now());
                                }
                            }
                            InterfaceEvent::Added(_)
                            | InterfaceEvent::AddressesChanged { .. }
                            | InterfaceEvent::StateChanged { .. } => {}
                        }
                    }
                }
                changed = state_rx.changed() => {
                    if changed.is_err() || state_rx.borrow().is_terminal() {
                        break;
                    }
                }
            }

            let Some(session) = weak_session.upgrade() else {
                break;
            };
            let state = session.state();
            if state.is_terminal() {
                break;
            }
            if state == SessionState::Recovering {
                continue;
            }

            reconcile_multipath(
                &session,
                &locator,
                &filter,
                &config,
                &mut last_probed,
                &mut last_tx_datagrams,
                &mut failed_candidate_until,
            )
            .await;
        }
        // Keep watcher alive until loop terminates.
        drop(watcher);
    });
    task.abort_handle()
}

/// Spawns a background health-monitoring loop for a single-path
/// [`crate::Session`], holding only a [`WeakSession`].
pub(crate) fn spawn_session_health_monitor(
    weak_session: WeakSession,
    config: PathManagerConfig,
) -> AbortHandle {
    let started = Instant::now();
    let task = tokio::spawn(async move {
        let mut ticker = tokio::time::interval(config.health_poll_interval.max(MIN_POLL_INTERVAL));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let Some(session) = weak_session.upgrade() else {
                break;
            };
            if session.state().is_terminal() {
                break;
            }
            let _ = session.evaluate_health(started.elapsed(), &config.health);
        }
    });
    task.abort_handle()
}

async fn recv_interface_event(
    rx: Option<&mut broadcast::Receiver<InterfaceEvent>>,
) -> Option<InterfaceEvent> {
    let Some(receiver) = rx else {
        return std::future::pending().await;
    };
    loop {
        match receiver.recv().await {
            Ok(event) => return Some(event),
            Err(broadcast::error::RecvError::Lagged(_)) => {}
            Err(broadcast::error::RecvError::Closed) => return std::future::pending().await,
        }
    }
}

async fn reconcile_multipath(
    session: &MultipathSession,
    locator: &Arc<dyn PeerLocator>,
    filter: &EndpointFilterPolicy,
    config: &PathManagerConfig,
    last_probed: &mut BTreeMap<PathId, Instant>,
    last_tx_datagrams: &mut BTreeMap<PathId, u64>,
    failed_candidate_until: &mut BTreeMap<SocketAddr, Instant>,
) {
    let now = Instant::now();
    failed_candidate_until.retain(|_, until| *until > now);

    let snapshots = session.path_snapshots();
    let mut managed = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let id = snapshot.id;
        let current_tx = session.path_stats(id).map_or(0, |s| s.udp_tx_datagrams);
        let prev_tx = last_tx_datagrams.insert(id, current_tx).unwrap_or(0);
        let is_carrying_traffic = current_tx > prev_tx;
        let advertised_status = from_mp_status(session.path_advertised_status(id));
        let since_last_probe = last_probed
            .get(&id)
            .map(|t| now.saturating_duration_since(*t));

        managed.push(ManagedPathInfo {
            snapshot,
            remote_addr: session.path_remote_addr(id),
            advertised_status,
            is_carrying_traffic,
            since_last_probe,
        });
    }

    let raw_candidates = locator.resolve(&session.remote_peer()).await;
    let eligible_candidates: Vec<_> = filter
        .filter(&raw_candidates)
        .into_iter()
        .filter(|c| !failed_candidate_until.contains_key(&c.addr))
        .collect();

    let actions = plan_multipath_actions(&managed, &eligible_candidates, config);
    for action in actions {
        if session.state().is_terminal() {
            return;
        }
        match action {
            PathAction::OpenCandidate {
                remote_addr,
                status,
            } => {
                if let Err(err) = session
                    .add_path(remote_addr, None, PathCost::Unknown, to_mp_status(status))
                    .await
                {
                    tracing::warn!(
                        session_id = %session.id(),
                        %remote_addr,
                        error = %err,
                        "autonomous path manager failed to open candidate path"
                    );
                    failed_candidate_until.insert(
                        remote_addr,
                        Instant::now() + config.candidate_retry_cooldown,
                    );
                }
            }
            PathAction::SetStatus { path_id, status } => {
                if let Err(err) = session.set_path_status(path_id, to_mp_status(status)) {
                    tracing::debug!(
                        session_id = %session.id(),
                        %path_id,
                        ?status,
                        error = %err,
                        "failed to update multipath path status"
                    );
                }
            }
            PathAction::Ping { path_id } => {
                if session.ping_path(path_id).is_ok() {
                    last_probed.insert(path_id, Instant::now());
                }
            }
            PathAction::ClosePath { path_id } => {
                if let Err(err) = session.close_path(path_id) {
                    tracing::debug!(
                        session_id = %session.id(),
                        %path_id,
                        error = %err,
                        "failed to close failed multipath path"
                    );
                }
                last_probed.remove(&path_id);
                last_tx_datagrams.remove(&path_id);
            }
        }
    }
}

const fn to_mp_status(status: MultipathStatusHint) -> MultipathPathStatus {
    match status {
        MultipathStatusHint::Available => MultipathPathStatus::Available,
        MultipathStatusHint::Backup => MultipathPathStatus::Backup,
    }
}

const fn from_mp_status(status: MultipathPathStatus) -> MultipathStatusHint {
    match status {
        MultipathPathStatus::Available => MultipathStatusHint::Available,
        MultipathPathStatus::Backup => MultipathStatusHint::Backup,
    }
}
