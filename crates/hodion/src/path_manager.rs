//! Background autonomous path-management tasks for [`crate::MultipathSession`]
//! and [`crate::Session`].

use std::collections::{BTreeMap, BTreeSet};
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
const OPEN_CANDIDATE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Default)]
struct ManagerState {
    last_probed: BTreeMap<PathId, Instant>,
    last_rx_datagrams: BTreeMap<PathId, u64>,
    pending_probe: BTreeMap<PathId, (u64, Instant)>,
    failed_candidate_until: BTreeMap<SocketAddr, Instant>,
}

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

        let mut mgr_state = ManagerState::default();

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
                                for id in session.path_ids() {
                                    send_tracked_probe(&session, id, &mut mgr_state);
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

            reconcile_multipath(&session, &locator, &filter, &config, &mut mgr_state).await;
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

fn send_tracked_probe(session: &MultipathSession, path_id: PathId, state: &mut ManagerState) {
    let rx = session
        .path_stats(path_id)
        .map_or(0, |s| s.udp_rx_datagrams);
    if session.ping_path(path_id).is_ok() {
        let now = Instant::now();
        state.last_probed.insert(path_id, now);
        state.pending_probe.entry(path_id).or_insert((rx, now));
    }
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

fn update_probe_counters(
    session: &MultipathSession,
    config: &PathManagerConfig,
    mgr: &mut ManagerState,
    now: Instant,
) -> BTreeSet<PathId> {
    let mut rx_active = BTreeSet::new();
    for id in session.path_ids() {
        let current_rx = session.path_stats(id).map_or(0, |s| s.udp_rx_datagrams);
        let prev_rx = mgr
            .last_rx_datagrams
            .insert(id, current_rx)
            .unwrap_or(current_rx);
        if current_rx > prev_rx {
            session.record_probe_success(id);
            mgr.pending_probe.remove(&id);
            rx_active.insert(id);
        } else if let Some((rx_at_send, sent_at)) = mgr.pending_probe.get(&id).copied() {
            if current_rx > rx_at_send {
                session.record_probe_success(id);
                mgr.pending_probe.remove(&id);
                rx_active.insert(id);
            } else if now.saturating_duration_since(sent_at) >= config.probe.validation_interval {
                session.record_probe_failure(id);
                mgr.pending_probe.remove(&id);
            }
        }
    }
    rx_active
}

async fn reconcile_multipath(
    session: &MultipathSession,
    locator: &Arc<dyn PeerLocator>,
    filter: &EndpointFilterPolicy,
    config: &PathManagerConfig,
    mgr: &mut ManagerState,
) {
    let now = Instant::now();
    mgr.failed_candidate_until.retain(|_, until| *until > now);

    // Update probe success/failure counters before evaluating path health snapshots.
    let rx_active = update_probe_counters(session, config, mgr, now);

    let snapshots = session.path_snapshots();
    let mut managed = Vec::with_capacity(snapshots.len());
    for snapshot in snapshots {
        let id = snapshot.id;
        let is_carrying_traffic = rx_active.contains(&id);
        let advertised_status = from_mp_status(session.path_advertised_status(id));
        let since_last_probe = mgr
            .last_probed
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
        .filter(|c| !mgr.failed_candidate_until.contains_key(&c.addr))
        .collect();

    let actions = plan_multipath_actions(&managed, &eligible_candidates, config);
    for action in actions {
        if session.state().is_terminal() {
            return;
        }
        execute_path_action(session, action, config, mgr).await;
    }
}

async fn execute_path_action(
    session: &MultipathSession,
    action: PathAction,
    config: &PathManagerConfig,
    mgr: &mut ManagerState,
) {
    match action {
        PathAction::OpenCandidate {
            remote_addr,
            status,
        } => {
            if mgr
                .failed_candidate_until
                .get(&remote_addr)
                .is_some_and(|&until| until > Instant::now())
            {
                return;
            }
            let open_res = tokio::time::timeout(
                OPEN_CANDIDATE_TIMEOUT,
                session.add_path(remote_addr, None, PathCost::Unknown, to_mp_status(status)),
            )
            .await;
            match open_res {
                Ok(Ok(_)) => {}
                Ok(Err(err)) => {
                    tracing::warn!(
                        session_id = %session.id(),
                        %remote_addr,
                        error = %err,
                        "autonomous path manager failed to open candidate path"
                    );
                    mgr.failed_candidate_until.insert(
                        remote_addr,
                        Instant::now() + config.candidate_retry_cooldown,
                    );
                }
                Err(_) => {
                    tracing::warn!(
                        session_id = %session.id(),
                        %remote_addr,
                        timeout = ?OPEN_CANDIDATE_TIMEOUT,
                        "autonomous path manager timed out opening candidate path"
                    );
                    mgr.failed_candidate_until.insert(
                        remote_addr,
                        Instant::now() + config.candidate_retry_cooldown,
                    );
                }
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
            send_tracked_probe(session, path_id, mgr);
        }
        PathAction::ClosePath { path_id } => {
            let failed_remote = session.path_remote_addr(path_id);
            if let Err(err) = session.close_path(path_id) {
                tracing::debug!(
                    session_id = %session.id(),
                    %path_id,
                    error = %err,
                    "failed to close failed multipath path"
                );
            }
            if let Some(remote) = failed_remote {
                mgr.failed_candidate_until
                    .insert(remote, Instant::now() + config.candidate_retry_cooldown);
            }
            mgr.last_probed.remove(&path_id);
            mgr.last_rx_datagrams.remove(&path_id);
            mgr.pending_probe.remove(&path_id);
            for survivor in session.path_ids() {
                if survivor != path_id {
                    send_tracked_probe(session, survivor, mgr);
                }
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
