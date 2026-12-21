//! Integration checks for the Phase 0 public facade surface of `hodion`.

use hodion::{
    InterfaceCost, InterfaceKind, InterfaceOperationalState, InvalidStateTransition, PathId,
    PathState, PeerId, SessionId, SessionState, StreamIntent, TransportKind,
};

#[test]
fn public_facade_exposes_phase0_types_and_invariants() {
    let peer_bytes = [0x42_u8; 32];
    let peer = PeerId::from_bytes(peer_bytes);
    assert_eq!(peer.to_hex().parse::<PeerId>(), Ok(peer));

    let session_id = SessionId::from_bytes([0x11_u8; 16]);
    assert_eq!(session_id.to_hex().len(), 32);

    let mut session = SessionState::Idle;
    assert!(session.transition(SessionState::Connecting).is_ok());
    assert!(session.transition(SessionState::Active).is_ok());
    assert_eq!(
        session.transition(SessionState::Connecting),
        Err(InvalidStateTransition::new(
            SessionState::Active,
            SessionState::Connecting,
        ))
    );
    assert!(session.transition(SessionState::Closed).is_ok());
    assert!(session.is_terminal());

    let path_id = PathId::new(1);
    assert_eq!(path_id.as_u64(), 1);
    let mut path = PathState::Candidate;
    assert!(path.transition(PathState::Validating).is_ok());
    assert!(path.transition(PathState::Active).is_ok());
    assert!(path.transition(PathState::Failed).is_ok());
    assert!(path.transition(PathState::Validating).is_ok());
    assert!(path.transition(PathState::Closed).is_ok());
    assert!(path.is_terminal());

    assert_ne!(StreamIntent::Interactive, StreamIntent::Background);
    assert_ne!(InterfaceKind::Wifi, InterfaceKind::Cellular);
    assert_ne!(InterfaceCost::Unmetered, InterfaceCost::Metered);
    assert_ne!(
        InterfaceOperationalState::Up,
        InterfaceOperationalState::Down
    );

    assert!(
        TransportKind::MultipathQuic
            .capabilities()
            .concurrent_multipath
    );
    assert!(!TransportKind::Quic.capabilities().concurrent_multipath);
    assert!(TransportKind::Quic.capabilities().single_path_migration);
    assert!(TransportKind::TcpTls.capabilities().reconnect_only);
}
