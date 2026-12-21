//! Integration tests for Phase 1 authenticated single-path logical sessions.

use std::time::Duration;

use bytes::Bytes;
use hodion::{
    CloseReason, Keypair, Node, PeerAuthPolicy, SessionEvent, SessionState, StreamIntent,
};
use tokio::time::timeout;

const TEST_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn authenticated_session_bidirectional_and_concurrent_streams() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));
        let expected_client_peer = client.local_peer_id();
        let expected_server_peer = server.local_peer_id();

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected incoming session"));
            assert_eq!(session.remote_peer(), expected_client_peer);
            assert_eq!(session.state(), SessionState::Active);

            let mut handles = Vec::new();
            for _ in 0..3 {
                let mut stream = session
                    .accept_stream()
                    .await
                    .unwrap_or_else(|e| panic!("accept stream: {e}"));
                handles.push(tokio::spawn(async move {
                    let data = stream
                        .read_to_end(4096)
                        .await
                        .unwrap_or_else(|e| panic!("server read: {e}"));
                    stream
                        .write_all(&data)
                        .await
                        .unwrap_or_else(|e| panic!("server write: {e}"));
                    stream
                        .finish()
                        .unwrap_or_else(|e| panic!("server finish: {e}"));
                }));
            }
            for h in handles {
                h.await.unwrap_or_else(|e| panic!("echo task join: {e}"));
            }
            let _ = session.closed().await;
            server_node.close();
        });

        let session = client
            .connect(expected_server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        assert_eq!(session.remote_peer(), expected_server_peer);
        assert_eq!(session.state(), SessionState::Active);
        assert!(!session.capabilities().concurrent_multipath);
        assert!(session.capabilities().single_path_migration);
        assert!(session.capabilities().datagrams);

        let intents = [
            StreamIntent::Interactive,
            StreamIntent::Bulk,
            StreamIntent::Background,
        ];
        let mut client_handles = Vec::new();
        for (idx, intent) in intents.into_iter().enumerate() {
            let sess = session.clone();
            client_handles.push(tokio::spawn(async move {
                let payload = format!("stream-{idx}-payload");
                let mut stream = sess
                    .open_stream(intent)
                    .await
                    .unwrap_or_else(|e| panic!("open stream: {e}"));
                assert_eq!(stream.intent(), Some(intent));
                stream
                    .write_all(payload.as_bytes())
                    .await
                    .unwrap_or_else(|e| panic!("client write: {e}"));
                stream
                    .finish()
                    .unwrap_or_else(|e| panic!("client finish: {e}"));
                let echoed = stream
                    .read_to_end(4096)
                    .await
                    .unwrap_or_else(|e| panic!("client read: {e}"));
                assert_eq!(echoed, payload.as_bytes());
            }));
        }
        for h in client_handles {
            h.await.unwrap_or_else(|e| panic!("client task join: {e}"));
        }

        session.close("done");
        client.close();
        server_task
            .await
            .unwrap_or_else(|e| panic!("server join: {e}"));
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn authenticated_session_datagrams() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));
        let server_peer = server.local_peer_id();

        let server_node = server.clone();
        let server_task = tokio::spawn(async move {
            let session = server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected incoming session"));
            let dgram = session
                .recv_datagram()
                .await
                .unwrap_or_else(|e| panic!("recv dgram: {e}"));
            assert_eq!(dgram, Bytes::from_static(b"hello-dgram"));
            session
                .send_datagram(Bytes::from_static(b"ack-dgram"))
                .unwrap_or_else(|e| panic!("send dgram: {e}"));
            let _ = session.closed().await;
            server_node.close();
        });

        let session = client
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        assert!(session.max_datagram_size().is_some());
        session
            .send_datagram(Bytes::from_static(b"hello-dgram"))
            .unwrap_or_else(|e| panic!("send dgram: {e}"));
        let reply = session
            .recv_datagram()
            .await
            .unwrap_or_else(|e| panic!("recv dgram: {e}"));
        assert_eq!(reply, Bytes::from_static(b"ack-dgram"));

        session.close("done");
        client.close();
        server_task
            .await
            .unwrap_or_else(|e| panic!("server join: {e}"));
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn client_rejects_wrong_server_peer_id() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let wrong_peer = Keypair::generate()
            .unwrap_or_else(|e| panic!("keygen: {e}"))
            .peer_id();
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));

        // Drive server accept loop so the TLS handshake actually runs.
        let server_node = server.clone();
        let server_task = tokio::spawn(async move { server_node.accept().await });

        let err = client.connect(wrong_peer, server_addr).await;
        assert!(
            err.is_err(),
            "client must reject server with mismatched PeerId"
        );

        client.close();
        server.close();
        let accepted = server_task
            .await
            .unwrap_or_else(|e| panic!("server join: {e}"))
            .unwrap_or_else(|e| panic!("server accept error: {e}"));
        assert!(
            accepted.is_none(),
            "server must not accept failed handshake"
        );
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn server_allowlist_rejects_unauthorized_and_accepts_authorized_peer() {
    let run = async {
        let authorized_kp = Keypair::generate().unwrap_or_else(|e| panic!("keygen: {e}"));
        let authorized_peer = authorized_kp.peer_id();

        let server = Node::builder()
            .auth_policy(PeerAuthPolicy::allow_list([authorized_peer]))
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let rogue = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("rogue bind: {e}"));
        let good = Node::builder()
            .identity(authorized_kp)
            .build()
            .unwrap_or_else(|e| panic!("good bind: {e}"));

        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));
        let server_peer = server.local_peer_id();

        let server_node = server.clone();
        let accept_task = tokio::spawn(async move {
            server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected authorized session"))
        });

        // In TLS 1.3 over QUIC, the client may finish `connect()` once it has
        // verified the server and sent its client certificate, before the
        // server finishes rejecting the unauthorized client key. Either way,
        // the rogue peer must be rejected with a transport/crypto error and
        // must never be returned by `server.accept()`.
        if let Ok(rogue_session) = rogue.connect(server_peer, server_addr).await {
            let reason = rogue_session.closed().await;
            assert!(
                matches!(reason, CloseReason::TransportError(_)),
                "expected server TLS rejection for unauthorized peer, got {reason:?}"
            );
        }

        // Authorized peer must still be accepted immediately afterward.
        let good_client_session = good
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("authorized peer should connect: {e}"));
        let server_session = accept_task
            .await
            .unwrap_or_else(|e| panic!("accept task join: {e}"));
        assert_eq!(server_session.remote_peer(), authorized_peer);

        good_client_session.close("test complete");
        let _ = server_session.closed().await;
        rogue.close();
        good.close();
        server.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn graceful_close_propagates_state_and_events() {
    let run = async {
        let server = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("server bind: {e}"));
        let client = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("client bind: {e}"));
        let server_addr = server
            .local_addr()
            .unwrap_or_else(|e| panic!("server addr: {e}"));
        let server_peer = server.local_peer_id();

        let server_node = server.clone();
        let accept_task = tokio::spawn(async move {
            server_node
                .accept()
                .await
                .unwrap_or_else(|e| panic!("accept failed: {e}"))
                .unwrap_or_else(|| panic!("expected session"))
        });

        let client_session = client
            .connect(server_peer, server_addr)
            .await
            .unwrap_or_else(|e| panic!("connect failed: {e}"));
        let server_session = accept_task
            .await
            .unwrap_or_else(|e| panic!("accept join: {e}"));

        let mut server_events = server_session.subscribe_events();
        let mut client_events = client_session.subscribe_events();

        client_session.close("bye");
        assert_eq!(client_session.state(), SessionState::Closed);

        let ev1 = client_events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("client ev1: {e}"));
        let ev2 = client_events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("client ev2: {e}"));
        assert_eq!(
            ev1,
            SessionEvent::StateChanged {
                from: SessionState::Active,
                to: SessionState::Closed,
            }
        );
        assert_eq!(
            ev2,
            SessionEvent::Closed {
                reason: CloseReason::LocalClose {
                    reason: String::from("bye"),
                },
            }
        );

        let remote_reason = server_session.closed().await;
        assert_eq!(server_session.state(), SessionState::Closed);
        assert_eq!(
            remote_reason,
            CloseReason::RemoteClose {
                code: 0,
                reason: String::from("bye"),
            }
        );

        let sev1 = server_events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("server ev1: {e}"));
        let sev2 = server_events
            .recv()
            .await
            .unwrap_or_else(|e| panic!("server ev2: {e}"));
        assert_eq!(
            sev1,
            SessionEvent::StateChanged {
                from: SessionState::Active,
                to: SessionState::Closed,
            }
        );
        assert_eq!(
            sev2,
            SessionEvent::Closed {
                reason: remote_reason
            }
        );

        client.close();
        server.close();
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}

#[tokio::test]
async fn node_close_unblocks_accept_cleanly() {
    let run = async {
        let node = Node::builder()
            .build()
            .unwrap_or_else(|e| panic!("node bind: {e}"));
        let acceptor = node.clone();
        let task = tokio::spawn(async move { acceptor.accept().await });

        tokio::time::sleep(Duration::from_millis(25)).await;
        node.close();

        let res = task
            .await
            .unwrap_or_else(|e| panic!("accept task join: {e}"))
            .unwrap_or_else(|e| panic!("accept error: {e}"));
        assert!(res.is_none());
    };

    timeout(TEST_TIMEOUT, run)
        .await
        .unwrap_or_else(|_| panic!("test timed out"));
}
