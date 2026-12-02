#![cfg(feature = "tor")]

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use mesh_chat_p2p::limits::{
    MAX_CONCURRENT_RPCS_PER_PEER, MAX_FRAME_BYTES, MAX_RANGE_CHUNKS, MAX_RANGE_RESPONSE_BYTES,
};
use mesh_chat_p2p::wire::decode_blob_range_req;
use mesh_chat_p2p::{
    BlobRangeRequest, BlobRangeResponder, CommitEntry, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, CreditGate, Ed25519Authenticator, FrameAuthenticator, MeshTransport,
    PeerEvent, PeerId, TorConfig, TorTransport, TransportError, TransportKind, parse_onion_addr,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;

const VALID_V3_ONION: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471";

struct StubBlobResponder;

#[async_trait]
impl BlobRangeResponder for StubBlobResponder {
    async fn serve_range(
        &self,
        _from: PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        let mut out = Vec::with_capacity(48);
        out.extend_from_slice(&req.blob_hash);
        out.extend_from_slice(&req.start_chunk.to_be_bytes());
        out.extend_from_slice(&req.chunk_count.to_be_bytes());
        Ok(Bytes::from(out))
    }
}

struct StubCommitResponder {
    allowed: PeerId,
}

#[async_trait]
impl CommitFetchResponder for StubCommitResponder {
    async fn serve_commits(
        &self,
        from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        if from != self.allowed {
            return Err(TransportError::AuthFailed(
                "peer not authorized for group commits".to_string(),
            ));
        }
        Ok(CommitFetchResponse {
            commits: vec![CommitEntry {
                epoch: req.from_epoch,
                commit_bytes: Bytes::from_static(&[0xCA, 0xFE, 0xBA, 0xBE]),
            }],
        })
    }
}

#[test]
fn parse_onion_addr_validates_strict_v3_format() {
    let (host, port) = parse_onion_addr(VALID_V3_ONION).expect("valid v3 onion");
    assert_eq!(
        host,
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion"
    );
    assert_eq!(port, 9471);

    // Rejects clearnet, IPs, v2, uppercase, port 0, missing port, schemes, paths.
    for bad in [
        "",
        "example.com:9471",
        "127.0.0.1:9471",
        "[::1]:9471",
        "aaaaaaaaaaaaaaaa.onion:9471",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.onion:9471",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1.onion:9471",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:0",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion",
        "https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471/path",
    ] {
        assert!(
            parse_onion_addr(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

#[test]
fn tor_config_validation_rejects_invalid_fields() {
    assert!(TorConfig::new("", "/tmp/cache").validate().is_err());
    assert!(TorConfig::new("/tmp/state", "").validate().is_err());

    let mut bad_port = TorConfig::new("/tmp/state", "/tmp/cache");
    bad_port.onion_port = 0;
    assert!(bad_port.validate().is_err());

    let mut bad_timeout = TorConfig::new("/tmp/state", "/tmp/cache");
    bad_timeout.connect_timeout = Duration::ZERO;
    assert!(bad_timeout.validate().is_err());

    let mut bad_nick = TorConfig::new("/tmp/state", "/tmp/cache");
    bad_nick.hs_nickname = "Invalid Nick!".to_string();
    assert!(bad_nick.validate().is_err());

    assert!(
        TorConfig::new("/tmp/state", "/tmp/cache")
            .validate()
            .is_ok()
    );
}

#[tokio::test]
async fn tor_transport_duplex_e2e_auth_frames_rpcs_and_endpoint_mismatch() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x11; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x22; 32]));
    let mallory_auth = Arc::new(Ed25519Authenticator::from_seed([0x33; 32]));

    let alice = TorTransport::with_responders(
        TorConfig::new("/tmp/alice-state", "/tmp/alice-cache"),
        alice_auth,
        CreditGate::default(),
        Some(Arc::new(StubBlobResponder)),
        Some(Arc::new(StubCommitResponder {
            allowed: bob_auth.peer_id(),
        })),
    );
    let bob = TorTransport::new(TorConfig::new("/tmp/bob-state", "/tmp/bob-cache"), bob_auth);
    let mallory = TorTransport::new(
        TorConfig::new("/tmp/mallory-state", "/tmp/mallory-cache"),
        mallory_auth,
    );

    let mut alice_events = alice.peer_events();
    let mut bob_events = bob.peer_events();

    // 1. Endpoint substitution: Bob expects Mallory's PeerId while connecting to Alice.
    let (s_bob_bad, s_alice_bad) = tokio::io::duplex(64 * 1024);
    let alice_bad_task = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice_bad).await }
    });
    let err = bob
        .connect_stream(s_bob_bad, Some(mallory.peer_id()))
        .await
        .expect_err("endpoint mismatch must fail");
    assert!(matches!(err, TransportError::EndpointMismatch { .. }));
    let _ = alice_bad_task.await;

    // 2. Valid mutual handshake between Bob and Alice.
    let (s_bob, s_alice) = tokio::io::duplex(256 * 1024);
    let alice_accept = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice).await }
    });
    let connected_peer = bob
        .connect_stream(s_bob, Some(alice.peer_id()))
        .await
        .expect("Bob connects to Alice");
    assert_eq!(connected_peer, alice.peer_id());
    assert_eq!(
        alice_accept
            .await
            .expect("join")
            .expect("Alice accepts Bob"),
        bob.peer_id()
    );

    assert!(matches!(
        alice_events.recv().await.expect("alice connected"),
        PeerEvent::Connected {
            peer_id,
            kind: TransportKind::Tor
        } if peer_id == bob.peer_id()
    ));
    assert!(matches!(
        bob_events.recv().await.expect("bob connected"),
        PeerEvent::Connected {
            peer_id,
            kind: TransportKind::Tor
        } if peer_id == alice.peer_id()
    ));

    // 3. Bidirectional frame exchange + CreditGate accounting.
    let payload = Bytes::from_static(b"hello over tor");
    bob.send_frame(&alice.peer_id(), payload.clone())
        .await
        .expect("Bob sends frame");
    match alice_events.recv().await.expect("alice frame") {
        PeerEvent::FrameReceived {
            from,
            kind,
            generation,
            frame,
        } => {
            assert_eq!(from, bob.peer_id());
            assert_eq!(kind, TransportKind::Tor);
            assert_eq!(frame, payload);
            alice.credits().grant_credits(generation, 1, frame.len());
        }
        other => panic!("unexpected event: {other:?}"),
    }

    // 4. Blob range RPC.
    let blob_req = BlobRangeRequest {
        blob_hash: [0xAB; 32],
        start_chunk: 2,
        chunk_count: 4,
    };
    let range = bob
        .fetch_blob_range(&alice.peer_id(), blob_req)
        .await
        .expect("blob range RPC");
    assert_eq!(&range[0..32], &[0xAB; 32]);

    // 5. Commit fetch RPC (authorized Bob succeeds; unauthorized Mallory fails).
    let commits = bob
        .fetch_commits(
            &alice.peer_id(),
            CommitFetchRequest {
                group_id: vec![1, 2, 3, 4],
                from_epoch: 7,
            },
        )
        .await
        .expect("authorized commit fetch");
    assert_eq!(commits.commits.len(), 1);
    assert_eq!(commits.commits[0].epoch, 7);

    let (s_mal, s_alice_m) = tokio::io::duplex(64 * 1024);
    let alice_m_task = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice_m).await }
    });
    mallory
        .connect_stream(s_mal, Some(alice.peer_id()))
        .await
        .expect("Mallory connects");
    let _ = alice_m_task.await;
    let unauth = mallory
        .fetch_commits(
            &alice.peer_id(),
            CommitFetchRequest {
                group_id: vec![1, 2, 3, 4],
                from_epoch: 7,
            },
        )
        .await
        .expect_err("unauthorized commit fetch must fail");
    assert!(matches!(unauth, TransportError::Protocol(_)));

    // 6. Shutdown clears sessions.
    alice.shutdown().await;
    bob.shutdown().await;
    mallory.shutdown().await;
}

#[tokio::test]
async fn tor_handshake_rejects_corrupted_signature_and_truncated_stream() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x41; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x42; 32]));
    let alice = TorTransport::new(TorConfig::new("/tmp/hs-a", "/tmp/hs-a-c"), alice_auth);
    let bob = TorTransport::new(TorConfig::new("/tmp/hs-b", "/tmp/hs-b-c"), bob_auth);

    // Truncated stream fails cleanly.
    let (s_client, s_server) = tokio::io::duplex(4096);
    drop(s_server);
    let trunc_err = bob
        .connect_stream(s_client, Some(alice.peer_id()))
        .await
        .expect_err("truncated stream must fail");
    assert!(matches!(trunc_err, TransportError::Io(_)));

    // Corrupted server signature fails verification on client.
    let (s_client, mut s_raw) = tokio::io::duplex(4096);
    let client_task = tokio::spawn({
        let bob = bob.clone();
        let alice_id = alice.peer_id();
        async move { bob.connect_stream(s_client, Some(alice_id)).await }
    });
    // Read client hello (2-byte len + 64-byte payload).
    let mut len_buf = [0u8; 2];
    s_raw.read_exact(&mut len_buf).await.expect("client len");
    let mut client_hello = vec![0u8; u16::from_be_bytes(len_buf) as usize];
    s_raw
        .read_exact(&mut client_hello)
        .await
        .expect("client hello");
    // Send server_hello (128 bytes) with invalid signature.
    let mut bogus_server_hello = vec![0x5Au8; 128];
    bogus_server_hello[32..64].copy_from_slice(&alice.peer_id().0);
    s_raw
        .write_all(&(bogus_server_hello.len() as u16).to_be_bytes())
        .await
        .expect("write len");
    s_raw
        .write_all(&bogus_server_hello)
        .await
        .expect("write bogus hello");
    s_raw.flush().await.expect("flush");

    let sig_err = client_task
        .await
        .expect("join")
        .expect_err("corrupted signature must fail");
    assert!(matches!(sig_err, TransportError::AuthFailed(_)));
}

#[tokio::test]
async fn tor_transport_rejects_oversize_frame_and_invalid_chunk_counts() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x51; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x52; 32]));
    let alice = TorTransport::new(TorConfig::new("/tmp/ov-a", "/tmp/ov-a-c"), alice_auth);
    let bob = TorTransport::new(TorConfig::new("/tmp/ov-b", "/tmp/ov-b-c"), bob_auth);

    let (s_bob, s_alice) = tokio::io::duplex(64 * 1024);
    let accept_task = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice).await }
    });
    bob.connect_stream(s_bob, Some(alice.peer_id()))
        .await
        .expect("connect");
    accept_task.await.expect("join").expect("accept");

    // Outbound frame > MAX_FRAME_BYTES is rejected.
    let too_big = Bytes::from(vec![0u8; MAX_FRAME_BYTES + 1]);
    let err = bob
        .send_frame(&alice.peer_id(), too_big)
        .await
        .expect_err("oversize frame must fail");
    assert!(matches!(err, TransportError::TooLarge { .. }));

    // Invalid blob range chunk counts (0 and > MAX_RANGE_CHUNKS) are rejected.
    let zero_err = bob
        .fetch_blob_range(
            &alice.peer_id(),
            BlobRangeRequest {
                blob_hash: [1u8; 32],
                start_chunk: 0,
                chunk_count: 0,
            },
        )
        .await
        .expect_err("chunk_count 0 must fail");
    assert!(matches!(zero_err, TransportError::InvalidArgument(_)));

    let over_err = bob
        .fetch_blob_range(
            &alice.peer_id(),
            BlobRangeRequest {
                blob_hash: [1u8; 32],
                start_chunk: 0,
                chunk_count: MAX_RANGE_CHUNKS + 1,
            },
        )
        .await
        .expect_err("chunk_count > MAX_RANGE_CHUNKS must fail");
    assert!(matches!(over_err, TransportError::InvalidArgument(_)));

    // Server-side wire decoder also rejects invalid chunk_count and wrong lengths.
    let mut bad_wire = [0u8; 48];
    bad_wire[40..48].copy_from_slice(&(MAX_RANGE_CHUNKS + 1).to_be_bytes());
    assert!(decode_blob_range_req(&bad_wire).is_err());
    assert!(decode_blob_range_req(&[0u8; 10]).is_err());
    const {
        assert!(MAX_RANGE_RESPONSE_BYTES > MAX_FRAME_BYTES);
    }

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn tor_session_replacement_and_shutdown_emit_disconnected() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x61; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x62; 32]));
    let alice = TorTransport::new(TorConfig::new("/tmp/rep-a", "/tmp/rep-a-c"), alice_auth);
    let bob = TorTransport::new(TorConfig::new("/tmp/rep-b", "/tmp/rep-b-c"), bob_auth);
    let mut alice_events = alice.peer_events();

    // Session 1.
    let (s_bob1, s_alice1) = tokio::io::duplex(64 * 1024);
    let accept1 = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice1).await }
    });
    bob.connect_stream(s_bob1, Some(alice.peer_id()))
        .await
        .expect("connect 1");
    accept1.await.expect("join 1").expect("accept 1");
    assert!(matches!(
        alice_events.recv().await.expect("event 1"),
        PeerEvent::Connected {
            kind: TransportKind::Tor,
            ..
        }
    ));

    // Session 2 replaces session 1 for the same peer.
    let (s_bob2, s_alice2) = tokio::io::duplex(64 * 1024);
    let accept2 = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice2).await }
    });
    bob.connect_stream(s_bob2, Some(alice.peer_id()))
        .await
        .expect("connect 2");
    accept2.await.expect("join 2").expect("accept 2");

    // Must observe Disconnected(replaced) followed by Connected for session 2.
    assert!(matches!(
        alice_events.recv().await.expect("replace disconnect"),
        PeerEvent::Disconnected {
            kind: TransportKind::Tor,
            reason,
            ..
        } if reason.contains("replaced")
    ));
    assert!(matches!(
        alice_events.recv().await.expect("event 2"),
        PeerEvent::Connected {
            kind: TransportKind::Tor,
            ..
        }
    ));

    // Frames continue working on the replacement session.
    bob.send_frame(&alice.peer_id(), Bytes::from_static(b"after-replace"))
        .await
        .expect("send on new session");
    assert!(matches!(
        alice_events.recv().await.expect("frame event"),
        PeerEvent::FrameReceived { frame, .. } if frame == Bytes::from_static(b"after-replace")
    ));

    // Shutdown must emit Disconnected for active sessions.
    alice.shutdown().await;
    assert!(matches!(
        alice_events.recv().await.expect("shutdown disconnect"),
        PeerEvent::Disconnected {
            kind: TransportKind::Tor,
            reason,
            ..
        } if reason == "shutdown"
    ));
    bob.shutdown().await;
}

struct BarrierBlobResponder {
    release: Arc<Notify>,
}

#[async_trait]
impl BlobRangeResponder for BarrierBlobResponder {
    async fn serve_range(
        &self,
        _from: PeerId,
        _req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        self.release.notified().await;
        Ok(Bytes::from_static(b"ok"))
    }
}

#[tokio::test]
async fn tor_rpc_concurrency_limit_returns_backpressure() {
    let release = Arc::new(Notify::new());
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x71; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x72; 32]));
    let alice = TorTransport::with_responders(
        TorConfig::new("/tmp/bp-a", "/tmp/bp-a-c"),
        alice_auth,
        CreditGate::default(),
        Some(Arc::new(BarrierBlobResponder {
            release: Arc::clone(&release),
        })),
        None,
    );
    let bob = TorTransport::new(TorConfig::new("/tmp/bp-b", "/tmp/bp-b-c"), bob_auth);

    let (s_bob, s_alice) = tokio::io::duplex(256 * 1024);
    let accept = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice).await }
    });
    bob.connect_stream(s_bob, Some(alice.peer_id()))
        .await
        .expect("connect");
    accept.await.expect("join").expect("accept");

    // Launch MAX_CONCURRENT_RPCS_PER_PEER + 2 concurrent blob RPCs while the responder is blocked.
    let mut handles = Vec::new();
    for i in 0..(MAX_CONCURRENT_RPCS_PER_PEER + 2) {
        let bob = bob.clone();
        let alice_id = alice.peer_id();
        handles.push(tokio::spawn(async move {
            bob.fetch_blob_range(
                &alice_id,
                BlobRangeRequest {
                    blob_hash: [i as u8; 32],
                    start_chunk: 0,
                    chunk_count: 1,
                },
            )
            .await
        }));
    }

    // Wait briefly so all requests reach the server and at least 2 hit backpressure.
    tokio::time::sleep(Duration::from_millis(100)).await;
    release.notify_waiters();

    let mut ok_count = 0usize;
    let mut bp_count = 0usize;
    for h in handles {
        match h.await.expect("join") {
            Ok(_) => ok_count += 1,
            Err(TransportError::Protocol(msg)) if msg.contains("backpressure") => bp_count += 1,
            Err(other) => panic!("unexpected RPC error: {other:?}"),
        }
    }
    assert!(bp_count >= 1, "expected at least one backpressure error");
    assert!(ok_count <= MAX_CONCURRENT_RPCS_PER_PEER);

    alice.shutdown().await;
    bob.shutdown().await;
}

#[tokio::test]
async fn tor_drop_aborts_tasks_and_disconnects_peer() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x81; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x82; 32]));
    let alice = TorTransport::new(TorConfig::new("/tmp/drp-a", "/tmp/drp-a-c"), alice_auth);
    let bob = TorTransport::new(TorConfig::new("/tmp/drp-b", "/tmp/drp-b-c"), bob_auth);
    let mut bob_events = bob.peer_events();

    let (s_bob, s_alice) = tokio::io::duplex(64 * 1024);
    let accept = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice).await }
    });
    bob.connect_stream(s_bob, Some(alice.peer_id()))
        .await
        .expect("connect");
    let alice_peer = alice.peer_id();
    accept.await.expect("join").expect("accept");

    assert!(matches!(
        bob_events.recv().await.expect("connected"),
        PeerEvent::Connected { .. }
    ));

    // Drop the last public handle of `alice` without calling `shutdown()`.
    drop(alice);

    // Bob must observe Disconnected because Alice's background reader task was aborted.
    let evt = tokio::time::timeout(Duration::from_secs(2), bob_events.recv())
        .await
        .expect("disconnect event timeout")
        .expect("disconnect event");
    assert!(matches!(
        evt,
        PeerEvent::Disconnected { peer_id, kind: TransportKind::Tor, .. } if peer_id == alice_peer
    ));

    bob.shutdown().await;
}

struct LargeCommitResponder;

#[async_trait]
impl CommitFetchResponder for LargeCommitResponder {
    async fn serve_commits(
        &self,
        _from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let commits = (0..4u64)
            .map(|i| CommitEntry {
                epoch: req.from_epoch + i,
                commit_bytes: Bytes::from(vec![0xABu8; 768 * 1024]),
            })
            .collect();
        Ok(CommitFetchResponse { commits })
    }
}

#[tokio::test]
async fn tor_fetch_commits_supports_3_mib_response() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x91; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x92; 32]));
    let alice = TorTransport::with_responders(
        TorConfig::new("/tmp/lg-a", "/tmp/lg-a-c"),
        alice_auth,
        CreditGate::default(),
        None,
        Some(Arc::new(LargeCommitResponder)),
    );
    let bob = TorTransport::new(TorConfig::new("/tmp/lg-b", "/tmp/lg-b-c"), bob_auth);

    let (s_bob, s_alice) = tokio::io::duplex(4 * 1024 * 1024);
    let accept = tokio::spawn({
        let alice = alice.clone();
        async move { alice.accept_stream(s_alice).await }
    });
    bob.connect_stream(s_bob, Some(alice.peer_id()))
        .await
        .expect("connect");
    accept.await.expect("join").expect("accept");

    let resp = bob
        .fetch_commits(
            &alice.peer_id(),
            CommitFetchRequest {
                group_id: vec![1, 2, 3],
                from_epoch: 5,
            },
        )
        .await
        .expect("3 MiB commit response must succeed");
    assert_eq!(resp.commits.len(), 4);
    let total_bytes: usize = resp.commits.iter().map(|c| c.commit_bytes.len()).sum();
    assert_eq!(total_bytes, 3 * 1024 * 1024);

    alice.shutdown().await;
    bob.shutdown().await;
}
