use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
use mesh_chat_p2p::limits::{MAX_BLE_FRAME_BYTES, MAX_FRAME_BYTES};
use mesh_chat_p2p::{
    BlobRangeRequest, BlobRangeResponder, CreditGate, Ed25519Authenticator, FrameAuthenticator,
    InMemoryHub, LanTransport, MeshTransport, PeerEndpointInfo, PeerEvent, PeerId, TransportError,
    validate_ble_frame,
};
use tokio::net::TcpListener;

struct StaticBlobResponder {
    expected_hash: [u8; 32],
    allowed_peer: Option<PeerId>,
    payload: Bytes,
}

#[async_trait]
impl BlobRangeResponder for StaticBlobResponder {
    async fn serve_range(
        &self,
        from: PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        if let Some(allowed) = self.allowed_peer
            && from != allowed
        {
            return Err(TransportError::AuthFailed("unauthorized peer".to_string()));
        }
        if req.blob_hash != self.expected_hash {
            return Err(TransportError::PeerNotFound("unknown blob".to_string()));
        }
        Ok(self.payload.clone())
    }
}

struct AllowlistAuthenticator {
    inner: Ed25519Authenticator,
    allowed: BTreeSet<PeerId>,
}

impl FrameAuthenticator for AllowlistAuthenticator {
    fn peer_id(&self) -> PeerId {
        self.inner.peer_id()
    }

    fn authorize_peer(&self, peer_id: &PeerId) -> Result<(), TransportError> {
        if self.allowed.contains(peer_id) {
            Ok(())
        } else {
            Err(TransportError::AuthFailed(
                "peer not in allowlist".to_string(),
            ))
        }
    }

    fn sign_challenge(&self, transcript: &[u8]) -> Result<[u8; 64], TransportError> {
        self.inner.sign_challenge(transcript)
    }

    fn verify_peer_signature(
        &self,
        peer_id: &PeerId,
        transcript: &[u8],
        signature: &[u8; 64],
    ) -> Result<(), TransportError> {
        self.inner
            .verify_peer_signature(peer_id, transcript, signature)
    }
}

#[tokio::test]
async fn credit_gate_blocks_until_granted_and_enforces_monotonic_generations() {
    let gate = Arc::new(CreditGate::new(1, MAX_FRAME_BYTES));
    assert_eq!(gate.generation(), 1);

    let generation = gate.acquire(128).await.unwrap();
    assert_eq!(generation, 1);
    assert_eq!(gate.available_frames(), 0);

    let gate_clone = Arc::clone(&gate);
    let waiter = tokio::spawn(async move { gate_clone.acquire(128).await });
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!(!waiter.is_finished());

    // Wrong generation grant is ignored.
    assert!(!gate.grant_credits(99, 1, 128));
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!waiter.is_finished());

    // Matching generation unblocks the waiter.
    assert!(gate.grant_credits(1, 1, 128));
    assert_eq!(waiter.await.unwrap().unwrap(), 1);

    // Non-increasing generation registration is rejected.
    assert!(matches!(
        gate.register_generation(1).unwrap_err(),
        TransportError::InvalidArgument(_)
    ));

    // Advancing to generation 2 rejects generation 1 grants.
    gate.register_generation(2).unwrap();
    assert!(!gate.grant_credits(1, 1, 128));
    assert!(gate.grant_credits(2, 1, 128));
}

#[tokio::test]
async fn credit_gate_does_not_lose_wakeups_under_concurrent_grants() {
    let gate = Arc::new(CreditGate::new(1, MAX_FRAME_BYTES));
    for _ in 0..200 {
        let g = gate.acquire(64).await.unwrap();
        let gate_w = Arc::clone(&gate);
        let waiter = tokio::spawn(async move { gate_w.acquire(64).await });
        tokio::task::yield_now().await;
        assert!(gate.grant_credits(g, 1, 64));
        let next_g = tokio::time::timeout(Duration::from_secs(1), waiter)
            .await
            .expect("credit waiter hung due to lost wakeup")
            .unwrap()
            .unwrap();
        assert_eq!(next_g, g);
        assert!(gate.grant_credits(next_g, 1, 64));
    }
}

#[tokio::test]
async fn in_memory_transport_delivers_frames_and_blob_ranges() {
    let hub = InMemoryHub::new();
    let alice_id = PeerId([1u8; 32]);
    let bob_id = PeerId([2u8; 32]);
    let blob_hash = [0xAAu8; 32];

    let bob_responder = Arc::new(StaticBlobResponder {
        expected_hash: blob_hash,
        allowed_peer: Some(alice_id),
        payload: Bytes::from_static(b"bao-chunk-payload"),
    });

    let alice = hub.register_peer(alice_id, None);
    let bob = hub.register_peer(bob_id, Some(bob_responder));

    let mut bob_events = bob.peer_events();
    alice
        .start(PeerEndpointInfo {
            peer_id: alice_id,
            display_name: Some("Alice".to_string()),
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    bob.start(PeerEndpointInfo {
        peer_id: bob_id,
        display_name: Some("Bob".to_string()),
        lan_addrs: vec![],
    })
    .await
    .unwrap();

    alice
        .send_frame(&bob_id, Bytes::from_static(b"hello-in-memory"))
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(PeerEvent::FrameReceived { from, frame, .. }) = bob_events.recv().await {
                return (from, frame);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(received.0, alice_id);
    assert_eq!(received.1, Bytes::from_static(b"hello-in-memory"));

    let chunk = alice
        .fetch_blob_range(
            &bob_id,
            BlobRangeRequest {
                blob_hash,
                start_chunk: 0,
                chunk_count: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(chunk, Bytes::from_static(b"bao-chunk-payload"));
}

#[tokio::test]
async fn lan_transport_authenticates_exchanges_frames_and_serves_blob_ranges() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x11u8; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x22u8; 32]));
    let alice_id = alice_auth.peer_id();
    let bob_id = bob_auth.peer_id();
    let blob_hash = [0x55u8; 32];

    let bob_responder = Arc::new(StaticBlobResponder {
        expected_hash: blob_hash,
        allowed_peer: Some(alice_id),
        payload: Bytes::from_static(b"lan-bao-verified-range"),
    });

    let alice_credits = Arc::new(CreditGate::default());
    let bob_credits = Arc::new(CreditGate::default());
    let alice = LanTransport::new(
        alice_auth,
        alice_credits,
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    let bob = LanTransport::new(
        bob_auth,
        Arc::clone(&bob_credits),
        Some(bob_responder),
        "127.0.0.1:0".parse().unwrap(),
    );

    let mut bob_events = bob.peer_events();
    alice
        .start(PeerEndpointInfo {
            peer_id: alice_id,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    bob.start(PeerEndpointInfo {
        peer_id: bob_id,
        display_name: None,
        lan_addrs: vec![],
    })
    .await
    .unwrap();

    let bob_addr = bob.local_addr().await.unwrap();
    assert_eq!(alice.connect(bob_addr, Some(bob_id)).await.unwrap(), bob_id);

    alice
        .send_frame(&bob_id, Bytes::from_static(b"encrypted-lan-frame"))
        .await
        .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(PeerEvent::FrameReceived {
                from,
                generation,
                frame,
                ..
            }) = bob_events.recv().await
            {
                bob_credits.grant_credits(generation, 1, frame.len());
                return (from, frame);
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got.0, alice_id);
    assert_eq!(got.1, Bytes::from_static(b"encrypted-lan-frame"));

    let range = alice
        .fetch_blob_range(
            &bob_id,
            BlobRangeRequest {
                blob_hash,
                start_chunk: 0,
                chunk_count: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(range, Bytes::from_static(b"lan-bao-verified-range"));

    let oversize = Bytes::from(vec![0u8; MAX_FRAME_BYTES + 1]);
    let err = alice.send_frame(&bob_id, oversize).await.unwrap_err();
    assert!(matches!(err, TransportError::TooLarge { .. }));
}

#[tokio::test]
async fn lan_reconnect_does_not_evict_replacement_session() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x61u8; 32]));
    let bob_auth = Arc::new(Ed25519Authenticator::from_seed([0x62u8; 32]));
    let alice_id = alice_auth.peer_id();
    let bob_id = bob_auth.peer_id();

    let alice = LanTransport::new(
        alice_auth,
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    let bob = LanTransport::new(
        bob_auth,
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    let mut bob_events = bob.peer_events();

    alice
        .start(PeerEndpointInfo {
            peer_id: alice_id,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    bob.start(PeerEndpointInfo {
        peer_id: bob_id,
        display_name: None,
        lan_addrs: vec![],
    })
    .await
    .unwrap();

    let bob_addr = bob.local_addr().await.unwrap();
    alice.connect(bob_addr, Some(bob_id)).await.unwrap();
    // Reconnect a second time, replacing the first session.
    alice.connect(bob_addr, Some(bob_id)).await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;

    // Replacement session must still work.
    alice
        .send_frame(&bob_id, Bytes::from_static(b"after-reconnect"))
        .await
        .unwrap();

    let got = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Ok(PeerEvent::FrameReceived { frame, .. }) = bob_events.recv().await {
                return frame;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, Bytes::from_static(b"after-reconnect"));
}

#[tokio::test]
async fn lan_endpoint_substitution_and_unauthorized_peer_are_rejected() {
    let alice_auth = Arc::new(Ed25519Authenticator::from_seed([0x33u8; 32]));
    let impostor_auth = Arc::new(Ed25519Authenticator::from_seed([0x44u8; 32]));
    let expected_bob_id = PeerId([0x99u8; 32]);

    let alice = LanTransport::new(
        alice_auth.clone(),
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    let impostor = LanTransport::new(
        impostor_auth.clone(),
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );

    alice
        .start(PeerEndpointInfo {
            peer_id: alice_auth.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    impostor
        .start(PeerEndpointInfo {
            peer_id: impostor_auth.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();

    let impostor_addr = impostor.local_addr().await.unwrap();
    let err = alice
        .connect(impostor_addr, Some(expected_bob_id))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::EndpointMismatch { .. }));

    // Allowlist rejection on responder/initiator.
    let gated_auth = Arc::new(AllowlistAuthenticator {
        inner: Ed25519Authenticator::from_seed([0x55u8; 32]),
        allowed: BTreeSet::from([expected_bob_id]),
    });
    let gated = LanTransport::new(
        gated_auth.clone(),
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    gated
        .start(PeerEndpointInfo {
            peer_id: gated_auth.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let gated_addr = gated.local_addr().await.unwrap();
    let err = alice.connect(gated_addr, None).await.unwrap_err();
    assert!(matches!(
        err,
        TransportError::AuthFailed(_) | TransportError::Closed | TransportError::Io(_)
    ));
}

#[tokio::test]
async fn lan_shutdown_and_drop_release_listening_port() {
    let auth = Arc::new(Ed25519Authenticator::from_seed([0x77u8; 32]));
    let peer_id = auth.peer_id();

    let transport = LanTransport::new(
        auth.clone(),
        Arc::new(CreditGate::default()),
        None,
        "127.0.0.1:0".parse().unwrap(),
    );
    transport
        .start(PeerEndpointInfo {
            peer_id,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let addr = transport.local_addr().await.unwrap();
    // Duplicate start is rejected.
    assert!(matches!(
        transport
            .start(PeerEndpointInfo {
                peer_id,
                display_name: None,
                lan_addrs: vec![],
            })
            .await
            .unwrap_err(),
        TransportError::InvalidArgument(_)
    ));

    transport.shutdown().await;
    drop(transport);
    tokio::time::sleep(Duration::from_millis(30)).await;

    // Port must be free to rebind immediately.
    let rebound = TcpListener::bind(addr).await.unwrap();
    drop(rebound);
}

#[test]
fn ble_frame_enforces_512_byte_ceiling() {
    assert!(validate_ble_frame(&vec![0xAB; MAX_BLE_FRAME_BYTES]).is_ok());
    let err = validate_ble_frame(&vec![0xAB; MAX_BLE_FRAME_BYTES + 1]).unwrap_err();
    assert!(matches!(err, TransportError::TooLarge { .. }));
    assert!(matches!(
        validate_ble_frame(&[]).unwrap_err(),
        TransportError::InvalidArgument(_)
    ));
}

#[test]
fn public_repo_hygiene_has_no_private_references() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let forbidden = [
        "afstanton/mesh.git",
        "afstanton/mesh/",
        "code/experiments",
        "mesh-kernel",
        "mesh-workbench",
        "Notion",
    ];
    for rel in ["Cargo.toml", "AGENTS.md", "README.md"] {
        let content = fs::read_to_string(root.join(rel)).unwrap();
        for needle in forbidden {
            assert!(
                !content.contains(needle),
                "{rel} contains forbidden reference: {needle}"
            );
        }
    }
    for entry in fs::read_dir(root.join("src")).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("rs") {
            let content = fs::read_to_string(&path).unwrap();
            for needle in forbidden {
                assert!(
                    !content.contains(needle),
                    "{} contains forbidden reference: {needle}",
                    path.display()
                );
            }
        }
    }
}
