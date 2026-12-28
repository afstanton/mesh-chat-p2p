#[cfg(feature = "iroh")]
use std::collections::HashMap;
use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use bytes::Bytes;
#[cfg(feature = "iroh")]
use mesh_chat_p2p::{BlobRangeRequest, BlobRangeResponder, TransportKind};
use mesh_chat_p2p::{
    CarrierCache, CarrierConfig, CommitEntry, CommitFetchRequest, CommitFetchResponder,
    CommitFetchResponse, CreditGate, Ed25519Authenticator, FrameAuthenticator, InMemoryHub,
    LanTransport, MeshTransport, PeerEndpointInfo, PeerEvent, PeerId, TransportError,
};

#[cfg(feature = "iroh")]
struct MapBlobResponder {
    chunks: HashMap<[u8; 32], Bytes>,
}

#[cfg(feature = "iroh")]
#[async_trait]
impl BlobRangeResponder for MapBlobResponder {
    async fn serve_range(
        &self,
        _from: PeerId,
        req: BlobRangeRequest,
    ) -> Result<Bytes, TransportError> {
        self.chunks
            .get(&req.blob_hash)
            .cloned()
            .ok_or_else(|| TransportError::PeerNotFound("blob not found".to_string()))
    }
}

struct CarrierCommitResponder {
    cache: Arc<Mutex<CarrierCache>>,
    now: u64,
}

#[async_trait]
impl CommitFetchResponder for CarrierCommitResponder {
    async fn serve_commits(
        &self,
        _from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        let guard = self.cache.lock().expect("carrier mutex");
        let commits = guard.commits_from_epoch(&req.group_id, req.from_epoch, self.now);
        Ok(CommitFetchResponse { commits })
    }
}

#[cfg(feature = "iroh")]
struct AllowlistAuthenticator {
    inner: Ed25519Authenticator,
    allowed: PeerId,
}

#[cfg(feature = "iroh")]
impl FrameAuthenticator for AllowlistAuthenticator {
    fn peer_id(&self) -> PeerId {
        self.inner.peer_id()
    }

    fn authorize_peer(&self, peer_id: &PeerId) -> Result<(), TransportError> {
        if *peer_id == self.allowed {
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

#[test]
fn carrier_cache_enforces_per_peer_global_ttl_purge_and_commit_bounds() {
    // Each 25-byte frame with 7-byte group_id costs 25 + 7 + 160 = 192 bytes.
    // Each 40-byte frame with 7-byte group_id costs 40 + 7 + 160 = 207 bytes.
    let mut cache = CarrierCache::new(CarrierConfig {
        max_total_bytes: 600,
        max_per_peer_bytes: 250,
        ttl_secs: 100,
        max_commits_per_group: 3,
    });
    let peer_a = PeerId([0x01; 32]);
    let peer_b = PeerId([0x02; 32]);
    let peer_c = PeerId([0x03; 32]);
    let group_1 = b"group-1".to_vec();
    let group_2 = b"group-2".to_vec();

    // Idempotent dedup on (peer, delivery_id).
    assert!(
        cache
            .enqueue_for_peer(
                group_1.clone(),
                peer_a,
                [0xAA; 32],
                Bytes::from(vec![1u8; 25]),
                1000
            )
            .unwrap()
    );
    assert!(
        !cache
            .enqueue_for_peer(
                group_1.clone(),
                peer_a,
                [0xAA; 32],
                Bytes::from(vec![1u8; 25]),
                1000
            )
            .unwrap()
    );
    assert_eq!(cache.peer_bytes(&peer_a), 192);

    // Per-peer 250-byte cap evicts oldest frame for peer_a.
    assert!(
        cache
            .enqueue_for_peer(
                group_1.clone(),
                peer_a,
                [0xAB; 32],
                Bytes::from(vec![2u8; 25]),
                1001
            )
            .unwrap()
    );
    assert_eq!(cache.peer_bytes(&peer_a), 192);
    assert_eq!(cache.peek_for_peer(&peer_a, 1001).len(), 1);
    assert_eq!(
        cache.peek_for_peer(&peer_a, 1001)[0].delivery_id,
        [0xAB; 32]
    );

    // Fill peer_b and peer_c to exercise global 600-byte FIFO eviction (192 + 207 + 207 = 606 > 600).
    assert!(
        cache
            .enqueue_for_peer(
                group_1.clone(),
                peer_b,
                [0xB1; 32],
                Bytes::from(vec![3u8; 40]),
                1002
            )
            .unwrap()
    );
    assert!(
        cache
            .enqueue_for_peer(
                group_2.clone(),
                peer_c,
                [0xC1; 32],
                Bytes::from(vec![4u8; 40]),
                1003
            )
            .unwrap()
    );
    assert!(cache.total_bytes() <= 600);
    // Oldest global (peer_a's frame) was evicted.
    assert_eq!(cache.peer_bytes(&peer_a), 0);

    // Purge-on-removal for group_1 removes peer_b without touching group_2 (peer_c).
    assert_eq!(cache.purge_peer_in_group(&group_1, &peer_b), 1);
    assert_eq!(cache.peer_bytes(&peer_b), 0);
    assert_eq!(cache.peer_bytes(&peer_c), 207);

    // Confirm delivered removes peer_c's frame.
    assert!(cache.confirm_delivered(&peer_c, &[0xC1; 32]));
    assert_eq!(cache.total_bytes(), 0);

    // Commit cache: max_commits_per_group = 3 retains newest 3 epochs.
    for ep in 1..=5u64 {
        cache
            .cache_commit(
                group_1.clone(),
                ep,
                Bytes::from(vec![ep as u8; 10]),
                1000 + ep,
            )
            .unwrap();
    }
    assert_eq!(cache.cached_commit_count(&group_1), 3);
    let fetched = cache.commits_from_epoch(&group_1, 4, 1005);
    assert_eq!(
        fetched,
        vec![
            CommitEntry {
                epoch: 4,
                commit_bytes: Bytes::from(vec![4u8; 10])
            },
            CommitEntry {
                epoch: 5,
                commit_bytes: Bytes::from(vec![5u8; 10])
            },
        ]
    );

    // TTL expiration prunes expired commits.
    assert_eq!(cache.prune_expired(1200), 3);
    assert_eq!(cache.total_bytes(), 0);
}

#[tokio::test]
async fn in_memory_and_lan_fetch_commits_round_trip() {
    let cache = Arc::new(Mutex::new(CarrierCache::default()));
    let gid = b"grp-catchup".to_vec();
    {
        let mut g = cache.lock().unwrap();
        g.cache_commit(gid.clone(), 2, Bytes::from_static(b"commit-2"), 100)
            .unwrap();
        g.cache_commit(gid.clone(), 3, Bytes::from_static(b"commit-3"), 101)
            .unwrap();
    }
    let commit_resp = Arc::new(CarrierCommitResponder {
        cache: Arc::clone(&cache),
        now: 150,
    });

    // InMemoryTransport commit fetch
    let hub = InMemoryHub::new();
    let alice_id = PeerId([0x11; 32]);
    let bob_id = PeerId([0x22; 32]);
    let alice_mem = hub.register_peer_with_responders(alice_id, None, Some(commit_resp.clone()));
    let bob_mem = hub.register_peer(bob_id, None);
    alice_mem
        .start(PeerEndpointInfo {
            peer_id: alice_id,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    bob_mem
        .start(PeerEndpointInfo {
            peer_id: bob_id,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();

    let resp = bob_mem
        .fetch_commits(
            &alice_id,
            CommitFetchRequest {
                group_id: gid.clone(),
                from_epoch: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.commits.len(), 2);
    assert_eq!(resp.commits[0].epoch, 2);
    assert_eq!(
        resp.commits[1].commit_bytes,
        Bytes::from_static(b"commit-3")
    );

    // LanTransport commit fetch
    let auth_a = Arc::new(Ed25519Authenticator::from_seed([0x31; 32]));
    let auth_b = Arc::new(Ed25519Authenticator::from_seed([0x32; 32]));
    let lan_a = LanTransport::new_with_responders(
        auth_a.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        Some(commit_resp),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    let lan_b = LanTransport::new(
        auth_b.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    lan_a
        .start(PeerEndpointInfo {
            peer_id: auth_a.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    lan_b
        .start(PeerEndpointInfo {
            peer_id: auth_b.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let addr_a = lan_a.local_addr().await.unwrap();
    lan_b.connect(addr_a, Some(auth_a.peer_id())).await.unwrap();

    let lan_resp = lan_b
        .fetch_commits(
            &auth_a.peer_id(),
            CommitFetchRequest {
                group_id: gid,
                from_epoch: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(lan_resp.commits.len(), 1);
    assert_eq!(lan_resp.commits[0].epoch, 3);
    assert_eq!(
        lan_resp.commits[0].commit_bytes,
        Bytes::from_static(b"commit-3")
    );

    lan_a.shutdown().await;
    lan_b.shutdown().await;
}

#[cfg(feature = "iroh")]
#[tokio::test]
async fn iroh_transport_frames_blobs_commits_and_rejects_mismatch_and_unauthorized() {
    use mesh_chat_p2p::{IrohConfig, IrohRelayConfig, IrohTransport};

    let auth_a = Arc::new(Ed25519Authenticator::from_seed([0xA1; 32]));
    let auth_b = Arc::new(Ed25519Authenticator::from_seed([0xB2; 32]));

    let blob_hash = [0x77; 32];
    let blob_payload = Bytes::from(vec![0x5A; 32 * 1024]);
    let mut chunks = HashMap::new();
    chunks.insert(blob_hash, blob_payload.clone());
    let blob_resp = Arc::new(MapBlobResponder { chunks });

    let cache = Arc::new(Mutex::new(CarrierCache::default()));
    let gid = b"iroh-group".to_vec();
    {
        let mut g = cache.lock().unwrap();
        g.cache_commit(gid.clone(), 5, Bytes::from_static(b"iroh-commit-5"), 500)
            .unwrap();
    }
    let commit_resp = Arc::new(CarrierCommitResponder {
        cache: Arc::clone(&cache),
        now: 550,
    });

    let cfg = IrohConfig {
        secret_key: None,
        relay: IrohRelayConfig::Disabled,
        enable_discovery: false,
        alpn: mesh_chat_p2p::limits::MESH_CHAT_IROH_ALPN.to_vec(),
    };

    let credits_a = Arc::new(CreditGate::new(64, 1024 * 1024));
    let credits_b = Arc::new(CreditGate::new(64, 1024 * 1024));

    let iroh_a = IrohTransport::new(
        cfg.clone(),
        auth_a.clone(),
        credits_a.clone(),
        Some(blob_resp),
        Some(commit_resp),
    );
    let iroh_b = IrohTransport::new(cfg.clone(), auth_b.clone(), credits_b.clone(), None, None);

    iroh_a
        .start(PeerEndpointInfo {
            peer_id: auth_a.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    iroh_b
        .start(PeerEndpointInfo {
            peer_id: auth_b.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();

    let mut events_a = iroh_a.peer_events();
    let addr_a = iroh_a.endpoint_addr().await.unwrap();

    // Endpoint substitution: expecting wrong PeerId must fail with EndpointMismatch.
    let err = iroh_b
        .connect_peer(addr_a.clone(), Some(PeerId([0xFF; 32])))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::EndpointMismatch { .. }));

    // Connect with expected PeerId.
    let connected_id = iroh_b
        .connect_peer(addr_a.clone(), Some(auth_a.peer_id()))
        .await
        .unwrap();
    assert_eq!(connected_id, auth_a.peer_id());

    // Send chat frame B -> A.
    let msg = Bytes::from_static(b"hello over iroh quic");
    iroh_b
        .send_frame(&auth_a.peer_id(), msg.clone())
        .await
        .unwrap();

    let received = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            match events_a.recv().await.unwrap() {
                PeerEvent::FrameReceived {
                    from,
                    kind,
                    generation,
                    frame,
                } => {
                    assert_eq!(from, auth_b.peer_id());
                    assert_eq!(kind, TransportKind::Iroh);
                    credits_a.grant_credits(generation, 1, frame.len());
                    break frame;
                }
                _ => continue,
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(received, msg);

    // Fetch blob range B -> A.
    let fetched_blob = iroh_b
        .fetch_blob_range(
            &auth_a.peer_id(),
            BlobRangeRequest {
                blob_hash,
                start_chunk: 0,
                chunk_count: 2,
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched_blob, blob_payload);

    // Fetch missed commits B -> A.
    let fetched_commits = iroh_b
        .fetch_commits(
            &auth_a.peer_id(),
            CommitFetchRequest {
                group_id: gid,
                from_epoch: 5,
            },
        )
        .await
        .unwrap();
    assert_eq!(fetched_commits.commits.len(), 1);
    assert_eq!(
        fetched_commits.commits[0].commit_bytes,
        Bytes::from_static(b"iroh-commit-5")
    );

    // Unauthorized peer is rejected by AllowlistAuthenticator.
    let auth_c_allow = Arc::new(AllowlistAuthenticator {
        inner: Ed25519Authenticator::from_seed([0xC3; 32]),
        allowed: PeerId([0xEE; 32]), // does not allow auth_a
    });
    let iroh_c = IrohTransport::new(
        cfg,
        auth_c_allow,
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        None,
    );
    iroh_c
        .start(PeerEndpointInfo {
            peer_id: PeerId(Ed25519Authenticator::from_seed([0xC3; 32]).peer_id().0),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let unauth_err = iroh_c.connect_peer(addr_a, None).await.unwrap_err();
    assert!(matches!(unauth_err, TransportError::AuthFailed(_)));

    iroh_c.shutdown().await;
    iroh_b.shutdown().await;
    iroh_a.shutdown().await;
}

#[test]
fn carrier_cache_retains_newest_commits_and_bounds_tiny_frames() {
    let mut cache = CarrierCache::new(CarrierConfig {
        max_total_bytes: 2048,
        max_per_peer_bytes: 500,
        ttl_secs: 100,
        max_commits_per_group: 2,
    });
    let gid = b"grp".to_vec();

    // Old commit arriving after newer epochs must not evict newest epochs.
    cache
        .cache_commit(gid.clone(), 2, Bytes::from_static(b"ep2"), 10)
        .unwrap();
    cache
        .cache_commit(gid.clone(), 3, Bytes::from_static(b"ep3"), 11)
        .unwrap();
    cache
        .cache_commit(gid.clone(), 1, Bytes::from_static(b"ep1"), 12)
        .unwrap();
    let retained: Vec<u64> = cache
        .commits_from_epoch(&gid, 0, 12)
        .into_iter()
        .map(|c| c.epoch)
        .collect();
    assert_eq!(retained, vec![2, 3]);

    // Tiny 1-byte frames are charged CARRIER_ENTRY_OVERHEAD_BYTES (160) + gid len (3) + 1 = 164 bytes.
    // With max_per_peer_bytes = 500, at most 3 tiny frames fit (3 * 164 = 492 <= 500).
    let peer = PeerId([0x44; 32]);
    for i in 0..10u8 {
        assert!(
            cache
                .enqueue_for_peer(gid.clone(), peer, [i; 32], Bytes::from(vec![1u8]), 20)
                .unwrap()
        );
    }
    assert_eq!(cache.peek_for_peer(&peer, 20).len(), 3);
    assert!(cache.peer_bytes(&peer) <= 500);
}

struct BadOrderCommitResponder {
    commits: Vec<CommitEntry>,
}

#[async_trait]
impl CommitFetchResponder for BadOrderCommitResponder {
    async fn serve_commits(
        &self,
        _from: PeerId,
        _req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        Ok(CommitFetchResponse {
            commits: self.commits.clone(),
        })
    }
}

#[tokio::test]
async fn fetch_commits_rejects_unordered_and_out_of_range_epochs() {
    let hub = InMemoryHub::new();
    let alice_id = PeerId([0x11; 32]);
    let bob_id = PeerId([0x22; 32]);
    let bad_resp = Arc::new(BadOrderCommitResponder {
        commits: vec![
            CommitEntry {
                epoch: 5,
                commit_bytes: Bytes::from_static(b"c5"),
            },
            CommitEntry {
                epoch: 4,
                commit_bytes: Bytes::from_static(b"c4"),
            },
        ],
    });
    let alice = hub.register_peer_with_responders(alice_id, None, Some(bad_resp));
    let bob = hub.register_peer(bob_id, None);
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

    let err = bob
        .fetch_commits(
            &alice_id,
            CommitFetchRequest {
                group_id: b"g".to_vec(),
                from_epoch: 4,
            },
        )
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::Protocol(_)));
}

#[tokio::test]
async fn lan_fetch_commits_supports_responses_over_2_mib() {
    let mut cache = CarrierCache::default();
    let gid = b"large-commits".to_vec();
    for ep in 1..=3u64 {
        cache
            .cache_commit(gid.clone(), ep, Bytes::from(vec![ep as u8; 900_000]), 100)
            .unwrap();
    }
    let commit_resp = Arc::new(CarrierCommitResponder {
        cache: Arc::new(Mutex::new(cache)),
        now: 110,
    });
    let auth_a = Arc::new(Ed25519Authenticator::from_seed([0x71; 32]));
    let auth_b = Arc::new(Ed25519Authenticator::from_seed([0x72; 32]));
    let lan_a = LanTransport::new_with_responders(
        auth_a.clone(),
        Arc::new(CreditGate::new(64, 8 * 1024 * 1024)),
        None,
        Some(commit_resp),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    let lan_b = LanTransport::new(
        auth_b.clone(),
        Arc::new(CreditGate::new(64, 8 * 1024 * 1024)),
        None,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    lan_a
        .start(PeerEndpointInfo {
            peer_id: auth_a.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    lan_b
        .start(PeerEndpointInfo {
            peer_id: auth_b.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let addr_a = lan_a.local_addr().await.unwrap();
    lan_b.connect(addr_a, Some(auth_a.peer_id())).await.unwrap();

    let resp = lan_b
        .fetch_commits(
            &auth_a.peer_id(),
            CommitFetchRequest {
                group_id: gid,
                from_epoch: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(resp.commits.len(), 3);
    assert_eq!(resp.commits[0].commit_bytes.len(), 900_000);
    assert_eq!(resp.commits[2].commit_bytes.len(), 900_000);

    lan_a.shutdown().await;
    lan_b.shutdown().await;
}

#[cfg(feature = "iroh")]
#[tokio::test]
async fn iroh_session_replacement_and_config_debug_redaction() {
    use mesh_chat_p2p::{IrohConfig, IrohRelayConfig, IrohTransport};

    let secret = [0x9E; 32];
    let cfg = IrohConfig {
        secret_key: Some(secret),
        relay: IrohRelayConfig::Disabled,
        enable_discovery: false,
        alpn: mesh_chat_p2p::limits::MESH_CHAT_IROH_ALPN.to_vec(),
    };
    let debug_str = format!("{cfg:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains("158")); // 0x9E = 158

    let auth_a = Arc::new(Ed25519Authenticator::from_seed([0xD1; 32]));
    let auth_b = Arc::new(Ed25519Authenticator::from_seed([0xD2; 32]));
    let cfg_no_key = IrohConfig {
        secret_key: None,
        relay: IrohRelayConfig::Disabled,
        enable_discovery: false,
        alpn: mesh_chat_p2p::limits::MESH_CHAT_IROH_ALPN.to_vec(),
    };
    let iroh_a = IrohTransport::new(
        cfg_no_key.clone(),
        auth_a.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        None,
    );
    let iroh_b1 = IrohTransport::new(
        cfg_no_key.clone(),
        auth_b.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        None,
    );
    let iroh_b2 = IrohTransport::new(
        cfg_no_key,
        auth_b.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        None,
    );

    iroh_a
        .start(PeerEndpointInfo {
            peer_id: auth_a.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    iroh_b1
        .start(PeerEndpointInfo {
            peer_id: auth_b.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    iroh_b2
        .start(PeerEndpointInfo {
            peer_id: auth_b.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();

    let addr_a = iroh_a.endpoint_addr().await.unwrap();
    iroh_b1
        .connect_peer(addr_a.clone(), Some(auth_a.peer_id()))
        .await
        .unwrap();
    iroh_b2
        .connect_peer(addr_a, Some(auth_a.peer_id()))
        .await
        .unwrap();

    // Closing the superseded session b1 must NOT evict b2's session on iroh_a.
    iroh_b1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let mut events_b2 = iroh_b2.peer_events();
    iroh_a
        .send_frame(&auth_b.peer_id(), Bytes::from_static(b"still connected"))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let PeerEvent::FrameReceived { frame, .. } = events_b2.recv().await.unwrap() {
                break frame;
            }
        }
    })
    .await
    .unwrap();
    assert_eq!(got, Bytes::from_static(b"still connected"));

    iroh_b2.shutdown().await;
    iroh_a.shutdown().await;
}

struct AuthorizedCarrierCommitResponder {
    cache: Arc<Mutex<CarrierCache>>,
    authorized_peers: Arc<Mutex<HashSet<PeerId>>>,
    now: Arc<Mutex<u64>>,
}

#[async_trait]
impl CommitFetchResponder for AuthorizedCarrierCommitResponder {
    async fn serve_commits(
        &self,
        from: PeerId,
        req: CommitFetchRequest,
    ) -> Result<CommitFetchResponse, TransportError> {
        if !self
            .authorized_peers
            .lock()
            .expect("auth mutex")
            .contains(&from)
        {
            return Err(TransportError::AuthFailed(
                "unauthorized peer for commit fetch".to_string(),
            ));
        }
        let now = *self.now.lock().expect("now mutex");
        let guard = self.cache.lock().expect("carrier mutex");
        let commits = guard.commits_from_epoch(&req.group_id, req.from_epoch, now);
        Ok(CommitFetchResponse { commits })
    }
}

#[tokio::test]
async fn phase0b_carrier_reconnect_sender_restart_and_auth_baseline() {
    let gid = b"grp-phase0b-carrier".to_vec();
    let auth_a = Arc::new(Ed25519Authenticator::from_seed([0xA1; 32]));
    let auth_b = Arc::new(Ed25519Authenticator::from_seed([0xA2; 32]));
    let auth_c = Arc::new(Ed25519Authenticator::from_seed([0xA3; 32]));
    let peer_a = auth_a.peer_id();
    let peer_b = auth_b.peer_id();

    let carrier = Arc::new(Mutex::new(CarrierCache::new(CarrierConfig {
        ttl_secs: 100,
        ..CarrierConfig::default()
    })));
    let now = Arc::new(Mutex::new(1_000u64));
    let authorized = Arc::new(Mutex::new(HashSet::from([peer_b])));

    {
        let mut guard = carrier.lock().unwrap();
        guard
            .cache_commit(gid.clone(), 1, Bytes::from_static(b"commit-epoch-1"), 1_000)
            .unwrap();
        guard
            .cache_commit(gid.clone(), 2, Bytes::from_static(b"commit-epoch-2"), 1_001)
            .unwrap();
        assert!(
            guard
                .enqueue_for_peer(
                    gid.clone(),
                    peer_b,
                    [0x11; 32],
                    Bytes::from_static(b"carried-chat-frame"),
                    1_002,
                )
                .unwrap()
        );
        // Idempotent duplicate suppression for the same (peer, delivery_id).
        assert!(
            !guard
                .enqueue_for_peer(
                    gid.clone(),
                    peer_b,
                    [0x11; 32],
                    Bytes::from_static(b"carried-chat-frame"),
                    1_002,
                )
                .unwrap()
        );
        assert!(
            guard
                .enqueue_for_peer(
                    gid.clone(),
                    peer_b,
                    [0x22; 32],
                    Bytes::from_static(b"carried-game-appstate"),
                    1_003,
                )
                .unwrap()
        );
    }

    let commit_resp = Arc::new(AuthorizedCarrierCommitResponder {
        cache: Arc::clone(&carrier),
        authorized_peers: Arc::clone(&authorized),
        now: Arc::clone(&now),
    });

    let lan_a = LanTransport::new_with_responders(
        auth_a.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        Some(commit_resp),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    let lan_b = LanTransport::new(
        auth_b.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    let lan_c = LanTransport::new(
        auth_c.clone(),
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );

    lan_a
        .start(PeerEndpointInfo {
            peer_id: peer_a,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    lan_b
        .start(PeerEndpointInfo {
            peer_id: peer_b,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    lan_c
        .start(PeerEndpointInfo {
            peer_id: auth_c.peer_id(),
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();

    let addr_a = lan_a.local_addr().await.unwrap();
    lan_b.connect(addr_a, Some(peer_a)).await.unwrap();
    lan_c.connect(addr_a, Some(peer_a)).await.unwrap();

    // 1. Unauthorized peer C is rejected on fetch_commits.
    let unauth = lan_c
        .fetch_commits(
            &peer_a,
            CommitFetchRequest {
                group_id: gid.clone(),
                from_epoch: 1,
            },
        )
        .await;
    assert!(unauth.is_err());

    // 2. Authorized peer B fetches missed commits (1, 2) and receives carried frames.
    let resp = lan_b
        .fetch_commits(
            &peer_a,
            CommitFetchRequest {
                group_id: gid.clone(),
                from_epoch: 1,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        resp.commits,
        vec![
            CommitEntry {
                epoch: 1,
                commit_bytes: Bytes::from_static(b"commit-epoch-1"),
            },
            CommitEntry {
                epoch: 2,
                commit_bytes: Bytes::from_static(b"commit-epoch-2"),
            },
        ]
    );

    let mut events_b = lan_b.peer_events();
    let pending = carrier.lock().unwrap().peek_for_peer(&peer_b, 1_010);
    assert_eq!(pending.len(), 2);
    for entry in &pending {
        lan_a
            .send_frame(&peer_b, entry.frame.clone())
            .await
            .unwrap();
    }
    let mut received = Vec::new();
    for _ in 0..2 {
        let frame = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                if let PeerEvent::FrameReceived { frame, .. } = events_b.recv().await.unwrap() {
                    break frame;
                }
            }
        })
        .await
        .unwrap();
        received.push(frame);
    }
    assert_eq!(
        received,
        vec![
            Bytes::from_static(b"carried-chat-frame"),
            Bytes::from_static(b"carried-game-appstate"),
        ]
    );
    {
        let mut guard = carrier.lock().unwrap();
        for entry in &pending {
            assert!(guard.confirm_delivered(&peer_b, &entry.delivery_id));
        }
        assert_eq!(guard.pending_frame_count(), 0);
    }

    // 3. TTL expiry prunes old commits so expired history is no longer returned.
    *now.lock().unwrap() = 1_200;
    assert_eq!(carrier.lock().unwrap().prune_expired(1_200), 2);
    let expired_resp = lan_b
        .fetch_commits(
            &peer_a,
            CommitFetchRequest {
                group_id: gid.clone(),
                from_epoch: 1,
            },
        )
        .await
        .unwrap();
    assert!(expired_resp.commits.is_empty());

    // 4. Cache a fresh unexpired epoch-3 commit, verify B can fetch it, then restart A
    // with a fresh empty CarrierCache and verify the same fetch_commits(from_epoch: 3)
    // now returns empty (proving volatile cache loss and empty-fetch ambiguity).
    carrier
        .lock()
        .unwrap()
        .cache_commit(gid.clone(), 3, Bytes::from_static(b"commit-epoch-3"), 1_200)
        .unwrap();
    let before_restart = lan_b
        .fetch_commits(
            &peer_a,
            CommitFetchRequest {
                group_id: gid.clone(),
                from_epoch: 3,
            },
        )
        .await
        .unwrap();
    assert_eq!(
        before_restart.commits,
        vec![CommitEntry {
            epoch: 3,
            commit_bytes: Bytes::from_static(b"commit-epoch-3"),
        }]
    );

    lan_a.shutdown().await;
    let restarted_cache = Arc::new(Mutex::new(CarrierCache::default()));
    let restarted_resp = Arc::new(AuthorizedCarrierCommitResponder {
        cache: Arc::clone(&restarted_cache),
        authorized_peers: Arc::clone(&authorized),
        now: Arc::new(Mutex::new(1_205)),
    });
    let lan_a_restarted = LanTransport::new_with_responders(
        auth_a,
        Arc::new(CreditGate::new(64, 1024 * 1024)),
        None,
        Some(restarted_resp),
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
    );
    lan_a_restarted
        .start(PeerEndpointInfo {
            peer_id: peer_a,
            display_name: None,
            lan_addrs: vec![],
        })
        .await
        .unwrap();
    let addr_a2 = lan_a_restarted.local_addr().await.unwrap();
    lan_b.connect(addr_a2, Some(peer_a)).await.unwrap();

    let after_restart = lan_b
        .fetch_commits(
            &peer_a,
            CommitFetchRequest {
                group_id: gid,
                from_epoch: 3,
            },
        )
        .await
        .unwrap();
    assert!(after_restart.commits.is_empty());

    lan_c.shutdown().await;
    lan_b.shutdown().await;
    lan_a_restarted.shutdown().await;
}
