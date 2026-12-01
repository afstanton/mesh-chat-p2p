use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};

use bytes::Bytes;

use crate::error::TransportError;
use crate::limits::{
    CARRIER_ENTRY_OVERHEAD_BYTES, CARRIER_MAX_COMMITS_PER_GROUP, CARRIER_MAX_GROUP_ID_BYTES,
    CARRIER_MAX_GROUPS, CARRIER_MAX_PER_PEER_BYTES, CARRIER_MAX_TOTAL_BYTES, CARRIER_TTL_SECS,
    MAX_COMMIT_FETCH_COUNT, MAX_FRAME_BYTES,
};
use crate::types::{CommitEntry, PeerId};

/// Quota and retention settings for [`CarrierCache`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CarrierConfig {
    /// Maximum total bytes (payload + per-entry metadata overhead) across all
    /// pending peer frames and cached commits.
    pub max_total_bytes: usize,
    /// Maximum pending frame bytes (payload + per-entry metadata overhead)
    /// retained for any single target peer.
    pub max_per_peer_bytes: usize,
    /// Retention TTL in seconds for carried frames and cached commits.
    pub ttl_secs: u64,
    /// Maximum number of recent MLS commits retained per group.
    pub max_commits_per_group: usize,
}

impl Default for CarrierConfig {
    fn default() -> Self {
        Self {
            max_total_bytes: CARRIER_MAX_TOTAL_BYTES,
            max_per_peer_bytes: CARRIER_MAX_PER_PEER_BYTES,
            ttl_secs: CARRIER_TTL_SECS,
            max_commits_per_group: CARRIER_MAX_COMMITS_PER_GROUP,
        }
    }
}

/// An encrypted frame held in [`CarrierCache`] for an offline group member.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedFrame {
    pub group_id: Vec<u8>,
    pub target_peer: PeerId,
    pub delivery_id: [u8; 32],
    pub frame: Bytes,
    pub cached_at: u64,
    pub expires_at: u64,
}

impl CarriedFrame {
    fn accounted_bytes(&self) -> usize {
        frame_cost(self.group_id.len(), self.frame.len())
    }
}

#[derive(Debug, Clone)]
struct StoredCommit {
    epoch: u64,
    commit_bytes: Bytes,
    accounted_bytes: usize,
    expires_at: u64,
}

fn frame_cost(group_id_len: usize, payload_len: usize) -> usize {
    payload_len
        .saturating_add(group_id_len)
        .saturating_add(CARRIER_ENTRY_OVERHEAD_BYTES)
}

/// Bounded, in-memory group-member store-and-forward cache for offline peer
/// frames and recent MLS `Commit` handshake frames.
///
/// This is a standalone transport-layer building block wired by the application
/// or transport coordinator; incoming network messages are not automatically
/// inserted into [`CarrierCache`] without caller authorization.
#[derive(Debug)]
pub struct CarrierCache {
    config: CarrierConfig,
    frames: VecDeque<CarriedFrame>,
    dedup_index: HashSet<(PeerId, [u8; 32])>,
    per_peer_bytes: HashMap<PeerId, usize>,
    commits_by_group: HashMap<Vec<u8>, BTreeMap<u64, StoredCommit>>,
    total_bytes: usize,
}

impl Default for CarrierCache {
    fn default() -> Self {
        Self::new(CarrierConfig::default())
    }
}

impl CarrierCache {
    /// Create a new [`CarrierCache`] with the given [`CarrierConfig`].
    pub fn new(config: CarrierConfig) -> Self {
        Self {
            config,
            frames: VecDeque::new(),
            dedup_index: HashSet::new(),
            per_peer_bytes: HashMap::new(),
            commits_by_group: HashMap::new(),
            total_bytes: 0,
        }
    }

    /// Total accounted bytes (payload + metadata overhead) currently occupied
    /// by pending frames and cached commits.
    pub fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Pending accounted frame bytes currently held for `peer`.
    pub fn peer_bytes(&self, peer: &PeerId) -> usize {
        self.per_peer_bytes.get(peer).copied().unwrap_or(0)
    }

    /// Number of pending frames currently cached across all peers.
    pub fn pending_frame_count(&self) -> usize {
        self.frames.len()
    }

    /// Number of cached commits currently retained for `group_id`.
    pub fn cached_commit_count(&self, group_id: &[u8]) -> usize {
        self.commits_by_group.get(group_id).map_or(0, BTreeMap::len)
    }

    /// Enqueue an encrypted `frame` for offline `target_peer` under `group_id`.
    ///
    /// Returns `Ok(false)` if `(target_peer, delivery_id)` is already cached
    /// (O(1) idempotent deduplication). Evicts the oldest frames for
    /// `target_peer` if the per-peer quota would be exceeded, then evicts
    /// globally oldest entries FIFO if the total quota would be exceeded.
    pub fn enqueue_for_peer(
        &mut self,
        group_id: Vec<u8>,
        target_peer: PeerId,
        delivery_id: [u8; 32],
        frame: Bytes,
        now: u64,
    ) -> Result<bool, TransportError> {
        if group_id.is_empty() || group_id.len() > CARRIER_MAX_GROUP_ID_BYTES {
            return Err(TransportError::InvalidArgument(format!(
                "group_id length must be 1..={CARRIER_MAX_GROUP_ID_BYTES}"
            )));
        }
        if frame.is_empty() || frame.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: frame.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let cost = frame_cost(group_id.len(), frame.len());
        let max_allowed = self
            .config
            .max_per_peer_bytes
            .min(self.config.max_total_bytes);
        if cost > max_allowed {
            return Err(TransportError::TooLarge {
                size: cost,
                max: max_allowed,
            });
        }

        self.prune_expired(now);

        if self.dedup_index.contains(&(target_peer, delivery_id)) {
            return Ok(false);
        }

        while self.peer_bytes(&target_peer).saturating_add(cost) > self.config.max_per_peer_bytes {
            if !self.evict_oldest_for_peer(&target_peer) {
                break;
            }
        }
        while self.total_bytes.saturating_add(cost) > self.config.max_total_bytes {
            if !self.evict_oldest_global() {
                break;
            }
        }

        let expires_at = now.saturating_add(self.config.ttl_secs);
        self.dedup_index.insert((target_peer, delivery_id));
        self.frames.push_back(CarriedFrame {
            group_id,
            target_peer,
            delivery_id,
            frame,
            cached_at: now,
            expires_at,
        });
        *self.per_peer_bytes.entry(target_peer).or_insert(0) += cost;
        self.total_bytes += cost;
        Ok(true)
    }

    /// Return all non-expired pending frames for `target_peer` in FIFO order.
    pub fn peek_for_peer(&self, target_peer: &PeerId, now: u64) -> Vec<CarriedFrame> {
        self.frames
            .iter()
            .filter(|f| f.target_peer == *target_peer && f.expires_at >= now)
            .cloned()
            .collect()
    }

    /// Remove a delivered frame matching `(target_peer, delivery_id)`.
    pub fn confirm_delivered(&mut self, target_peer: &PeerId, delivery_id: &[u8; 32]) -> bool {
        if !self.dedup_index.contains(&(*target_peer, *delivery_id)) {
            return false;
        }
        if let Some(pos) = self
            .frames
            .iter()
            .position(|f| f.target_peer == *target_peer && f.delivery_id == *delivery_id)
            && let Some(removed) = self.frames.remove(pos)
        {
            self.account_frame_removed(&removed);
            return true;
        }
        false
    }

    /// Purge all pending frames for `peer` within `group_id` (e.g., on member removal).
    pub fn purge_peer_in_group(&mut self, group_id: &[u8], peer: &PeerId) -> usize {
        self.retain_frames(|f| !(f.group_id.as_slice() == group_id && f.target_peer == *peer))
    }

    /// Purge all pending frames for `peer` across all groups.
    pub fn purge_peer(&mut self, peer: &PeerId) -> usize {
        self.retain_frames(|f| f.target_peer != *peer)
    }

    /// Purge all pending frames and cached commits for `group_id`.
    pub fn purge_group(&mut self, group_id: &[u8]) -> usize {
        let mut removed = self.retain_frames(|f| f.group_id.as_slice() != group_id);
        if let Some(commits) = self.commits_by_group.remove(group_id) {
            for entry in commits.values() {
                self.total_bytes = self.total_bytes.saturating_sub(entry.accounted_bytes);
                removed += 1;
            }
        }
        removed
    }

    /// Cache an MLS `Commit` handshake frame for `group_id` at `epoch`.
    ///
    /// Retains at most `max_commits_per_group` newest epochs per group (ignoring
    /// commits older than the retained window) and counts accounted bytes
    /// against `max_total_bytes`.
    pub fn cache_commit(
        &mut self,
        group_id: Vec<u8>,
        epoch: u64,
        commit_bytes: Bytes,
        now: u64,
    ) -> Result<(), TransportError> {
        if group_id.is_empty() || group_id.len() > CARRIER_MAX_GROUP_ID_BYTES {
            return Err(TransportError::InvalidArgument(format!(
                "group_id length must be 1..={CARRIER_MAX_GROUP_ID_BYTES}"
            )));
        }
        if commit_bytes.is_empty() || commit_bytes.len() > MAX_FRAME_BYTES {
            return Err(TransportError::TooLarge {
                size: commit_bytes.len(),
                max: MAX_FRAME_BYTES,
            });
        }
        let cost = frame_cost(group_id.len(), commit_bytes.len());
        if cost > self.config.max_total_bytes {
            return Err(TransportError::TooLarge {
                size: cost,
                max: self.config.max_total_bytes,
            });
        }
        if self.config.max_commits_per_group == 0 {
            return Ok(());
        }

        self.prune_expired(now);

        if !self.commits_by_group.contains_key(&group_id)
            && self.commits_by_group.len() >= CARRIER_MAX_GROUPS
        {
            return Err(TransportError::Backpressure);
        }

        if let Some(map) = self.commits_by_group.get(&group_id)
            && !map.contains_key(&epoch)
            && map.len() >= self.config.max_commits_per_group
            && map.keys().next().is_some_and(|&oldest| epoch < oldest)
        {
            // Incoming commit is older than our full newest-epochs window;
            // keep the newest epochs intact.
            return Ok(());
        }

        if let Some(prev) = self
            .commits_by_group
            .get_mut(&group_id)
            .and_then(|m| m.remove(&epoch))
        {
            self.total_bytes = self.total_bytes.saturating_sub(prev.accounted_bytes);
        }

        while self.total_bytes.saturating_add(cost) > self.config.max_total_bytes {
            if !self.evict_oldest_global() {
                break;
            }
        }

        let map = self.commits_by_group.entry(group_id).or_default();
        while map.len() >= self.config.max_commits_per_group {
            if let Some(oldest_epoch) = map.keys().next().copied()
                && let Some(evicted) = map.remove(&oldest_epoch)
            {
                self.total_bytes = self.total_bytes.saturating_sub(evicted.accounted_bytes);
            } else {
                break;
            }
        }

        let expires_at = now.saturating_add(self.config.ttl_secs);
        map.insert(
            epoch,
            StoredCommit {
                epoch,
                commit_bytes,
                accounted_bytes: cost,
                expires_at,
            },
        );
        self.total_bytes += cost;
        Ok(())
    }

    /// Return non-expired cached commits for `group_id` with `epoch >= from_epoch`
    /// in ascending epoch order (capped at [`MAX_COMMIT_FETCH_COUNT`]).
    pub fn commits_from_epoch(
        &self,
        group_id: &[u8],
        from_epoch: u64,
        now: u64,
    ) -> Vec<CommitEntry> {
        let Some(map) = self.commits_by_group.get(group_id) else {
            return Vec::new();
        };
        map.range(from_epoch..)
            .filter(|(_, c)| c.expires_at >= now)
            .take(MAX_COMMIT_FETCH_COUNT)
            .map(|(_, c)| CommitEntry {
                epoch: c.epoch,
                commit_bytes: c.commit_bytes.clone(),
            })
            .collect()
    }

    /// Remove all expired frames and expired commits as of `now`, returning
    /// the number of entries removed.
    pub fn prune_expired(&mut self, now: u64) -> usize {
        let mut removed = self.retain_frames(|f| f.expires_at >= now);
        let mut empty_groups = Vec::new();
        for (gid, commits) in &mut self.commits_by_group {
            let expired_epochs: Vec<u64> = commits
                .iter()
                .filter(|(_, c)| c.expires_at < now)
                .map(|(&ep, _)| ep)
                .collect();
            for ep in expired_epochs {
                if let Some(c) = commits.remove(&ep) {
                    self.total_bytes = self.total_bytes.saturating_sub(c.accounted_bytes);
                    removed += 1;
                }
            }
            if commits.is_empty() {
                empty_groups.push(gid.clone());
            }
        }
        for gid in empty_groups {
            self.commits_by_group.remove(&gid);
        }
        removed
    }

    fn account_frame_removed(&mut self, frame: &CarriedFrame) {
        self.dedup_index
            .remove(&(frame.target_peer, frame.delivery_id));
        let cost = frame.accounted_bytes();
        self.total_bytes = self.total_bytes.saturating_sub(cost);
        if let Some(peer_total) = self.per_peer_bytes.get_mut(&frame.target_peer) {
            *peer_total = peer_total.saturating_sub(cost);
            if *peer_total == 0 {
                self.per_peer_bytes.remove(&frame.target_peer);
            }
        }
    }

    fn evict_oldest_for_peer(&mut self, peer: &PeerId) -> bool {
        if let Some(pos) = self.frames.iter().position(|f| f.target_peer == *peer)
            && let Some(removed) = self.frames.remove(pos)
        {
            self.account_frame_removed(&removed);
            return true;
        }
        false
    }

    fn evict_oldest_global(&mut self) -> bool {
        if let Some(removed) = self.frames.pop_front() {
            self.account_frame_removed(&removed);
            return true;
        }
        let mut oldest: Option<(Vec<u8>, u64, u64)> = None;
        for (gid, commits) in &self.commits_by_group {
            if let Some((&ep, c)) = commits.iter().next() {
                let replace = match &oldest {
                    None => true,
                    Some((_, best_exp, _)) => c.expires_at < *best_exp,
                };
                if replace {
                    oldest = Some((gid.clone(), c.expires_at, ep));
                }
            }
        }
        if let Some((gid, _, ep)) = oldest
            && let Some(commits) = self.commits_by_group.get_mut(&gid)
            && let Some(evicted) = commits.remove(&ep)
        {
            self.total_bytes = self.total_bytes.saturating_sub(evicted.accounted_bytes);
            if commits.is_empty() {
                self.commits_by_group.remove(&gid);
            }
            return true;
        }
        false
    }

    fn retain_frames(&mut self, mut pred: impl FnMut(&CarriedFrame) -> bool) -> usize {
        let before = self.frames.len();
        let mut kept = VecDeque::with_capacity(before);
        while let Some(item) = self.frames.pop_front() {
            if pred(&item) {
                kept.push_back(item);
            } else {
                self.account_frame_removed(&item);
            }
        }
        self.frames = kept;
        before - self.frames.len()
    }
}
