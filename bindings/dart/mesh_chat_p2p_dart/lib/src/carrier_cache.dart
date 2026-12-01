import 'dart:ffi' as ffi;
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_p2p_bindings.dart';
import 'models.dart';

/// Bounded, in-memory group-member store-and-forward cache backed by
/// `mesh-chat-p2p` (`CarrierCache`).
///
/// This cache is standalone; transports use their own internal commit cache
/// configured via `cacheCommit` and `setGroupCommitPeers`. Note that when `now`
/// is omitted, `DateTime.now()` is used for TTL checks (device clock jumps
/// affect expiration).
class P2pCarrierCache implements ffi.Finalizable {
  static const int defaultMaxTotalBytes = 16 * 1024 * 1024;
  static const int defaultMaxPerPeerBytes = 2 * 1024 * 1024;
  static const int defaultTtlSecs = 7 * 24 * 60 * 60;
  static const int defaultMaxCommitsPerGroup = 64;
  static const int maxTotalBytesCeiling = 128 * 1024 * 1024;
  static const int maxCommitsPerGroupCeiling = 256;
  static const int maxFrameBytes = 1024 * 1024;

  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;

  P2pCarrierCache._(this._handle) {
    P2pBindings.carrierFreePtr.attach(this, _handle, detach: this);
  }

  /// Create a [P2pCarrierCache] with bounded global, per-peer, TTL, and
  /// per-group commit limits.
  factory P2pCarrierCache.create({
    int maxTotalBytes = defaultMaxTotalBytes,
    int maxPerPeerBytes = defaultMaxPerPeerBytes,
    int ttlSecs = defaultTtlSecs,
    int maxCommitsPerGroup = defaultMaxCommitsPerGroup,
  }) {
    if (maxTotalBytes <= 0) {
      throw const InvalidArgumentsP2pException(
        'maxTotalBytes must be positive',
      );
    }
    if (maxTotalBytes > maxTotalBytesCeiling) {
      throw const TooLargeP2pException('maxTotalBytes exceeds 128 MiB ceiling');
    }
    if (maxPerPeerBytes <= 0 || maxPerPeerBytes > maxTotalBytes) {
      throw const InvalidArgumentsP2pException(
        'maxPerPeerBytes must be 1..=maxTotalBytes',
      );
    }
    if (ttlSecs < 0) {
      throw const InvalidArgumentsP2pException('ttlSecs cannot be negative');
    }
    if (maxCommitsPerGroup < 0) {
      throw const InvalidArgumentsP2pException(
        'maxCommitsPerGroup cannot be negative',
      );
    }
    if (maxCommitsPerGroup > maxCommitsPerGroupCeiling) {
      throw const TooLargeP2pException(
        'maxCommitsPerGroup exceeds 256 ceiling',
      );
    }
    return using((Arena arena) {
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      final res = mesh_chat_p2p_carrier_create(
        maxTotalBytes,
        maxPerPeerBytes,
        ttlSecs,
        maxCommitsPerGroup,
        outHandle,
      );
      P2pBindings.checkResult(res, 'Failed to create P2pCarrierCache');
      return P2pCarrierCache._(outHandle.value);
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedP2pException('P2pCarrierCache has been disposed');
    }
    return _handle;
  }

  /// Enqueue an encrypted [frame] for offline [targetPeer] under [groupId].
  /// Returns `false` if `(targetPeer, deliveryId)` was already cached.
  bool enqueueForPeer({
    required Uint8List groupId,
    required Uint8List targetPeer,
    required Uint8List deliveryId,
    required Uint8List frame,
    int? now,
  }) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    if (targetPeer.length != 32) {
      throw const InvalidArgumentsP2pException('targetPeer must be 32 bytes');
    }
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsP2pException('deliveryId must be 32 bytes');
    }
    if (frame.isEmpty) {
      throw const InvalidArgumentsP2pException('frame cannot be empty');
    }
    if (frame.length > maxFrameBytes) {
      throw const TooLargeP2pException('frame exceeds 1 MiB ceiling');
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final peerPtr = P2pBindings.copyBytesToArena(arena, targetPeer);
      final didPtr = P2pBindings.copyBytesToArena(arena, deliveryId);
      final framePtr = P2pBindings.copyBytesToArena(arena, frame);
      final outInserted = arena<ffi.Uint8>();
      final res = mesh_chat_p2p_carrier_enqueue(
        handle,
        gidPtr,
        groupId.length,
        peerPtr,
        32,
        didPtr,
        32,
        framePtr,
        frame.length,
        effectiveNow,
        outInserted,
      );
      P2pBindings.checkResult(res, 'Failed to enqueue carrier frame');
      return outInserted.value != 0;
    });
  }

  /// Return all non-expired pending frames for [targetPeer] in FIFO order.
  List<CarriedFrame> peekForPeer({required Uint8List targetPeer, int? now}) {
    final handle = _activeHandle;
    if (targetPeer.length != 32) {
      throw const InvalidArgumentsP2pException('targetPeer must be 32 bytes');
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return using((Arena arena) {
      final peerPtr = P2pBindings.copyBytesToArena(arena, targetPeer);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_peek_for_peer(
        handle,
        peerPtr,
        32,
        effectiveNow,
        outBuf,
        outLen,
      );
      P2pBindings.checkResult(res, 'Failed to peek carrier frames');
      final bytes = P2pBindings.takeOwnedBytes(outBuf.value, outLen.value);
      return decodeCarriedFrames(bytes);
    });
  }

  /// Remove a delivered frame matching `(targetPeer, deliveryId)`.
  bool confirmDelivered({
    required Uint8List targetPeer,
    required Uint8List deliveryId,
  }) {
    final handle = _activeHandle;
    if (targetPeer.length != 32) {
      throw const InvalidArgumentsP2pException('targetPeer must be 32 bytes');
    }
    if (deliveryId.length != 32) {
      throw const InvalidArgumentsP2pException('deliveryId must be 32 bytes');
    }
    return using((Arena arena) {
      final peerPtr = P2pBindings.copyBytesToArena(arena, targetPeer);
      final didPtr = P2pBindings.copyBytesToArena(arena, deliveryId);
      final outRemoved = arena<ffi.Uint8>();
      final res = mesh_chat_p2p_carrier_confirm_delivered(
        handle,
        peerPtr,
        32,
        didPtr,
        32,
        outRemoved,
      );
      P2pBindings.checkResult(res, 'Failed to confirm carrier delivery');
      return outRemoved.value != 0;
    });
  }

  /// Purge all pending frames for [peer] within [groupId].
  int purgePeerInGroup({required Uint8List groupId, required Uint8List peer}) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    if (peer.length != 32) {
      throw const InvalidArgumentsP2pException('peer must be 32 bytes');
    }
    return using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final peerPtr = P2pBindings.copyBytesToArena(arena, peer);
      final outRemoved = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_purge_peer_in_group(
        handle,
        gidPtr,
        groupId.length,
        peerPtr,
        32,
        outRemoved,
      );
      P2pBindings.checkResult(res, 'Failed to purge peer in group');
      return outRemoved.value;
    });
  }

  /// Purge all pending frames and cached commits for [groupId].
  int purgeGroup({required Uint8List groupId}) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    return using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final outRemoved = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_purge_group(
        handle,
        gidPtr,
        groupId.length,
        outRemoved,
      );
      P2pBindings.checkResult(res, 'Failed to purge group');
      return outRemoved.value;
    });
  }

  /// Prune all expired frames and commits as of [now] (Unix seconds).
  int pruneExpired({int? now}) {
    final handle = _activeHandle;
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return using((Arena arena) {
      final outRemoved = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_prune_expired(
        handle,
        effectiveNow,
        outRemoved,
      );
      P2pBindings.checkResult(res, 'Failed to prune expired carrier entries');
      return outRemoved.value;
    });
  }

  /// Cache an MLS `Commit` handshake frame for [groupId] at [epoch].
  void cacheCommit({
    required Uint8List groupId,
    required int epoch,
    required Uint8List commitBytes,
    int? now,
  }) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    if (epoch < 0) {
      throw const InvalidArgumentsP2pException('epoch cannot be negative');
    }
    if (commitBytes.isEmpty) {
      throw const InvalidArgumentsP2pException('commitBytes cannot be empty');
    }
    if (commitBytes.length > maxFrameBytes) {
      throw const TooLargeP2pException('commitBytes exceeds 1 MiB ceiling');
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final commitPtr = P2pBindings.copyBytesToArena(arena, commitBytes);
      final res = mesh_chat_p2p_carrier_cache_commit(
        handle,
        gidPtr,
        groupId.length,
        epoch,
        commitPtr,
        commitBytes.length,
        effectiveNow,
      );
      P2pBindings.checkResult(res, 'Failed to cache commit');
    });
  }

  /// Return non-expired cached commits for [groupId] with `epoch >= fromEpoch`
  /// in ascending epoch order.
  List<CommitEntry> commitsFromEpoch({
    required Uint8List groupId,
    required int fromEpoch,
    int? now,
  }) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    if (fromEpoch < 0) {
      throw const InvalidArgumentsP2pException('fromEpoch cannot be negative');
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    return using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_commits_from_epoch(
        handle,
        gidPtr,
        groupId.length,
        fromEpoch,
        effectiveNow,
        outBuf,
        outLen,
      );
      P2pBindings.checkResult(res, 'Failed to read commits from epoch');
      final bytes = P2pBindings.takeOwnedBytes(outBuf.value, outLen.value);
      return decodeCommitFetchResponse(bytes);
    });
  }

  ({int totalBytes, int pendingFrameCount}) _readStats() {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outTotal = arena<ffi.Size>();
      final outPending = arena<ffi.Size>();
      final res = mesh_chat_p2p_carrier_stats(handle, outTotal, outPending);
      P2pBindings.checkResult(res, 'Failed to read carrier stats');
      return (totalBytes: outTotal.value, pendingFrameCount: outPending.value);
    });
  }

  /// Total accounted bytes (payload + metadata overhead) currently occupied.
  int get totalBytes => _readStats().totalBytes;

  /// Number of pending frames currently cached across all peers.
  int get pendingFrameCount => _readStats().pendingFrameCount;

  /// Release native carrier cache resources.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    P2pBindings.carrierFreePtr.detach(this);
    mesh_chat_p2p_carrier_free(_handle);
    _handle = ffi.nullptr;
  }
}
