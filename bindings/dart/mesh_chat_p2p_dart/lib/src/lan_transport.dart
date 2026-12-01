import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:isolate';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_p2p_bindings.dart';
import 'models.dart';

/// Validates BLE small-frame payloads against the 512-byte ceiling.
abstract final class BleFrameValidator {
  static const int maxBleFrameBytes = 512;

  static void validate(Uint8List frame) {
    if (frame.isEmpty) {
      throw const InvalidArgumentsP2pException('BLE frame cannot be empty');
    }
    if (frame.length > maxBleFrameBytes) {
      throw const TooLargeP2pException(
        'BLE frame exceeds 512-byte small-frame ceiling',
      );
    }
    using((Arena arena) {
      final ptr = P2pBindings.copyBytesToArena(arena, frame);
      final res = mesh_chat_p2p_validate_ble_frame(ptr, frame.length);
      P2pBindings.checkResult(res, 'Invalid BLE frame');
    });
  }
}

/// Stage 1 LAN P2P transport backed by `mesh-chat-p2p` (`LanTransport`).
///
/// Events and async RPC completions are pushed directly from Rust worker
/// threads to this isolate's [ReceivePort] via `Dart_PostCObject` under a
/// generation-tagged credit budget.
class LanP2pTransport implements ffi.Finalizable {
  static const int maxFrameBytes = 1024 * 1024;
  static const int maxCreditFramesLimit = 200;

  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;
  ReceivePort? _receivePort;
  final Set<ReceivePort> _drainingPorts = {};
  final StreamController<P2pEvent> _eventsController =
      StreamController<P2pEvent>.broadcast();
  final Map<int, Completer<Uint8List>> _pendingRpcs = {};
  int _nextReqId = 1;
  int _generation = 1;

  LanP2pTransport._(this._handle) {
    P2pBindings.lanFreePtr.attach(this, _handle, detach: this);
  }

  /// Create a new [LanP2pTransport] from a 32-byte Ed25519 device signing [seed]
  /// and [bindAddr] (e.g., `'127.0.0.1:0'` or `'0.0.0.0:0'`).
  factory LanP2pTransport.create({
    required Uint8List seed,
    String bindAddr = '0.0.0.0:0',
    int maxCreditFrames = 64,
    int maxCreditBytes = 8 * 1024 * 1024,
  }) {
    if (seed.length != 32) {
      throw const InvalidArgumentsP2pException('seed must be 32 bytes');
    }
    if (maxCreditFrames <= 0 || maxCreditFrames > maxCreditFramesLimit) {
      throw const InvalidArgumentsP2pException(
        'maxCreditFrames must be 1..=200',
      );
    }
    if (maxCreditBytes < maxFrameBytes) {
      throw const InvalidArgumentsP2pException(
        'maxCreditBytes must be >= 1 MiB',
      );
    }
    P2pBindings.ensureDartApiInitialized();
    final addrBytes = Uint8List.fromList(utf8.encode(bindAddr));
    return using((Arena arena) {
      final seedPtr = P2pBindings.copyBytesToArena(arena, seed);
      final addrPtr = P2pBindings.copyBytesToArena(arena, addrBytes);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_p2p_lan_create(
          seedPtr,
          seed.length,
          addrPtr,
          addrBytes.length,
          maxCreditFrames,
          maxCreditBytes,
          outHandle,
        );
        P2pBindings.checkResult(res, 'Failed to create LanP2pTransport');
        return LanP2pTransport._(outHandle.value);
      } finally {
        seedPtr.asTypedList(seed.length).fillRange(0, seed.length, 0);
      }
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedP2pException('LanP2pTransport has been disposed');
    }
    return _handle;
  }

  /// Broadcast stream of decoded [P2pEvent]s pushed from native code.
  Stream<P2pEvent> get events => _eventsController.stream;

  /// Current credit-gate generation registered on this transport.
  int get generation => _generation;

  /// Local 32-byte Ed25519 peer ID (`device_pk`).
  Uint8List get peerId {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outPk = arena<ffi.Uint8>(32);
      final res = mesh_chat_p2p_lan_peer_id(handle, outPk);
      P2pBindings.checkResult(res, 'Failed to read peerId');
      return Uint8List.fromList(outPk.asTypedList(32));
    });
  }

  /// Bound local `ip:port` string once [start] has completed.
  String get localAddr {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_lan_local_addr(handle, outBuf, outLen);
      P2pBindings.checkResult(res, 'Failed to read localAddr');
      return utf8.decode(
        P2pBindings.takeOwnedBytes(outBuf.value, outLen.value),
      );
    });
  }

  void _handlePortMessage(dynamic raw) {
    if (raw is! Uint8List || raw.isEmpty) return;
    if (raw[0] == 0x05) {
      _handleRpcResult(raw);
      return;
    }
    if (_eventsController.isClosed) return;

    try {
      final event = P2pEvent.decode(raw);
      if (event is FrameReceivedEvent && !_eventsController.hasListener) {
        // No subscriber is listening to receive and ack this frame; refund
        // its credits immediately so inbound traffic cannot stall.
        grantCredits(
          generation: event.generation,
          frames: 1,
          bytes: event.frame.length,
        );
        return;
      }
      _eventsController.add(event);
    } catch (e, st) {
      if (raw[0] == 0x04 && raw.length >= 46) {
        final bd = ByteData.sublistView(raw);
        final gen = bd.getUint64(34, Endian.little);
        final frameLen = bd.getUint32(42, Endian.little);
        grantCredits(generation: gen, frames: 1, bytes: frameLen);
      }
      _eventsController.addError(e, st);
    }
  }

  void _handleRpcResult(Uint8List raw) {
    if (raw.length < 17) return;
    final bd = ByteData.sublistView(raw);
    final reqId = bd.getUint64(1, Endian.little);
    final code = bd.getInt32(9, Endian.little);
    final payloadLen = bd.getUint32(13, Endian.little);
    if (raw.length != 17 + payloadLen) return;
    final completer = _pendingRpcs.remove(reqId);
    if (_pendingRpcs.isEmpty && _drainingPorts.isNotEmpty) {
      for (final p in _drainingPorts) {
        p.close();
      }
      _drainingPorts.clear();
    }
    if (completer == null || completer.isCompleted) return;
    final payload = Uint8List.fromList(
      Uint8List.sublistView(raw, 17, 17 + payloadLen),
    );
    if (code == P2pBindings.ok) {
      completer.complete(payload);
    } else {
      final detail = utf8.decode(payload, allowMalformed: true);
      completer.completeError(
        P2pBindings.exceptionForCode(code, 'P2P operation failed', detail),
      );
    }
  }

  /// Register (or replace) this isolate's [ReceivePort] for `Dart_PostCObject`
  /// event delivery under a strictly increasing [generation].
  ///
  /// If registration fails (for example, non-increasing [generation]), the
  /// existing [ReceivePort] remains active.
  void registerPort({required int generation}) {
    final handle = _activeHandle;
    final candidate = ReceivePort();
    candidate.listen(_handlePortMessage);
    try {
      final res = mesh_chat_p2p_lan_register_port(
        handle,
        candidate.sendPort.nativePort,
        generation,
      );
      P2pBindings.checkResult(res, 'Failed to register native port');
    } catch (_) {
      candidate.close();
      rethrow;
    }
    final oldPort = _receivePort;
    if (oldPort != null) {
      if (_pendingRpcs.isEmpty) {
        oldPort.close();
      } else {
        _drainingPorts.add(oldPort);
      }
    }
    _receivePort = candidate;
    _generation = generation;
  }

  /// Return [frames] and [bytes] credits to [generation].
  bool grantCredits({
    required int generation,
    required int frames,
    required int bytes,
  }) {
    if (_disposed) return false;
    final handle = _activeHandle;
    return using((Arena arena) {
      final outApplied = arena<ffi.Uint8>();
      final res = mesh_chat_p2p_lan_grant_credits(
        handle,
        generation,
        frames,
        bytes,
        outApplied,
      );
      P2pBindings.checkResult(res, 'Failed to grant credits');
      return outApplied.value != 0;
    });
  }

  /// Start listening and mDNS discovery (`_meshchat._tcp.local.`).
  void start({int initialGeneration = 2}) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      registerPort(generation: initialGeneration);
    }
    final res = mesh_chat_p2p_lan_start(handle);
    P2pBindings.checkResult(res, 'Failed to start LanP2pTransport');
  }

  /// Asynchronously connect to a remote LAN peer at [addr], optionally pinning
  /// [expectedPeerId] without blocking the calling Dart isolate.
  Future<Uint8List> connect(String addr, {Uint8List? expectedPeerId}) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'LanP2pTransport must be started before connect()',
        ),
      );
    }
    if (expectedPeerId != null && expectedPeerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('expectedPeerId must be 32 bytes'),
      );
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    final addrBytes = Uint8List.fromList(utf8.encode(addr));
    try {
      using((Arena arena) {
        final addrPtr = P2pBindings.copyBytesToArena(arena, addrBytes);
        final expPtr = expectedPeerId == null
            ? ffi.nullptr
            : P2pBindings.copyBytesToArena(arena, expectedPeerId);
        final res = mesh_chat_p2p_lan_connect_async(
          handle,
          reqId,
          addrPtr,
          addrBytes.length,
          expPtr,
          expectedPeerId?.length ?? 0,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue connect');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future;
  }

  /// Asynchronously send an encrypted frame to a connected [peerId] without
  /// blocking the calling Dart isolate.
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'LanP2pTransport must be started before sendFrame()',
        ),
      );
    }
    if (peerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('peerId must be 32 bytes'),
      );
    }
    if (frame.length > maxFrameBytes) {
      return Future.error(const TooLargeP2pException('frame exceeds 1 MiB'));
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      using((Arena arena) {
        final peerPtr = P2pBindings.copyBytesToArena(arena, peerId);
        final framePtr = P2pBindings.copyBytesToArena(arena, frame);
        final res = mesh_chat_p2p_lan_send_frame_async(
          handle,
          reqId,
          peerPtr,
          peerId.length,
          framePtr,
          frame.length,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue sendFrame');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future.then((_) {});
  }

  /// Configure the authorized [peerIds] allowed to fetch cached commits for
  /// [groupId] from this transport's built-in commit responder.
  ///
  /// By default, no peers are authorized (fail-closed) until added here.
  void setGroupCommitPeers({
    required Uint8List groupId,
    required List<Uint8List> peerIds,
  }) {
    final handle = _activeHandle;
    if (groupId.isEmpty || groupId.length > 64) {
      throw const InvalidArgumentsP2pException('groupId length must be 1..=64');
    }
    using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final peersPtr = P2pBindings.copyPeerList32ToArena(arena, peerIds);
      final res = mesh_chat_p2p_lan_set_group_commit_peers(
        handle,
        gidPtr,
        groupId.length,
        peersPtr,
        peerIds.length,
      );
      P2pBindings.checkResult(res, 'Failed to set group commit peers');
    });
  }

  /// Cache an MLS `Commit` handshake frame on this transport's built-in
  /// commit-fetch responder for [groupId] at [epoch].
  ///
  /// Note: This uses the transport's internal commit cache (separate from any
  /// standalone [P2pCarrierCache] instance) and requires [setGroupCommitPeers]
  /// authorization before peers can fetch commits.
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
    if (commitBytes.isEmpty || commitBytes.length > maxFrameBytes) {
      throw const InvalidArgumentsP2pException(
        'commitBytes length must be 1..=1 MiB',
      );
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final commitPtr = P2pBindings.copyBytesToArena(arena, commitBytes);
      final res = mesh_chat_p2p_lan_cache_commit(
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

  /// Fetch missed MLS `Commit` frames for [groupId] starting at [fromEpoch]
  /// from a connected [peerId].
  Future<List<CommitEntry>> fetchCommits({
    required Uint8List peerId,
    required Uint8List groupId,
    required int fromEpoch,
  }) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'LanP2pTransport must be started before fetchCommits()',
        ),
      );
    }
    if (peerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('peerId must be 32 bytes'),
      );
    }
    if (groupId.isEmpty || groupId.length > 64) {
      return Future.error(
        const InvalidArgumentsP2pException('groupId length must be 1..=64'),
      );
    }
    if (fromEpoch < 0) {
      return Future.error(
        const InvalidArgumentsP2pException('fromEpoch cannot be negative'),
      );
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      using((Arena arena) {
        final peerPtr = P2pBindings.copyBytesToArena(arena, peerId);
        final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
        final res = mesh_chat_p2p_lan_fetch_commits_async(
          handle,
          reqId,
          peerPtr,
          32,
          gidPtr,
          groupId.length,
          fromEpoch,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue fetchCommits');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future.then(decodeCommitFetchResponse);
  }

  void _failPendingRpcs(P2pException error) {
    final pending = Map<int, Completer<Uint8List>>.of(_pendingRpcs);
    _pendingRpcs.clear();
    for (final completer in pending.values) {
      if (!completer.isCompleted) {
        completer.completeError(error);
      }
    }
  }

  /// Stop the listener, active sessions, and mDNS daemon.
  void shutdown() {
    if (_disposed) return;
    _failPendingRpcs(const ProtocolP2pException('LanP2pTransport shut down'));
    final res = mesh_chat_p2p_lan_shutdown(_handle);
    P2pBindings.checkResult(res, 'Failed to shut down LanP2pTransport');
    _receivePort?.close();
    _receivePort = null;
    for (final p in _drainingPorts) {
      p.close();
    }
    _drainingPorts.clear();
  }

  /// Release native and Dart resources.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _failPendingRpcs(
      const DisposedP2pException('LanP2pTransport has been disposed'),
    );
    P2pBindings.lanFreePtr.detach(this);
    _receivePort?.close();
    _receivePort = null;
    for (final p in _drainingPorts) {
      p.close();
    }
    _drainingPorts.clear();
    mesh_chat_p2p_lan_free(_handle);
    _handle = ffi.nullptr;
    unawaited(_eventsController.close());
  }
}
