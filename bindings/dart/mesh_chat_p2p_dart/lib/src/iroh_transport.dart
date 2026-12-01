import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:isolate';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_p2p_bindings.dart';
import 'models.dart';

/// Stage 2 internet P2P transport backed by `mesh-chat-p2p` (`IrohTransport`).
///
/// Uses `iroh` (QUIC + NAT hole-punching + configurable relay/discovery) with
/// mutual Ed25519 `FrameAuthenticator` verification and `Dart_PostCObject_DL`
/// event streaming under a generation-tagged credit budget.
///
/// **Privacy & Lifecycle Notes**:
/// - [IrohRelayMode.defaultRelays] and `enableDiscovery: true` use `iroh`'s
///   public relays and discovery, exposing the endpoint ID, IP, and online
///   timing to relay/discovery servers. Use [IrohRelayMode.disabled] or custom
///   relays with `enableDiscovery: false` when private/direct connectivity is
///   required.
/// - Call [dispose] explicitly when done (do not rely on the GC finalizer, as
///   native shutdown closes active QUIC connections).
/// - Blob range transfers (`fetchBlobRange`) are not exposed on this transport
///   in 0.2.0; [cacheCommit] uses the transport's internal commit cache
///   (distinct from standalone [P2pCarrierCache]) and requires
///   [setGroupCommitPeers] authorization before peers can fetch commits.
class IrohP2pTransport implements ffi.Finalizable {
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

  IrohP2pTransport._(this._handle) {
    P2pBindings.irohFreePtr.attach(this, _handle, detach: this);
  }

  /// Create a new [IrohP2pTransport] from a 32-byte Ed25519 device signing
  /// [seed].
  ///
  /// Optionally pass a 32-byte [endpointSecretKey] for a persistent `iroh`
  /// EndpointId, [relayMode], [customRelayUrls] (required when
  /// [relayMode] is [IrohRelayMode.custom]), and [enableDiscovery].
  ///
  /// Native and arena copies of [seed] and [endpointSecretKey] are zeroized
  /// immediately; callers should zeroize their own `Uint8List` buffers once
  /// this call returns.
  factory IrohP2pTransport.create({
    required Uint8List seed,
    Uint8List? endpointSecretKey,
    IrohRelayMode relayMode = IrohRelayMode.defaultRelays,
    List<String> customRelayUrls = const [],
    bool enableDiscovery = true,
    int maxCreditFrames = 64,
    int maxCreditBytes = 8 * 1024 * 1024,
  }) {
    if (seed.length != 32) {
      throw const InvalidArgumentsP2pException('seed must be 32 bytes');
    }
    if (endpointSecretKey != null && endpointSecretKey.length != 32) {
      throw const InvalidArgumentsP2pException(
        'endpointSecretKey must be 32 bytes',
      );
    }
    if (relayMode == IrohRelayMode.custom && customRelayUrls.isEmpty) {
      throw const InvalidArgumentsP2pException(
        'customRelayUrls cannot be empty when relayMode is custom',
      );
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
    final relaysJsonBytes = relayMode == IrohRelayMode.custom
        ? Uint8List.fromList(utf8.encode(jsonEncode(customRelayUrls)))
        : Uint8List(0);
    return using((Arena arena) {
      final seedPtr = P2pBindings.copyBytesToArena(arena, seed);
      final skPtr = endpointSecretKey == null
          ? ffi.nullptr
          : P2pBindings.copyBytesToArena(arena, endpointSecretKey);
      final relaysPtr = P2pBindings.copyBytesToArena(arena, relaysJsonBytes);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_p2p_iroh_create(
          seedPtr,
          32,
          skPtr,
          endpointSecretKey?.length ?? 0,
          relayMode.wireTag,
          relaysPtr,
          relaysJsonBytes.length,
          enableDiscovery ? 1 : 0,
          maxCreditFrames,
          maxCreditBytes,
          outHandle,
        );
        P2pBindings.checkResult(res, 'Failed to create IrohP2pTransport');
        return IrohP2pTransport._(outHandle.value);
      } finally {
        seedPtr.asTypedList(seed.length).fillRange(0, seed.length, 0);
        if (endpointSecretKey != null && skPtr != ffi.nullptr) {
          skPtr
              .asTypedList(endpointSecretKey.length)
              .fillRange(0, endpointSecretKey.length, 0);
        }
      }
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedP2pException('IrohP2pTransport has been disposed');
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
      final res = mesh_chat_p2p_iroh_peer_id(handle, outPk);
      P2pBindings.checkResult(res, 'Failed to read peerId');
      return Uint8List.fromList(outPk.asTypedList(32));
    });
  }

  /// Local `iroh` `EndpointId` hex/z32 string once [start] has completed.
  String get endpointIdHex {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_iroh_endpoint_id_hex(handle, outBuf, outLen);
      P2pBindings.checkResult(res, 'Failed to read endpointIdHex');
      return utf8.decode(
        P2pBindings.takeOwnedBytes(outBuf.value, outLen.value),
      );
    });
  }

  /// Serialized `iroh::EndpointAddr` JSON once [start] has completed.
  String get endpointAddrJson {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_iroh_endpoint_addr_json(handle, outBuf, outLen);
      P2pBindings.checkResult(res, 'Failed to read endpointAddrJson');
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
    final payload = Uint8List.sublistView(raw, 17, 17 + payloadLen);
    if (code == P2pBindings.ok) {
      completer.complete(Uint8List.fromList(payload));
    } else {
      final detail = utf8.decode(payload, allowMalformed: true);
      completer.completeError(
        P2pBindings.exceptionForCode(code, 'Iroh RPC failed', detail),
      );
    }
  }

  /// Register a fresh [ReceivePort] and bump the credit-gate generation.
  void registerGeneration({int? generation}) {
    final handle = _activeHandle;
    final nextGen = generation ?? (_generation + 1);
    if (nextGen <= 0) {
      throw const InvalidArgumentsP2pException('generation must be positive');
    }
    final oldPort = _receivePort;
    final newPort = ReceivePort()..listen(_handlePortMessage);
    try {
      final res = mesh_chat_p2p_iroh_register_port(
        handle,
        newPort.sendPort.nativePort,
        nextGen,
      );
      P2pBindings.checkResult(res, 'Failed to register native port');
      _receivePort = newPort;
      _generation = nextGen;
      if (oldPort != null) {
        if (_pendingRpcs.isEmpty) {
          oldPort.close();
        } else {
          _drainingPorts.add(oldPort);
        }
      }
    } catch (_) {
      newPort.close();
      rethrow;
    }
  }

  /// Refund [frames] and [bytes] credits back to [generation] (defaults to
  /// the current [IrohP2pTransport.generation]).
  bool grantCredits({
    int? generation,
    required int frames,
    required int bytes,
  }) {
    final handle = _activeHandle;
    final targetGen = generation ?? _generation;
    return using((Arena arena) {
      final outApplied = arena<ffi.Uint8>();
      final res = mesh_chat_p2p_iroh_grant_credits(
        handle,
        targetGen,
        frames,
        bytes,
        outApplied,
      );
      P2pBindings.checkResult(res, 'Failed to grant credits');
      return outApplied.value != 0;
    });
  }

  /// Bind the `iroh` endpoint and start accepting authenticated peers.
  Future<void> start() {
    final handle = _activeHandle;
    if (_receivePort == null) {
      registerGeneration();
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      final res = mesh_chat_p2p_iroh_start_async(handle, reqId);
      P2pBindings.checkResult(res, 'Failed to start IrohP2pTransport');
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future.then((_) {});
  }

  /// Asynchronously connect to a remote `iroh` peer using its serialized
  /// [endpointAddrJson] and authenticate its 32-byte [expectedPeerId].
  Future<Uint8List> connectPeer({
    required String endpointAddrJson,
    Uint8List? expectedPeerId,
  }) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'IrohP2pTransport must be started before connectPeer()',
        ),
      );
    }
    if (expectedPeerId != null && expectedPeerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('expectedPeerId must be 32 bytes'),
      );
    }
    final addrBytes = Uint8List.fromList(utf8.encode(endpointAddrJson));
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      using((Arena arena) {
        final addrPtr = P2pBindings.copyBytesToArena(arena, addrBytes);
        final expPtr = expectedPeerId == null
            ? ffi.nullptr
            : P2pBindings.copyBytesToArena(arena, expectedPeerId);
        final res = mesh_chat_p2p_iroh_connect_async(
          handle,
          reqId,
          addrPtr,
          addrBytes.length,
          expPtr,
          expectedPeerId?.length ?? 0,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue iroh connect');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future;
  }

  /// Asynchronously queue an encrypted frame on a QUIC unidirectional stream
  /// to a connected [peerId].
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'IrohP2pTransport must be started before sendFrame()',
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
        final res = mesh_chat_p2p_iroh_send_frame_async(
          handle,
          reqId,
          peerPtr,
          peerId.length,
          framePtr,
          frame.length,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue iroh sendFrame');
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
      final res = mesh_chat_p2p_iroh_set_group_commit_peers(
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
      final res = mesh_chat_p2p_iroh_cache_commit(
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
          'IrohP2pTransport must be started before fetchCommits()',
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
        final res = mesh_chat_p2p_iroh_fetch_commits_async(
          handle,
          reqId,
          peerPtr,
          32,
          gidPtr,
          groupId.length,
          fromEpoch,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue iroh fetchCommits');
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

  /// Close all active sessions, stop the `iroh` endpoint, and release native
  /// and Dart resources.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _failPendingRpcs(
      const DisposedP2pException('IrohP2pTransport has been disposed'),
    );
    P2pBindings.irohFreePtr.detach(this);
    _receivePort?.close();
    _receivePort = null;
    for (final p in _drainingPorts) {
      p.close();
    }
    _drainingPorts.clear();
    mesh_chat_p2p_iroh_free(_handle);
    _handle = ffi.nullptr;
    unawaited(_eventsController.close());
  }
}
