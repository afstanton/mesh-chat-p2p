import 'dart:async';
import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:isolate';
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';
import 'mesh_chat_p2p_bindings.dart';
import 'models.dart';

/// Stage 3 anonymous Tor (`arti`) transport backed by `mesh-chat-p2p`
/// (`TorTransport`).
///
/// Uses `arti-client` 0.49 over v3 `.onion` services with strict
/// `<56-char-v3>.onion:<port>` address validation (`parseOnionAddr`), mutual
/// Ed25519/X25519 ChaCha20Poly1305 encrypted streams, and `Dart_PostCObject_DL`
/// event streaming under a generation-tagged credit budget.
///
/// **Storage, Identity & Privacy Notes**:
/// - `stateDir` stores Arti's long-term onion service keys and guard state;
///   it must be app-private storage with restrictive permissions and cannot be
///   shared across two concurrent [TorP2pTransport] instances (Arti locks the
///   directory). Always call [dispose] before creating a new instance on the
///   same `stateDir`.
/// - Your `PeerId` is derived from `seed`, whereas your `.onion` address is
///   stored in `stateDir`. Restoring `seed` without `stateDir` preserves your
///   `PeerId` but produces a new `.onion` address.
/// - `Ed25519Authenticator` cryptographically verifies every connecting peer's
///   `PeerId`, but accepts any peer that knows your `.onion` address (up to 128
///   sessions / 32 concurrent handshakes). [setGroupCommitPeers] enforces which
///   authenticated peers may fetch cached commits; blob range serving is not
///   exposed on this transport.
/// - Call [dispose] explicitly when done (do not rely on the GC finalizer, as
///   native shutdown stops the onion service and active sessions).
class TorP2pTransport implements ffi.Finalizable {
  static const int defaultOnionPort = 9471;
  static const int maxFrameBytes = 1024 * 1024;
  static const int maxCreditFramesLimit = 200;
  static const int maxConnectTimeoutSecs = 600;
  static const Duration defaultStartTimeout = Duration(seconds: 120);

  ffi.Pointer<ffi.Void> _handle;
  bool _disposed = false;
  ReceivePort? _receivePort;
  final Set<ReceivePort> _drainingPorts = {};
  final StreamController<P2pEvent> _eventsController =
      StreamController<P2pEvent>.broadcast();
  final Map<int, Completer<Uint8List>> _pendingRpcs = {};
  Future<String>? _startingFuture;
  int _nextReqId = 1;
  int _generation = 1;

  TorP2pTransport._(this._handle) {
    P2pBindings.torFreePtr.attach(this, _handle, detach: this);
  }

  /// Derive a domain-separated 32-byte Tor transport seed from a 32-byte
  /// [masterSeed] so Tor mode does not share a linkable `PeerId` with LAN or
  /// Iroh transports.
  ///
  /// [TorP2pTransport.create] uses its `seed` argument as-is without deriving
  /// it; pass the output of [deriveTorSeed] to isolate the Tor `PeerId`.
  /// Switching an existing Tor identity to a derived seed changes its Tor
  /// `PeerId`, so existing peer allowlists must be updated.
  static Uint8List deriveTorSeed(Uint8List masterSeed) {
    if (masterSeed.length != 32) {
      throw const InvalidArgumentsP2pException('masterSeed must be 32 bytes');
    }
    final inBuf = calloc<ffi.Uint8>(32);
    final outBuf = calloc<ffi.Uint8>(32);
    try {
      inBuf.asTypedList(32).setAll(0, masterSeed);
      final res = mesh_chat_p2p_derive_tor_seed(inBuf, 32, outBuf);
      P2pBindings.checkResult(res, 'Failed to derive Tor seed');
      return Uint8List.fromList(outBuf.asTypedList(32));
    } finally {
      inBuf.asTypedList(32).fillRange(0, 32, 0);
      outBuf.asTypedList(32).fillRange(0, 32, 0);
      calloc.free(inBuf);
      calloc.free(outBuf);
    }
  }

  /// Strictly parse and validate a `<56-char-v3>.onion:<port>` address.
  ///
  /// Rejects clearnet hostnames, IPv4/IPv6 literals, v2 `.onion` addresses,
  /// uppercase or non-base32 characters, schemes, paths, and port `0`.
  static ({String host, int port}) parseOnionAddr(String addr) {
    final addrBytes = Uint8List.fromList(utf8.encode(addr));
    return using((Arena arena) {
      final addrPtr = P2pBindings.copyBytesToArena(arena, addrBytes);
      final outHostBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outHostLen = arena<ffi.Size>();
      final outPort = arena<ffi.Uint16>();
      final res = mesh_chat_p2p_tor_parse_onion_addr(
        addrPtr,
        addrBytes.length,
        outHostBuf,
        outHostLen,
        outPort,
      );
      P2pBindings.checkResult(res, 'Invalid Tor onion address');
      final host = utf8.decode(
        P2pBindings.takeOwnedBytes(outHostBuf.value, outHostLen.value),
      );
      return (host: host, port: outPort.value);
    });
  }

  /// Create a new [TorP2pTransport] from a 32-byte Ed25519 device signing
  /// [seed] and Arti persistence directories ([stateDir], [cacheDir]).
  ///
  /// [seed] is used as-is; call [deriveTorSeed] first if deriving from a shared
  /// master P2P seed so the Tor `PeerId` is not linkable to LAN or Iroh.
  ///
  /// Native and arena copies of [seed] are zeroized immediately; callers should
  /// zeroize their own `Uint8List` buffer once this call returns.
  factory TorP2pTransport.create({
    required Uint8List seed,
    required String stateDir,
    required String cacheDir,
    int onionPort = defaultOnionPort,
    String hsNickname = 'mesh-chat',
    int connectTimeoutSecs = 60,
    int maxCreditFrames = 64,
    int maxCreditBytes = 8 * 1024 * 1024,
  }) {
    if (seed.length != 32) {
      throw const InvalidArgumentsP2pException('seed must be 32 bytes');
    }
    if (stateDir.isEmpty) {
      throw const InvalidArgumentsP2pException('stateDir cannot be empty');
    }
    if (cacheDir.isEmpty) {
      throw const InvalidArgumentsP2pException('cacheDir cannot be empty');
    }
    if (onionPort <= 0 || onionPort > 65535) {
      throw const InvalidArgumentsP2pException('onionPort must be 1..=65535');
    }
    if (hsNickname.isEmpty) {
      throw const InvalidArgumentsP2pException('hsNickname cannot be empty');
    }
    if (connectTimeoutSecs <= 0 || connectTimeoutSecs > maxConnectTimeoutSecs) {
      throw const InvalidArgumentsP2pException(
        'connectTimeoutSecs must be 1..=600',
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

    final stateBytes = Uint8List.fromList(utf8.encode(stateDir));
    final cacheBytes = Uint8List.fromList(utf8.encode(cacheDir));
    final nickBytes = Uint8List.fromList(utf8.encode(hsNickname));

    return using((Arena arena) {
      final seedPtr = P2pBindings.copyBytesToArena(arena, seed);
      final statePtr = P2pBindings.copyBytesToArena(arena, stateBytes);
      final cachePtr = P2pBindings.copyBytesToArena(arena, cacheBytes);
      final nickPtr = P2pBindings.copyBytesToArena(arena, nickBytes);
      final outHandle = arena<ffi.Pointer<ffi.Void>>();
      try {
        final res = mesh_chat_p2p_tor_create(
          seedPtr,
          32,
          statePtr,
          stateBytes.length,
          cachePtr,
          cacheBytes.length,
          onionPort,
          nickPtr,
          nickBytes.length,
          connectTimeoutSecs,
          maxCreditFrames,
          maxCreditBytes,
          outHandle,
        );
        P2pBindings.checkResult(res, 'Failed to create TorP2pTransport');
        return TorP2pTransport._(outHandle.value);
      } finally {
        seedPtr.asTypedList(seed.length).fillRange(0, seed.length, 0);
      }
    });
  }

  ffi.Pointer<ffi.Void> get _activeHandle {
    if (_disposed) {
      throw const DisposedP2pException('TorP2pTransport has been disposed');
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
      final res = mesh_chat_p2p_tor_peer_id(handle, outPk);
      P2pBindings.checkResult(res, 'Failed to read peerId');
      return Uint8List.fromList(outPk.asTypedList(32));
    });
  }

  /// Local `<56-char-v3>.onion:<port>` address once [start] has launched the
  /// onion service, or `null` if not started.
  String? get localOnionAddr {
    final handle = _activeHandle;
    return using((Arena arena) {
      final outBuf = arena<ffi.Pointer<ffi.Uint8>>();
      final outLen = arena<ffi.Size>();
      final res = mesh_chat_p2p_tor_local_onion_addr(handle, outBuf, outLen);
      P2pBindings.checkResult(res, 'Failed to read localOnionAddr');
      final raw = utf8.decode(
        P2pBindings.takeOwnedBytes(outBuf.value, outLen.value),
      );
      return raw.isEmpty ? null : raw;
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
        P2pBindings.exceptionForCode(code, 'Tor RPC failed', detail),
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
      final res = mesh_chat_p2p_tor_register_port(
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
  /// the current [TorP2pTransport.generation]).
  bool grantCredits({
    int? generation,
    required int frames,
    required int bytes,
  }) {
    final handle = _activeHandle;
    final targetGen = generation ?? _generation;
    return using((Arena arena) {
      final outApplied = arena<ffi.Uint8>();
      final res = mesh_chat_p2p_tor_grant_credits(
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

  /// Bootstrap Arti, launch the v3 onion service, and return the local
  /// `<56-char-v3>.onion:<port>` address.
  ///
  /// Concurrent calls while a start is already in flight share the same
  /// future. Note that the address is returned as soon as the onion service
  /// launches locally; Tor descriptor upload and network reachability complete
  /// asynchronously.
  Future<String> start({Duration timeout = defaultStartTimeout}) {
    final handle = _activeHandle;
    if (timeout.isNegative || timeout == Duration.zero) {
      return Future.error(
        const InvalidArgumentsP2pException('timeout must be > 0'),
      );
    }
    final inFlight = _startingFuture;
    if (inFlight != null) {
      return inFlight;
    }
    if (_receivePort == null) {
      registerGeneration();
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      final res = mesh_chat_p2p_tor_start_async(handle, reqId);
      P2pBindings.checkResult(res, 'Failed to start TorP2pTransport');
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    late final Future<String> wrapped;
    wrapped = completer.future
        .then(utf8.decode)
        .timeout(
          timeout,
          onTimeout: () {
            _pendingRpcs.remove(reqId);
            throw const TimeoutP2pException(
              'TorP2pTransport.start() timed out waiting for Arti bootstrap',
            );
          },
        )
        .whenComplete(() {
          if (identical(_startingFuture, wrapped)) {
            _startingFuture = null;
          }
        });
    _startingFuture = wrapped;
    return wrapped;
  }

  /// Asynchronously dial a remote peer's v3 `.onion:<port>` [onionAddr] over
  /// Tor and authenticate its optional 32-byte [expectedPeerId].
  Future<Uint8List> connect(String onionAddr, {Uint8List? expectedPeerId}) {
    final handle = _activeHandle;
    try {
      parseOnionAddr(onionAddr);
    } catch (e, st) {
      return Future.error(e, st);
    }
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'TorP2pTransport must be started before connect()',
        ),
      );
    }
    if (expectedPeerId != null && expectedPeerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('expectedPeerId must be 32 bytes'),
      );
    }
    final addrBytes = Uint8List.fromList(utf8.encode(onionAddr));
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      using((Arena arena) {
        final addrPtr = P2pBindings.copyBytesToArena(arena, addrBytes);
        final expectedPtr = expectedPeerId == null
            ? ffi.nullptr
            : P2pBindings.copyBytesToArena(arena, expectedPeerId);
        final res = mesh_chat_p2p_tor_connect_async(
          handle,
          reqId,
          addrPtr,
          addrBytes.length,
          expectedPtr,
          expectedPeerId?.length ?? 0,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue Tor connect');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future;
  }

  /// Asynchronously send an authenticated [frame] (`<= 1 MiB`) to a connected
  /// [peerId].
  ///
  /// Completing indicates the frame was encrypted and written to the Tor
  /// stream, not that the remote peer has received or acknowledged it.
  Future<void> sendFrame({
    required Uint8List peerId,
    required Uint8List frame,
  }) {
    final handle = _activeHandle;
    if (_receivePort == null) {
      return Future.error(
        const ProtocolP2pException(
          'TorP2pTransport must be started before sendFrame()',
        ),
      );
    }
    if (peerId.length != 32) {
      return Future.error(
        const InvalidArgumentsP2pException('peerId must be 32 bytes'),
      );
    }
    if (frame.length > maxFrameBytes) {
      return Future.error(
        const TooLargeP2pException('frame exceeds 1 MiB limit'),
      );
    }
    final reqId = _nextReqId++;
    final completer = Completer<Uint8List>();
    _pendingRpcs[reqId] = completer;

    try {
      using((Arena arena) {
        final peerPtr = P2pBindings.copyBytesToArena(arena, peerId);
        final framePtr = P2pBindings.copyBytesToArena(arena, frame);
        final res = mesh_chat_p2p_tor_send_frame_async(
          handle,
          reqId,
          peerPtr,
          32,
          framePtr,
          frame.length,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue Tor sendFrame');
      });
    } catch (e, st) {
      _pendingRpcs.remove(reqId);
      return Future.error(e, st);
    }
    return completer.future.then((_) {});
  }

  /// Replace the authorized commit-fetch peer allowlist for [groupId].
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
      final res = mesh_chat_p2p_tor_set_group_commit_peers(
        handle,
        gidPtr,
        groupId.length,
        peersPtr,
        peerIds.length,
      );
      P2pBindings.checkResult(res, 'Failed to set group commit peers');
    });
  }

  /// Cache a committed MLS `Commit` frame for [groupId] at [epoch] in the
  /// transport's internal commit responder.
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
    if (commitBytes.isEmpty) {
      throw const InvalidArgumentsP2pException('commitBytes cannot be empty');
    }
    if (epoch < 0) {
      throw const InvalidArgumentsP2pException('epoch cannot be negative');
    }
    final effectiveNow = now ?? DateTime.now().millisecondsSinceEpoch ~/ 1000;
    using((Arena arena) {
      final gidPtr = P2pBindings.copyBytesToArena(arena, groupId);
      final commitPtr = P2pBindings.copyBytesToArena(arena, commitBytes);
      final res = mesh_chat_p2p_tor_cache_commit(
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
          'TorP2pTransport must be started before fetchCommits()',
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
        final res = mesh_chat_p2p_tor_fetch_commits_async(
          handle,
          reqId,
          peerPtr,
          32,
          gidPtr,
          groupId.length,
          fromEpoch,
        );
        P2pBindings.checkResult(res, 'Failed to enqueue Tor fetchCommits');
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

  /// Stop the onion service and all active Tor peer sessions without disposing
  /// the native handle.
  void shutdown() {
    final handle = _activeHandle;
    _startingFuture = null;
    _failPendingRpcs(
      const GenericP2pException('TorP2pTransport was shut down'),
    );
    final res = mesh_chat_p2p_tor_shutdown(handle);
    P2pBindings.checkResult(res, 'Failed to shut down TorP2pTransport');
  }

  /// Close all active sessions, stop the onion service, and release native and
  /// Dart resources.
  void dispose() {
    if (_disposed) return;
    _disposed = true;
    _startingFuture = null;
    _failPendingRpcs(
      const DisposedP2pException('TorP2pTransport has been disposed'),
    );
    P2pBindings.torFreePtr.detach(this);
    _receivePort?.close();
    _receivePort = null;
    for (final p in _drainingPorts) {
      p.close();
    }
    _drainingPorts.clear();
    mesh_chat_p2p_tor_free(_handle);
    _handle = ffi.nullptr;
    unawaited(_eventsController.close());
  }
}
