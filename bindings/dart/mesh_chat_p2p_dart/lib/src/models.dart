import 'dart:convert';
import 'dart:typed_data';

import 'exceptions.dart';

/// Underlying transport medium for a [P2pEvent].
enum P2pTransportKind {
  inMemory(0),
  lan(1),
  ble(2),
  iroh(3),
  tor(4);

  const P2pTransportKind(this.wireTag);
  final int wireTag;

  static P2pTransportKind fromWire(int tag) => switch (tag) {
    0 => P2pTransportKind.inMemory,
    1 => P2pTransportKind.lan,
    2 => P2pTransportKind.ble,
    3 => P2pTransportKind.iroh,
    4 => P2pTransportKind.tor,
    _ => throw ProtocolP2pException('Unknown transport kind tag: $tag'),
  };
}

/// Relay mode for `IrohP2pTransport`.
enum IrohRelayMode {
  defaultRelays(0),
  custom(1),
  disabled(2);

  const IrohRelayMode(this.wireTag);
  final int wireTag;
}

/// Events pushed from `mesh-chat-p2p` over `Dart_PostCObject_DL`.
sealed class P2pEvent {
  const P2pEvent();

  /// Decode a binary event payload posted by the native forwarder.
  factory P2pEvent.decode(Uint8List bytes) {
    if (bytes.length < 34) {
      throw const ProtocolP2pException('Truncated P2P event payload');
    }
    final tag = bytes[0];
    final peerId = Uint8List.sublistView(bytes, 1, 33);
    final kind = P2pTransportKind.fromWire(bytes[33]);
    final bd = ByteData.sublistView(bytes);

    return switch (tag) {
      0x01 => () {
        if (bytes.length < 38) {
          throw const ProtocolP2pException('Truncated Discovered event');
        }
        final strLen = bd.getUint32(34, Endian.little);
        if (bytes.length != 38 + strLen) {
          throw const ProtocolP2pException('Invalid Discovered event length');
        }
        final raw = utf8.decode(Uint8List.sublistView(bytes, 38, 38 + strLen));
        final addrs = raw.isEmpty ? const <String>[] : raw.split(',');
        return PeerDiscoveredEvent(
          peerId: Uint8List.fromList(peerId),
          kind: kind,
          addrs: addrs,
        );
      }(),
      0x02 => () {
        if (bytes.length != 34) {
          throw const ProtocolP2pException('Invalid Connected event length');
        }
        return PeerConnectedEvent(
          peerId: Uint8List.fromList(peerId),
          kind: kind,
        );
      }(),
      0x03 => () {
        if (bytes.length < 38) {
          throw const ProtocolP2pException('Truncated Disconnected event');
        }
        final strLen = bd.getUint32(34, Endian.little);
        if (bytes.length != 38 + strLen) {
          throw const ProtocolP2pException('Invalid Disconnected event length');
        }
        final reason = utf8.decode(
          Uint8List.sublistView(bytes, 38, 38 + strLen),
        );
        return PeerDisconnectedEvent(
          peerId: Uint8List.fromList(peerId),
          kind: kind,
          reason: reason,
        );
      }(),
      0x04 => () {
        if (bytes.length < 46) {
          throw const ProtocolP2pException('Truncated FrameReceived event');
        }
        final generation = bd.getUint64(34, Endian.little);
        final frameLen = bd.getUint32(42, Endian.little);
        if (bytes.length != 46 + frameLen) {
          throw const ProtocolP2pException('Invalid FrameReceived length');
        }
        return FrameReceivedEvent(
          from: Uint8List.fromList(peerId),
          kind: kind,
          generation: generation,
          frame: Uint8List.fromList(
            Uint8List.sublistView(bytes, 46, 46 + frameLen),
          ),
        );
      }(),
      _ => throw ProtocolP2pException('Unknown P2P event tag: $tag'),
    };
  }
}

final class PeerDiscoveredEvent extends P2pEvent {
  const PeerDiscoveredEvent({
    required this.peerId,
    required this.kind,
    required this.addrs,
  });

  final Uint8List peerId;
  final P2pTransportKind kind;
  final List<String> addrs;
}

final class PeerConnectedEvent extends P2pEvent {
  const PeerConnectedEvent({required this.peerId, required this.kind});

  final Uint8List peerId;
  final P2pTransportKind kind;
}

final class PeerDisconnectedEvent extends P2pEvent {
  const PeerDisconnectedEvent({
    required this.peerId,
    required this.kind,
    required this.reason,
  });

  final Uint8List peerId;
  final P2pTransportKind kind;
  final String reason;
}

final class FrameReceivedEvent extends P2pEvent {
  const FrameReceivedEvent({
    required this.from,
    required this.kind,
    required this.generation,
    required this.frame,
  });

  final Uint8List from;
  final P2pTransportKind kind;
  final int generation;
  final Uint8List frame;
}

/// A single cached MLS `Commit` handshake frame paired with its resulting epoch.
final class CommitEntry {
  const CommitEntry({required this.epoch, required this.commitBytes});

  final int epoch;
  final Uint8List commitBytes;
}

/// Decode a binary `CommitFetchResponse` payload emitted by native FFI.
///
/// Native `mesh-chat-p2p` validates that epochs are strictly ascending and
/// `>= fromEpoch` before posting the payload to Dart.
List<CommitEntry> decodeCommitFetchResponse(Uint8List bytes) {
  if (bytes.length < 2) {
    throw const ProtocolP2pException('Truncated CommitFetchResponse');
  }
  final bd = ByteData.sublistView(bytes);
  final count = bd.getUint16(0, Endian.big);
  var offset = 2;
  final entries = <CommitEntry>[];
  for (var i = 0; i < count; i++) {
    if (offset + 12 > bytes.length) {
      throw const ProtocolP2pException('Truncated CommitEntry header');
    }
    final epoch = bd.getUint64(offset, Endian.big);
    final len = bd.getUint32(offset + 8, Endian.big);
    offset += 12;
    if (offset + len > bytes.length) {
      throw const ProtocolP2pException('Truncated CommitEntry payload');
    }
    entries.add(
      CommitEntry(
        epoch: epoch,
        commitBytes: Uint8List.fromList(
          Uint8List.sublistView(bytes, offset, offset + len),
        ),
      ),
    );
    offset += len;
  }
  if (offset != bytes.length) {
    throw const ProtocolP2pException('Trailing bytes in CommitFetchResponse');
  }
  return entries;
}

/// An encrypted frame held in `P2pCarrierCache` for an offline group member.
final class CarriedFrame {
  const CarriedFrame({
    required this.groupId,
    required this.targetPeer,
    required this.deliveryId,
    required this.frame,
    required this.cachedAt,
    required this.expiresAt,
  });

  final Uint8List groupId;
  final Uint8List targetPeer;
  final Uint8List deliveryId;
  final Uint8List frame;
  final int cachedAt;
  final int expiresAt;
}

/// Decode a binary `CarriedFrame` list payload emitted by native FFI.
List<CarriedFrame> decodeCarriedFrames(Uint8List bytes) {
  if (bytes.length < 4) {
    throw const ProtocolP2pException('Truncated CarriedFrame list');
  }
  final bd = ByteData.sublistView(bytes);
  final count = bd.getUint32(0, Endian.big);
  var offset = 4;
  final frames = <CarriedFrame>[];
  for (var i = 0; i < count; i++) {
    if (offset + 2 > bytes.length) {
      throw const ProtocolP2pException('Truncated CarriedFrame groupIdLen');
    }
    final gidLen = bd.getUint16(offset, Endian.big);
    offset += 2;
    final headerTail = gidLen + 32 + 32 + 8 + 8 + 4;
    if (offset + headerTail > bytes.length) {
      throw const ProtocolP2pException('Truncated CarriedFrame header');
    }
    final groupId = Uint8List.fromList(
      Uint8List.sublistView(bytes, offset, offset + gidLen),
    );
    offset += gidLen;
    final targetPeer = Uint8List.fromList(
      Uint8List.sublistView(bytes, offset, offset + 32),
    );
    offset += 32;
    final deliveryId = Uint8List.fromList(
      Uint8List.sublistView(bytes, offset, offset + 32),
    );
    offset += 32;
    final cachedAt = bd.getUint64(offset, Endian.big);
    final expiresAt = bd.getUint64(offset + 8, Endian.big);
    final frameLen = bd.getUint32(offset + 16, Endian.big);
    offset += 20;
    if (offset + frameLen > bytes.length) {
      throw const ProtocolP2pException('Truncated CarriedFrame payload');
    }
    final frame = Uint8List.fromList(
      Uint8List.sublistView(bytes, offset, offset + frameLen),
    );
    offset += frameLen;
    frames.add(
      CarriedFrame(
        groupId: groupId,
        targetPeer: targetPeer,
        deliveryId: deliveryId,
        frame: frame,
        cachedAt: cachedAt,
        expiresAt: expiresAt,
      ),
    );
  }
  if (offset != bytes.length) {
    throw const ProtocolP2pException('Trailing bytes in CarriedFrame list');
  }
  return frames;
}
