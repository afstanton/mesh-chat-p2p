import 'dart:convert';
import 'dart:typed_data';

import 'exceptions.dart';

/// Underlying transport medium for a [P2pEvent].
enum P2pTransportKind {
  inMemory(0),
  lan(1),
  ble(2);

  const P2pTransportKind(this.wireTag);
  final int wireTag;

  static P2pTransportKind fromWire(int tag) => switch (tag) {
    0 => P2pTransportKind.inMemory,
    1 => P2pTransportKind.lan,
    2 => P2pTransportKind.ble,
    _ => throw ProtocolP2pException('Unknown transport kind tag: $tag'),
  };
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
