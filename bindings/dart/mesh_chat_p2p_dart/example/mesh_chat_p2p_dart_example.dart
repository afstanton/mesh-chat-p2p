import 'dart:convert';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';

Future<void> main() async {
  final seed = Uint8List.fromList(List<int>.filled(32, 1));
  final lan = LanP2pTransport.create(seed: seed, bindAddr: '127.0.0.1:0');
  lan.start();
  print('Listening on ${lan.localAddr} as ${lan.peerId.length}-byte PeerId');
  try {
    await lan.sendFrame(
      peerId: lan.peerId,
      frame: Uint8List.fromList(utf8.encode('noop')),
    );
  } on P2pException catch (e) {
    print('Expected send error without peer: $e');
  }
  lan.dispose();
}
