import 'dart:async';
import 'dart:convert';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';
import 'package:test/test.dart';

void main() {
  test(
    'two-peer LanP2pTransport connects, delivers frames via native port, and replenishes credits',
    () async {
      final alice = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x11)),
        bindAddr: '127.0.0.1:0',
        maxCreditFrames: 2,
        maxCreditBytes: 1024 * 1024,
      );
      final bob = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x22)),
        bindAddr: '127.0.0.1:0',
        maxCreditFrames: 2,
        maxCreditBytes: 1024 * 1024,
      );

      addTearDown(() {
        alice.dispose();
        bob.dispose();
      });

      alice.start();
      bob.start();

      final received = Completer<FrameReceivedEvent>();
      final sub = bob.events.listen((evt) {
        if (evt is FrameReceivedEvent && !received.isCompleted) {
          received.complete(evt);
        }
      });
      addTearDown(sub.cancel);

      final connected = await alice.connect(
        bob.localAddr,
        expectedPeerId: bob.peerId,
      );
      expect(connected, equals(bob.peerId));

      final msg = Uint8List.fromList(
        utf8.encode('hello-via-dart-post-cobject'),
      );
      await alice.sendFrame(peerId: bob.peerId, frame: msg);

      final evt = await received.future.timeout(const Duration(seconds: 5));
      expect(evt.from, equals(alice.peerId));
      expect(evt.kind, equals(P2pTransportKind.lan));
      expect(evt.generation, equals(bob.generation));
      expect(evt.frame, equals(msg));

      expect(
        bob.grantCredits(
          generation: evt.generation,
          frames: 1,
          bytes: evt.frame.length,
        ),
        isTrue,
      );
      expect(
        bob.grantCredits(generation: evt.generation - 1, frames: 1, bytes: 1),
        isFalse,
      );

      alice.shutdown();
      bob.shutdown();
    },
  );

  test(
    'single-isolate 1 MiB sends do not block credit-grant event loop',
    () async {
      final alice = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x51)),
        bindAddr: '127.0.0.1:0',
        maxCreditFrames: 2,
        maxCreditBytes: 1024 * 1024,
      );
      final bob = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x52)),
        bindAddr: '127.0.0.1:0',
        maxCreditFrames: 1,
        maxCreditBytes: 1024 * 1024,
      );
      addTearDown(() {
        alice.dispose();
        bob.dispose();
      });

      alice.start();
      bob.start();

      var receivedCount = 0;
      final allDone = Completer<void>();
      final sub = bob.events.listen((evt) {
        if (evt is FrameReceivedEvent) {
          receivedCount += 1;
          bob.grantCredits(
            generation: evt.generation,
            frames: 1,
            bytes: evt.frame.length,
          );
          if (receivedCount == 4 && !allDone.isCompleted) {
            allDone.complete();
          }
        }
      });
      addTearDown(sub.cancel);

      await alice.connect(bob.localAddr, expectedPeerId: bob.peerId);
      final bigFrame = Uint8List(LanP2pTransport.maxFrameBytes);
      await Future.wait([
        for (var i = 0; i < 4; i++)
          alice.sendFrame(peerId: bob.peerId, frame: bigFrame),
      ]).timeout(const Duration(seconds: 5));
      await allDone.future.timeout(const Duration(seconds: 5));
      expect(receivedCount, 4);
    },
  );

  test(
    'frames dropped without subscribers refund credits and stale registerPort preserves active port',
    () async {
      final alice = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x61)),
        bindAddr: '127.0.0.1:0',
      );
      final bob = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x62)),
        bindAddr: '127.0.0.1:0',
        maxCreditFrames: 1,
        maxCreditBytes: 1024 * 1024,
      );
      addTearDown(() {
        alice.dispose();
        bob.dispose();
      });

      alice.start();
      bob.start(initialGeneration: 5);
      await alice.connect(bob.localAddr, expectedPeerId: bob.peerId);

      // Send a frame while bob has no events subscriber; credit must be refunded.
      await alice.sendFrame(
        peerId: bob.peerId,
        frame: Uint8List.fromList([1, 2, 3]),
      );
      await Future<void>.delayed(const Duration(milliseconds: 50));

      // Attempt invalid port registration with non-increasing generation; old
      // port must remain alive.
      expect(
        () => bob.registerPort(generation: 5),
        throwsA(isA<InvalidArgumentsP2pException>()),
      );

      final second = Completer<FrameReceivedEvent>();
      final sub = bob.events.listen((evt) {
        if (evt is FrameReceivedEvent && !second.isCompleted) {
          second.complete(evt);
        }
      });
      addTearDown(sub.cancel);

      await alice.sendFrame(
        peerId: bob.peerId,
        frame: Uint8List.fromList([4, 5, 6]),
      );
      final got = await second.future.timeout(const Duration(seconds: 5));
      expect(got.frame, equals(Uint8List.fromList([4, 5, 6])));
      expect(got.generation, equals(5));
    },
  );

  test(
    'LanP2pTransport rejects endpoint substitution, oversize frames, and invalid credit args',
    () async {
      expect(
        () => LanP2pTransport.create(
          seed: Uint8List.fromList(List<int>.filled(32, 0x33)),
          maxCreditFrames: 0,
        ),
        throwsA(isA<InvalidArgumentsP2pException>()),
      );
      expect(
        () => LanP2pTransport.create(
          seed: Uint8List.fromList(List<int>.filled(32, 0x33)),
          maxCreditFrames: -1,
        ),
        throwsA(isA<InvalidArgumentsP2pException>()),
      );
      expect(
        () => LanP2pTransport.create(
          seed: Uint8List.fromList(List<int>.filled(32, 0x33)),
          maxCreditFrames: 201,
        ),
        throwsA(isA<InvalidArgumentsP2pException>()),
      );

      final alice = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x33)),
        bindAddr: '127.0.0.1:0',
      );
      final impostor = LanP2pTransport.create(
        seed: Uint8List.fromList(List<int>.filled(32, 0x44)),
        bindAddr: '127.0.0.1:0',
      );
      addTearDown(() {
        alice.dispose();
        impostor.dispose();
      });

      alice.start();
      impostor.start();

      final wrongExpected = Uint8List.fromList(List<int>.filled(32, 0x99));
      await expectLater(
        alice.connect(impostor.localAddr, expectedPeerId: wrongExpected),
        throwsA(isA<EndpointMismatchP2pException>()),
      );

      await expectLater(
        alice.sendFrame(
          peerId: impostor.peerId,
          frame: Uint8List(LanP2pTransport.maxFrameBytes + 1),
        ),
        throwsA(isA<TooLargeP2pException>()),
      );
    },
  );

  test('BleFrameValidator enforces 512-byte ceiling', () {
    BleFrameValidator.validate(Uint8List(BleFrameValidator.maxBleFrameBytes));
    expect(
      () => BleFrameValidator.validate(
        Uint8List(BleFrameValidator.maxBleFrameBytes + 1),
      ),
      throwsA(isA<TooLargeP2pException>()),
    );
    expect(
      () => BleFrameValidator.validate(Uint8List(0)),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
  });
}
