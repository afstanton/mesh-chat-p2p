import 'dart:async';
import 'dart:io';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';
import 'package:test/test.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);

void main() {
  test('P2pTransportKind decodes tor wire tag 4', () {
    expect(P2pTransportKind.fromWire(4), P2pTransportKind.tor);
    expect(P2pTransportKind.tor.wireTag, 4);
  });

  test('TorP2pTransport.parseOnionAddr validates strict v3 format', () {
    const valid =
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471';
    final parsed = TorP2pTransport.parseOnionAddr(valid);
    expect(
      parsed.host,
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion',
    );
    expect(parsed.port, 9471);

    for (final bad in [
      '',
      'example.com:9471',
      '127.0.0.1:9471',
      '[::1]:9471',
      'aaaaaaaaaaaaaaaa.onion:9471',
      'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA.onion:9471',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa1.onion:9471',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:0',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion',
      'https://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
      'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471/path',
    ]) {
      expect(
        () => TorP2pTransport.parseOnionAddr(bad),
        throwsA(isA<InvalidArgumentsP2pException>()),
        reason: 'expected $bad to be rejected',
      );
    }
  });

  test('TorP2pTransport.create validates arguments', () {
    expect(
      () => TorP2pTransport.create(
        seed: Uint8List(16),
        stateDir: '/tmp/s',
        cacheDir: '/tmp/c',
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '',
        cacheDir: '/tmp/c',
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '/tmp/s',
        cacheDir: '',
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '/tmp/s',
        cacheDir: '/tmp/c',
        onionPort: 0,
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '/tmp/s',
        cacheDir: '/tmp/c',
        hsNickname: 'Invalid Nick!',
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '/tmp/s',
        cacheDir: '/tmp/c',
        maxCreditFrames: 0,
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
    expect(
      () => TorP2pTransport.create(
        seed: _fill32(0x11),
        stateDir: '/tmp/s',
        cacheDir: '/tmp/c',
        connectTimeoutSecs: 601,
      ),
      throwsA(isA<InvalidArgumentsP2pException>()),
    );
  });

  test(
    'TorP2pTransport lifecycle, commit cache, pre-start guards, and dispose',
    () async {
      final dir = Directory.systemTemp.createTempSync('mesh_p2p_tor_dart_');
      try {
        final torA = TorP2pTransport.create(
          seed: _fill32(0x21),
          stateDir: '${dir.path}/state',
          cacheDir: '${dir.path}/cache',
        );
        final torB = TorP2pTransport.create(
          seed: _fill32(0x21),
          stateDir: '${dir.path}/state2',
          cacheDir: '${dir.path}/cache2',
        );
        try {
          expect(torA.peerId.length, 32);
          expect(torA.peerId, torB.peerId);
          expect(torA.localOnionAddr, isNull);

          final gid = Uint8List.fromList([1, 2, 3, 4]);
          torA.cacheCommit(
            groupId: gid,
            epoch: 1,
            commitBytes: Uint8List.fromList([0xCA, 0xFE]),
          );
          torA.setGroupCommitPeers(groupId: gid, peerIds: [_fill32(0x33)]);

          await expectLater(
            torA.connect(
              'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.onion:9471',
            ),
            throwsA(isA<ProtocolP2pException>()),
          );
          await expectLater(
            torA.connect('example.com:9471'),
            throwsA(isA<InvalidArgumentsP2pException>()),
          );
          await expectLater(
            torA.sendFrame(
              peerId: _fill32(0x33),
              frame: Uint8List.fromList([1, 2, 3]),
            ),
            throwsA(isA<ProtocolP2pException>()),
          );

          torA.registerGeneration();
          await expectLater(
            torA.sendFrame(
              peerId: _fill32(0x33),
              frame: Uint8List(TorP2pTransport.maxFrameBytes + 1),
            ),
            throwsA(isA<TooLargeP2pException>()),
          );
          await expectLater(
            torA.sendFrame(
              peerId: Uint8List(16),
              frame: Uint8List.fromList([1]),
            ),
            throwsA(isA<InvalidArgumentsP2pException>()),
          );
          await expectLater(
            torA.fetchCommits(
              peerId: _fill32(0x33),
              groupId: gid,
              fromEpoch: -1,
            ),
            throwsA(isA<InvalidArgumentsP2pException>()),
          );
          await expectLater(
            torA.start(timeout: Duration.zero),
            throwsA(isA<InvalidArgumentsP2pException>()),
          );

          torA.shutdown();
        } finally {
          torA.dispose();
          torA.dispose();
          torB.dispose();
        }

        expect(() => torA.peerId, throwsA(isA<DisposedP2pException>()));
        expect(() => torA.localOnionAddr, throwsA(isA<DisposedP2pException>()));
        expect(() => torA.shutdown(), throwsA(isA<DisposedP2pException>()));
        expect(
          () => torA.cacheCommit(
            groupId: Uint8List.fromList([1]),
            epoch: 1,
            commitBytes: Uint8List.fromList([1]),
          ),
          throwsA(isA<DisposedP2pException>()),
        );
        expect(
          () => torA.setGroupCommitPeers(
            groupId: Uint8List.fromList([1]),
            peerIds: [_fill32(0x33)],
          ),
          throwsA(isA<DisposedP2pException>()),
        );
      } finally {
        if (dir.existsSync()) {
          dir.deleteSync(recursive: true);
        }
      }
    },
  );

  test(
    'TorP2pTransport.start failure does not leak unhandled zone errors',
    () async {
      final dir = Directory.systemTemp.createTempSync('mesh_p2p_tor_zone_');
      final unhandled = <Object>[];
      try {
        await runZonedGuarded(
          () async {
            final tor = TorP2pTransport.create(
              seed: _fill32(0x41),
              stateDir: '${dir.path}/state',
              cacheDir: '${dir.path}/cache',
            );
            try {
              final startFuture = tor.start();
              tor.shutdown();
              await expectLater(startFuture, throwsA(isA<P2pException>()));
              await Future<void>.delayed(const Duration(milliseconds: 50));
            } finally {
              tor.dispose();
            }
          },
          (error, _) {
            unhandled.add(error);
          },
        );
        expect(unhandled, isEmpty);
      } finally {
        if (dir.existsSync()) {
          dir.deleteSync(recursive: true);
        }
      }
    },
  );

  test(
    'TorP2pTransport.deriveTorSeed matches known-answer vector and validates length',
    () {
      final derived = TorP2pTransport.deriveTorSeed(_fill32(0x42));
      expect(
        derived,
        Uint8List.fromList([
          0x0a,
          0xdd,
          0x27,
          0xeb,
          0x42,
          0x67,
          0x65,
          0x3e,
          0x45,
          0x1c,
          0xb8,
          0x42,
          0xdf,
          0xca,
          0xc8,
          0x0a,
          0x2b,
          0x4e,
          0xa2,
          0xd0,
          0x8c,
          0xfe,
          0xe8,
          0x48,
          0xf9,
          0x42,
          0x2e,
          0x48,
          0x06,
          0xa4,
          0x2f,
          0xf1,
        ]),
      );

      for (final badLen in [16, 33]) {
        expect(
          () => TorP2pTransport.deriveTorSeed(Uint8List(badLen)),
          throwsA(isA<InvalidArgumentsP2pException>()),
        );
      }
    },
  );
}
