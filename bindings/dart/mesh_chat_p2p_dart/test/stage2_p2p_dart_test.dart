import 'dart:async';
import 'dart:typed_data';

import 'package:mesh_chat_p2p_dart/mesh_chat_p2p_dart.dart';
import 'package:test/test.dart';

Uint8List _fill32(int byte) => Uint8List(32)..fillRange(0, 32, byte);

void main() {
  group('mesh_chat_p2p_dart 0.2.0 Stage 2 APIs', () {
    test(
      'P2pCarrierCache enqueues, dedups, purges, expires, and retains newest commits',
      () {
        final cache = P2pCarrierCache.create(
          maxTotalBytes: 2048,
          maxPerPeerBytes: 500,
          ttlSecs: 100,
          maxCommitsPerGroup: 2,
        );
        try {
          final gid = Uint8List.fromList('grp-dart'.codeUnits);
          final peerA = _fill32(0x11);
          final did1 = _fill32(0xA1);
          final did2 = _fill32(0xA2);

          expect(
            cache.enqueueForPeer(
              groupId: gid,
              targetPeer: peerA,
              deliveryId: did1,
              frame: Uint8List.fromList([1, 2, 3, 4]),
              now: 1000,
            ),
            isTrue,
          );
          expect(
            cache.enqueueForPeer(
              groupId: gid,
              targetPeer: peerA,
              deliveryId: did1,
              frame: Uint8List.fromList([1, 2, 3, 4]),
              now: 1000,
            ),
            isFalse,
          );
          expect(cache.pendingFrameCount, 1);
          expect(cache.totalBytes, greaterThan(4));

          final peeked = cache.peekForPeer(targetPeer: peerA, now: 1000);
          expect(peeked.length, 1);
          expect(peeked.single.deliveryId, did1);
          expect(peeked.single.frame, Uint8List.fromList([1, 2, 3, 4]));

          expect(
            cache.confirmDelivered(targetPeer: peerA, deliveryId: did1),
            isTrue,
          );
          expect(cache.pendingFrameCount, 0);

          expect(
            cache.enqueueForPeer(
              groupId: gid,
              targetPeer: peerA,
              deliveryId: did2,
              frame: Uint8List.fromList([9, 8, 7]),
              now: 1005,
            ),
            isTrue,
          );
          expect(cache.purgePeerInGroup(groupId: gid, peer: peerA), 1);
          expect(cache.pendingFrameCount, 0);

          // Commit window retains newest 2 epochs ([2, 3]) when epoch 1 arrives late.
          cache.cacheCommit(
            groupId: gid,
            epoch: 2,
            commitBytes: Uint8List.fromList([2, 2]),
            now: 1000,
          );
          cache.cacheCommit(
            groupId: gid,
            epoch: 3,
            commitBytes: Uint8List.fromList([3, 3]),
            now: 1001,
          );
          cache.cacheCommit(
            groupId: gid,
            epoch: 1,
            commitBytes: Uint8List.fromList([1, 1]),
            now: 1002,
          );
          final commits = cache.commitsFromEpoch(
            groupId: gid,
            fromEpoch: 0,
            now: 1005,
          );
          expect(commits.map((c) => c.epoch).toList(), [2, 3]);

          // TTL pruning removes expired commits.
          expect(cache.pruneExpired(now: 1200), 2);
          expect(cache.totalBytes, 0);
        } finally {
          cache.dispose();
        }
      },
    );

    test(
      'P2pCarrierCache validates config and payload bounds before allocation',
      () {
        expect(
          () =>
              P2pCarrierCache.create(maxTotalBytes: 100, maxPerPeerBytes: 200),
          throwsA(isA<InvalidArgumentsP2pException>()),
        );
        expect(
          () => P2pCarrierCache.create(maxCommitsPerGroup: 257),
          throwsA(isA<TooLargeP2pException>()),
        );

        final cache = P2pCarrierCache.create();
        final gid = Uint8List.fromList('bounds-grp'.codeUnits);
        try {
          expect(
            () => cache.enqueueForPeer(
              groupId: gid,
              targetPeer: _fill32(0x11),
              deliveryId: _fill32(0x22),
              frame: Uint8List(0),
            ),
            throwsA(isA<InvalidArgumentsP2pException>()),
          );
          expect(
            () => cache.enqueueForPeer(
              groupId: gid,
              targetPeer: _fill32(0x11),
              deliveryId: _fill32(0x22),
              frame: Uint8List(1024 * 1024 + 1),
            ),
            throwsA(isA<TooLargeP2pException>()),
          );
          expect(
            () => cache.cacheCommit(
              groupId: gid,
              epoch: 1,
              commitBytes: Uint8List(1024 * 1024 + 1),
            ),
            throwsA(isA<TooLargeP2pException>()),
          );
        } finally {
          cache.dispose();
        }
      },
    );

    test('LanP2pTransport cacheCommit and fetchCommits round-trip', () async {
      final lanA = LanP2pTransport.create(
        seed: _fill32(0x21),
        bindAddr: '127.0.0.1:0',
      );
      final lanB = LanP2pTransport.create(
        seed: _fill32(0x22),
        bindAddr: '127.0.0.1:0',
      );
      try {
        lanA.start();
        lanB.start();
        final gid = Uint8List.fromList('lan-commit-grp'.codeUnits);
        lanA.cacheCommit(
          groupId: gid,
          epoch: 4,
          commitBytes: Uint8List.fromList('commit-epoch-4'.codeUnits),
        );
        lanA.cacheCommit(
          groupId: gid,
          epoch: 5,
          commitBytes: Uint8List.fromList('commit-epoch-5'.codeUnits),
        );

        await lanB.connect(lanA.localAddr, expectedPeerId: lanA.peerId);
        await expectLater(
          lanB.fetchCommits(peerId: lanA.peerId, groupId: gid, fromEpoch: 4),
          throwsA(isA<ProtocolP2pException>()),
        );

        lanA.setGroupCommitPeers(groupId: gid, peerIds: [lanB.peerId]);
        final commits = await lanB.fetchCommits(
          peerId: lanA.peerId,
          groupId: gid,
          fromEpoch: 4,
        );
        expect(commits.length, 2);
        expect(commits[0].epoch, 4);
        expect(commits[1].epoch, 5);
        expect(
          commits[1].commitBytes,
          Uint8List.fromList('commit-epoch-5'.codeUnits),
        );

        lanA.setGroupCommitPeers(groupId: gid, peerIds: const []);
        await expectLater(
          lanB.fetchCommits(peerId: lanA.peerId, groupId: gid, fromEpoch: 4),
          throwsA(isA<ProtocolP2pException>()),
        );
      } finally {
        lanB.dispose();
        lanA.dispose();
      }
    });

    test(
      'IrohP2pTransport connects, exchanges frames, fetches commits, and rejects mismatch',
      () async {
        final irohA = IrohP2pTransport.create(
          seed: _fill32(0x31),
          relayMode: IrohRelayMode.disabled,
          enableDiscovery: false,
        );
        final irohB = IrohP2pTransport.create(
          seed: _fill32(0x32),
          relayMode: IrohRelayMode.disabled,
          enableDiscovery: false,
        );

        try {
          final startFuture = irohA.start();
          irohA.registerGeneration();
          await startFuture;
          await irohB.start();

          expect(irohA.endpointIdHex, isNotEmpty);
          final addrA = irohA.endpointAddrJson;
          expect(addrA, isNotEmpty);

          final gid = Uint8List.fromList('iroh-dart-grp'.codeUnits);
          irohA.cacheCommit(
            groupId: gid,
            epoch: 7,
            commitBytes: Uint8List.fromList('iroh-commit-7'.codeUnits),
          );

          // Endpoint substitution must fail with EndpointMismatchP2pException.
          await expectLater(
            irohB.connectPeer(
              endpointAddrJson: addrA,
              expectedPeerId: _fill32(0xFF),
            ),
            throwsA(isA<EndpointMismatchP2pException>()),
          );

          final frameCompleter = Completer<FrameReceivedEvent>();
          final sub = irohA.events.listen((evt) {
            if (evt is FrameReceivedEvent && !frameCompleter.isCompleted) {
              frameCompleter.complete(evt);
            }
          });

          final connected = await irohB.connectPeer(
            endpointAddrJson: addrA,
            expectedPeerId: irohA.peerId,
          );
          expect(connected, irohA.peerId);

          final payload = Uint8List.fromList('hello from dart iroh'.codeUnits);
          await irohB.sendFrame(peerId: irohA.peerId, frame: payload);

          final received = await frameCompleter.future.timeout(
            const Duration(seconds: 5),
          );
          expect(received.kind, P2pTransportKind.iroh);
          expect(received.from, irohB.peerId);
          expect(received.frame, payload);
          expect(
            irohA.grantCredits(
              generation: received.generation,
              frames: 1,
              bytes: received.frame.length,
            ),
            isTrue,
          );

          await expectLater(
            irohB.fetchCommits(
              peerId: irohA.peerId,
              groupId: gid,
              fromEpoch: 7,
            ),
            throwsA(isA<ProtocolP2pException>()),
          );

          irohA.setGroupCommitPeers(groupId: gid, peerIds: [irohB.peerId]);
          final commits = await irohB.fetchCommits(
            peerId: irohA.peerId,
            groupId: gid,
            fromEpoch: 7,
          );
          expect(commits.length, 1);
          expect(commits.single.epoch, 7);
          expect(
            commits.single.commitBytes,
            Uint8List.fromList('iroh-commit-7'.codeUnits),
          );

          irohA.setGroupCommitPeers(groupId: gid, peerIds: const []);
          await expectLater(
            irohB.fetchCommits(
              peerId: irohA.peerId,
              groupId: gid,
              fromEpoch: 7,
            ),
            throwsA(isA<ProtocolP2pException>()),
          );

          await sub.cancel();
        } finally {
          irohB.dispose();
          irohA.dispose();
        }
      },
    );
  });
}
