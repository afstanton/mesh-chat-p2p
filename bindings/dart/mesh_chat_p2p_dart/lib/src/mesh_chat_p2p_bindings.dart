// ignore_for_file: non_constant_identifier_names

import 'dart:convert';
import 'dart:ffi' as ffi;
import 'dart:typed_data';
import 'package:ffi/ffi.dart';

import 'exceptions.dart';

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Char>, ffi.Size)>()
external int mesh_chat_p2p_last_error(ffi.Pointer<ffi.Char> outBuf, int maxLen);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Uint8>, ffi.Size)>()
external void mesh_chat_p2p_buffer_free(ffi.Pointer<ffi.Uint8> ptr, int len);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>)>()
external int mesh_chat_p2p_init_dart_api_dl(ffi.Pointer<ffi.Void> data);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Size,
    ffi.Size,
    ffi.Pointer<ffi.Pointer<ffi.Void>>,
  )
>()
external int mesh_chat_p2p_lan_create(
  ffi.Pointer<ffi.Uint8> seedPtr,
  int seedLen,
  ffi.Pointer<ffi.Uint8> bindAddrPtr,
  int bindAddrLen,
  int maxCreditFrames,
  int maxCreditBytes,
  ffi.Pointer<ffi.Pointer<ffi.Void>> outHandle,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Pointer<ffi.Uint8>)>()
external int mesh_chat_p2p_lan_peer_id(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Uint8> outPk32,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>, ffi.Int64, ffi.Uint64)>()
external int mesh_chat_p2p_lan_register_port(
  ffi.Pointer<ffi.Void> handle,
  int dartPort,
  int generation,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Size,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
  )
>()
external int mesh_chat_p2p_lan_grant_credits(
  ffi.Pointer<ffi.Void> handle,
  int generation,
  int frames,
  int bytes,
  ffi.Pointer<ffi.Uint8> outApplied,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>)>()
external int mesh_chat_p2p_lan_start(ffi.Pointer<ffi.Void> handle);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Pointer<ffi.Pointer<ffi.Uint8>>,
    ffi.Pointer<ffi.Size>,
  )
>()
external int mesh_chat_p2p_lan_local_addr(
  ffi.Pointer<ffi.Void> handle,
  ffi.Pointer<ffi.Pointer<ffi.Uint8>> outBuf,
  ffi.Pointer<ffi.Size> outLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_p2p_lan_connect_async(
  ffi.Pointer<ffi.Void> handle,
  int reqId,
  ffi.Pointer<ffi.Uint8> addrPtr,
  int addrLen,
  ffi.Pointer<ffi.Uint8> expectedPeerPtr,
  int expectedPeerLen,
);

@ffi.Native<
  ffi.Int32 Function(
    ffi.Pointer<ffi.Void>,
    ffi.Uint64,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
    ffi.Pointer<ffi.Uint8>,
    ffi.Size,
  )
>()
external int mesh_chat_p2p_lan_send_frame_async(
  ffi.Pointer<ffi.Void> handle,
  int reqId,
  ffi.Pointer<ffi.Uint8> peerPtr,
  int peerLen,
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Void>)>()
external int mesh_chat_p2p_lan_shutdown(ffi.Pointer<ffi.Void> handle);

@ffi.Native<ffi.Void Function(ffi.Pointer<ffi.Void>)>()
external void mesh_chat_p2p_lan_free(ffi.Pointer<ffi.Void> handle);

@ffi.Native<ffi.Int32 Function(ffi.Pointer<ffi.Uint8>, ffi.Size)>()
external int mesh_chat_p2p_validate_ble_frame(
  ffi.Pointer<ffi.Uint8> framePtr,
  int frameLen,
);

abstract final class P2pBindings {
  static const int ok = 0;
  static const int errInternal = 1;
  static const int errInvalidArg = 2;
  static const int errTooLarge = 3;
  static const int errAuth = 4;
  static const int errEndpointMismatch = 5;
  static const int errPeerNotFound = 6;
  static const int errTimeout = 7;
  static const int errProtocol = 8;
  static const int errPanic = 9;
  static const int errPoisoned = 10;

  static bool _dartApiInitialized = false;

  static final ffi.NativeFinalizer lanFreePtr = ffi.NativeFinalizer(
    ffi.Native.addressOf<
      ffi.NativeFunction<ffi.Void Function(ffi.Pointer<ffi.Void>)>
    >(mesh_chat_p2p_lan_free),
  );

  static void ensureDartApiInitialized() {
    if (_dartApiInitialized) return;
    final res = mesh_chat_p2p_init_dart_api_dl(
      ffi.NativeApi.initializeApiDLData,
    );
    checkResult(res, 'Failed to initialize Dart DL API');
    _dartApiInitialized = true;
  }

  static String readLastError() {
    return using((Arena arena) {
      const cap = 1024;
      final buf = arena<ffi.Char>(cap);
      final len = mesh_chat_p2p_last_error(buf, cap);
      if (len <= 0) return 'unknown native error';
      final bytes = buf.cast<ffi.Uint8>().asTypedList(len);
      return utf8.decode(bytes, allowMalformed: true);
    });
  }

  static P2pException exceptionForCode(
    int code,
    String context,
    String detail,
  ) {
    final full = '$context: $detail';
    return switch (code) {
      errInvalidArg => InvalidArgumentsP2pException(full),
      errTooLarge => TooLargeP2pException(full),
      errAuth => AuthP2pException(full),
      errEndpointMismatch => EndpointMismatchP2pException(full),
      errPeerNotFound => PeerNotFoundP2pException(full),
      errTimeout => TimeoutP2pException(full),
      errProtocol => ProtocolP2pException(full),
      errPanic => NativePanicP2pException(full),
      errPoisoned => PoisonedP2pException(full),
      _ => GenericP2pException(full),
    };
  }

  static void checkResult(int code, String context) {
    if (code == ok) return;
    throw exceptionForCode(code, context, readLastError());
  }

  static ffi.Pointer<ffi.Uint8> copyBytesToArena(Arena arena, Uint8List bytes) {
    if (bytes.isEmpty) return ffi.nullptr;
    final ptr = arena<ffi.Uint8>(bytes.length);
    ptr.asTypedList(bytes.length).setAll(0, bytes);
    return ptr;
  }

  static Uint8List takeOwnedBytes(ffi.Pointer<ffi.Uint8> ptr, int len) {
    if (ptr == ffi.nullptr) return Uint8List(0);
    try {
      return Uint8List.fromList(ptr.asTypedList(len));
    } finally {
      mesh_chat_p2p_buffer_free(ptr, len);
    }
  }
}
