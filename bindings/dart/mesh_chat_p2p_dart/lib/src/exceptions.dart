/// Base class for all `mesh_chat_p2p_dart` exceptions.
sealed class P2pException implements Exception {
  const P2pException(this.message);
  final String message;

  @override
  String toString() => '$runtimeType: $message';
}

final class GenericP2pException extends P2pException {
  const GenericP2pException(super.message);
}

final class InvalidArgumentsP2pException extends P2pException {
  const InvalidArgumentsP2pException(super.message);
}

final class TooLargeP2pException extends P2pException {
  const TooLargeP2pException(super.message);
}

final class AuthP2pException extends P2pException {
  const AuthP2pException(super.message);
}

final class EndpointMismatchP2pException extends P2pException {
  const EndpointMismatchP2pException(super.message);
}

final class PeerNotFoundP2pException extends P2pException {
  const PeerNotFoundP2pException(super.message);
}

final class TimeoutP2pException extends P2pException {
  const TimeoutP2pException(super.message);
}

final class ProtocolP2pException extends P2pException {
  const ProtocolP2pException(super.message);
}

final class NativePanicP2pException extends P2pException {
  const NativePanicP2pException(super.message);
}

final class PoisonedP2pException extends P2pException {
  const PoisonedP2pException(super.message);
}

final class DisposedP2pException extends P2pException {
  const DisposedP2pException(super.message);
}
