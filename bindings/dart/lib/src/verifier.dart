// SPDX-License-Identifier: Apache-2.0

import 'dart:ffi';

import 'caller.dart';
import 'library.dart';

/// The token is not valid.
///
/// Tell its sender only that, for example with HTTP 401. [reason] is for your
/// log. **Never show it to the sender**: it helps someone who is trying to
/// build a token. That is why [toString] does not contain it.
final class TokenRefused implements Exception {
  /// Creates the exception.
  const TokenRefused(this.reason);

  /// Name of the reason in the access token contract, such as `expired`.
  final String reason;

  @override
  String toString() => 'TokenRefused: the token is not valid';
}

/// There are no keys yet, or they are too old (`keys_unavailable` in the
/// contract).
///
/// This says nothing about the token. Answer its sender with HTTP 503, not
/// with 401. The library keeps trying to download the keys.
final class KeysUnavailable implements Exception {
  /// Creates the exception.
  const KeysUnavailable();

  @override
  String toString() => 'KeysUnavailable: there are no current keys';
}

/// The library could not do what it was asked for.
final class VerifierException implements Exception {
  /// Creates the exception.
  const VerifierException(this.status, this.message);

  /// Status code of the C library.
  final int status;

  /// What went wrong.
  final String message;

  @override
  String toString() => 'VerifierException: $message (status $status)';
}

/// Checks access tokens with one policy.
///
/// Open it once and keep it. All calls return at once and never wait for the
/// network: the library downloads keys on its own thread.
///
/// Call [close] when you do not need it any more. If you forget it, the
/// verifier is closed when it is garbage collected or its isolate ends.
///
/// A verifier belongs to its isolate and cannot be sent to another one. Every
/// isolate opens its own.
final class AuthVerifier implements Finalizable {
  AuthVerifier._(this._library, this._handle);

  /// Opens a verifier from a policy in JSON. The README describes the settings.
  ///
  /// [libraryPath] is the path of the C library. Without it, the package checks
  /// `OXI_AUTH_VERIFY_LIB` (falling back to `NDDEV_AUTH_VERIFY_LIB`), then
  /// looks next to the running binary or script (`<dir>/<lib>`,
  /// `<dir>/lib/<lib>`, `<dir>/../lib/<lib>`), and finally asks the system
  /// loader for `liboxi_auth_verify.so.1`, `liboxi_auth_verify.1.dylib` or
  /// `oxi_auth_verify.dll` (with fallback to `libnddev_auth_verify.*`).
  ///
  /// Throws an [ArgumentError] if the policy is refused.
  factory AuthVerifier.open(String policy, {String? libraryPath}) {
    final library = AuthLibrary.load(
      AuthLibrary.resolvePath(libraryPath: libraryPath),
    );
    final (:status, :handle) = library.open(policy);
    if (status == Status.invalidArgument) {
      throw ArgumentError(
        'The policy was refused. Check for unknown, missing and null settings',
        'policy',
      );
    }
    if (status != Status.ok) {
      throw VerifierException(status, 'The verifier could not be opened');
    }
    final verifier = AuthVerifier._(library, handle);
    library.finalizer.attach(
      verifier,
      Pointer.fromAddress(handle),
      detach: verifier,
    );
    return verifier;
  }

  final AuthLibrary _library;
  final int _handle;
  bool _isOpen = true;

  /// Whether [close] was not called yet.
  bool get isOpen => _isOpen;

  /// Checks a token and returns who is calling.
  ///
  /// Throws [TokenRefused] if the token is not valid, and [KeysUnavailable] if
  /// nothing can be said about it now.
  Caller verify(String token) {
    final result = _library.verify(_open, token);
    return switch (result.status) {
      Status.ok => Caller.fromAnswer(result.answer),
      Status.invalidToken => throw TokenRefused(result.reason ?? 'unknown'),
      Status.keysetUnavailable => throw const KeysUnavailable(),
      final status => throw VerifierException(
        status,
        'The token could not be checked',
      ),
    };
  }

  /// Asks for new keys in the background. Returns at once.
  void refresh() {
    final status = _library.refresh(_open);
    if (status != Status.ok) {
      throw VerifierException(status, 'The keys could not be refreshed');
    }
  }

  /// Closes the verifier. Closing it again does nothing.
  void close() {
    if (_isOpen) {
      _isOpen = false;
      _library.finalizer.detach(this);
      _library.close(_handle);
    }
  }

  int get _open =>
      _isOpen ? _handle : throw StateError('The verifier is closed');
}

/// The number of the verifier in the C library. For the tests of this package.
int handleOf(AuthVerifier verifier) => verifier._handle;
