// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:nddev_auth/nddev_auth.dart';
import 'package:nddev_auth/src/library.dart';
import 'package:nddev_auth/src/verifier.dart' show handleOf;
import 'package:test/test.dart';

import 'live.dart';

AuthVerifier openDefault() =>
    AuthVerifier.open(policy('default'), libraryPath: libraryPath);

/// Asks the library itself, without the object that owned the handle.
bool isClosed(int handle) {
  final result = AuthLibrary.load(libraryPath).verify(handle, 'a.b.c');
  return result.status == Status.invalidHandle;
}

/// In its own function, so that no variable keeps the verifier alive.
@pragma('vm:never-inline')
int openAndForget() => handleOf(openDefault());

/// Runs in an isolate of its own. A closure in the test below would take the
/// verifier of the test with it, and that is not allowed.
int checkWholeSet() {
  final verifiers = openVerifiers();
  var checked = 0;
  for (var round = 0; round < 3; round++) {
    for (final line in tokens) {
      final wrong = difference(verifiers, line);
      if (wrong != null) throw StateError(wrong);
      checked++;
    }
  }
  for (final verifier in verifiers.values) {
    verifier.close();
  }
  return checked;
}

void main() {
  test('a refusal does not show its reason by accident', () {
    final verifier = openDefault();
    addTearDown(verifier.close);
    try {
      verifier.verify(token('expired'));
      fail('accepted');
    } on TokenRefused catch (refused) {
      expect(refused.reason, 'expired');
      expect('$refused', isNot(contains('expired')));
    }
  });

  test('missing keys are a separate error, not a refusal', () {
    final settings = jsonDecode(policy('default')) as Map<String, Object?>
      ..remove('static_jwks')
      ..['jwks_uri'] = 'https://127.0.0.1:1/keys.json';
    final verifier = AuthVerifier.open(
      jsonEncode(settings),
      libraryPath: libraryPath,
    );
    addTearDown(verifier.close);
    expect(
      () => verifier.verify(token('person')),
      throwsA(isA<KeysUnavailable>()),
    );
    verifier.refresh();
  });

  test('odd tokens are refused, not an error', () {
    final verifier = openDefault();
    addTearDown(verifier.close);
    for (final (token, reason) in [
      ('', 'token_size'),
      ('a' * 8193, 'token_size'),
      ('a' * 1000000, 'token_size'),
      ('\u0000', 'token_format'),
      ('\ud800.\ud800.\ud800', 'token_encoding'),
      ('ключ.ключ.ключ', 'token_encoding'),
    ]) {
      expect(
        () => verifier.verify(token),
        throwsA(isA<TokenRefused>().having((e) => e.reason, 'reason', reason)),
      );
    }
  });

  test('a closed verifier cannot be used', () {
    final verifier = openDefault();
    expect(verifier.isOpen, isTrue);
    verifier
      ..refresh()
      ..close()
      ..close();
    expect(verifier.isOpen, isFalse);
    expect(isClosed(handleOf(verifier)), isTrue);
    expect(() => verifier.verify('a.b.c'), throwsStateError);
    expect(verifier.refresh, throwsStateError);
  });

  test('a library that does not exist is an error', () {
    expect(
      () => AuthVerifier.open(policy('default'), libraryPath: 'missing.so'),
      throwsArgumentError,
    );
  });

  test('a forgotten verifier is closed by the garbage collector', () async {
    final kept = openDefault();
    addTearDown(kept.close);
    final forgotten = openAndForget();
    expect(isClosed(forgotten), isFalse);
    final end = DateTime.now().add(const Duration(seconds: 20));
    var garbage = 0;
    while (!isClosed(forgotten) && DateTime.now().isBefore(end)) {
      garbage += List.filled(1 << 20, 0).length;
      await Future<void>.delayed(Duration.zero);
    }
    expect(garbage, greaterThan(0));
    expect(isClosed(forgotten), isTrue);
    expect(kept.verify(token('person')).kind, PrincipalKind.interactive);
  });

  test('a forgotten verifier is closed when its isolate ends', () async {
    final handle = await Isolate.run(openAndForget);
    final end = DateTime.now().add(const Duration(seconds: 10));
    while (!isClosed(handle) && DateTime.now().isBefore(end)) {
      await Future<void>.delayed(const Duration(milliseconds: 10));
    }
    expect(isClosed(handle), isTrue);
  });

  test('several isolates check the whole set at the same time', () async {
    final kept = openDefault();
    addTearDown(kept.close);
    final counts = await Future.wait([
      for (var n = 0; n < 8; n++) Isolate.run(checkWholeSet),
    ]);
    expect(counts, everyElement(3 * tokens.length));
    // Closing them did not touch the verifier of this isolate.
    expect(kept.verify(token('service')).kind, PrincipalKind.service);
  });

  test('a verifier cannot be sent to another isolate', () async {
    final verifier = openDefault();
    addTearDown(verifier.close);
    final port = ReceivePort();
    addTearDown(port.close);
    expect(() => port.sendPort.send(verifier), throwsArgumentError);
  });

  test('the platform is one of the release', () {
    expect(AuthLibrary.defaultPath, contains('nddev_auth_verify'));
    expect(Platform.operatingSystem, isIn(['linux', 'macos', 'windows']));
  });
}
