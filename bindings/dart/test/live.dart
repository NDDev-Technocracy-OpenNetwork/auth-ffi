// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';

import 'package:oxi_auth_verify/oxi_auth_verify.dart';
import 'package:oxi_auth_verify/src/library.dart';
import 'package:oxi_auth_verify/src/verifier.dart' show handleOf;

/// Path of the C library under test.
final String libraryPath = _setting(
  'OXI_AUTH_VERIFY_LIB',
  fallback: 'NDDEV_AUTH_LIBRARY',
);

/// Lines of `policies.tsv` and `tokens.tsv`, see `auth-vectors --live`.
final List<List<String>> policies = readLines('policies.tsv');
final List<List<String>> tokens = readLines('tokens.tsv');

String _setting(String name, {String? fallback}) =>
    Platform.environment[name] ??
    (fallback != null ? Platform.environment[fallback] : null) ??
    (throw StateError('$name is not set, see bindings/dart/Makefile'));

List<List<String>> readLines(String name) => [
  for (final line in File(
    '${_setting('OXI_AUTH_LIVE', fallback: 'NDDEV_AUTH_LIVE')}/$name',
  ).readAsLinesSync())
    line.split('\t'),
];

String unhex(String text) => utf8.decode([
  for (var i = 0; i < text.length; i += 2)
    int.parse(text.substring(i, i + 2), radix: 16),
]);

/// The policy with this name.
String policy(String name) => policies.firstWhere((line) => line[0] == name)[2];

/// The token with this name.
String token(String name) =>
    unhex(tokens.firstWhere((line) => line[0] == name)[3]);

/// Checks one line of `tokens.tsv` and describes what differs from it.
String? difference(Map<String, AuthVerifier> verifiers, List<String> line) {
  final [name, policy, outcome, hex, answer] = line;
  final verifier = verifiers[policy]!;
  final token = unhex(hex);

  // The bytes of the library.
  final raw = AuthLibrary.load(libraryPath).verify(handleOf(verifier), token);
  final rawAnswer = utf8.decode(raw.answer);
  final rawOutcome = raw.status == Status.ok ? 'accepted' : raw.reason;
  if (rawOutcome != outcome || rawAnswer != answer) {
    return '$name: got $rawOutcome $rawAnswer, expected $outcome $answer';
  }

  // What the package makes of them.
  try {
    final caller = verifier.verify(token);
    if (outcome != 'accepted') return '$name: accepted';
    final expected = jsonDecode(answer) as Map<String, Object?>;
    final got = fieldsOf(caller);
    for (final field in {...expected.keys, ...got.keys}) {
      if (jsonEncode(got[field]) != jsonEncode(expected[field])) {
        return '$name: $field is ${got[field]}, not ${expected[field]}';
      }
    }
  } on TokenRefused catch (refused) {
    if (refused.reason != outcome) return '$name: refused, ${refused.reason}';
  }
  return null;
}

/// The caller in the form of the answer. The two fixed fields are added.
Map<String, Object?> fieldsOf(Caller caller) {
  int? seconds(DateTime? time) =>
      time == null ? null : time.millisecondsSinceEpoch ~/ 1000;
  return {
    'schema_version': 3,
    'token_use': 'access',
    'kid': caller.keyId,
    'iss': caller.issuer,
    'aud': caller.audience,
    'sub': caller.subject,
    'client_id': caller.clientId,
    'jti': caller.tokenId,
    'principal_kind': caller.kind.name,
    'tenant_id': caller.tenantId,
    'place_id': caller.placeId,
    'sid': caller.sessionId,
    'membership_ver': caller.membershipVersion,
    'auth_time': seconds(caller.authenticatedAt),
    'iat': seconds(caller.issuedAt),
    'nbf': seconds(caller.notBefore),
    'exp': seconds(caller.expiresAt),
    'scopes': caller.scopes,
    'amr': caller.authenticationMethods,
    if (caller.cnfJkt != null) 'cnf_jkt': caller.cnfJkt,
  };
}

/// Opens every good policy that a token needs.
Map<String, AuthVerifier> openVerifiers() {
  final needed = {for (final line in tokens) line[1]};
  return {
    for (final [name, _, policy] in policies)
      if (needed.contains(name))
        name: AuthVerifier.open(policy, libraryPath: libraryPath),
  };
}
