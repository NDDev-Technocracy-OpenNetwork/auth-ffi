// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:typed_data';

/// What kind of caller it is.
enum PrincipalKind {
  /// A person with an account.
  interactive,

  /// A program.
  service,
}

/// Who is calling, from an accepted token.
///
/// The names follow the access token contract, `docs/access-token.md`.
final class Caller {
  Caller._(this._fields);

  /// Reads the answer of the library.
  factory Caller.fromAnswer(Uint8List answer) {
    final fields = jsonDecode(utf8.decode(answer));
    if (fields is! Map<String, Object?> || fields['schema_version'] != 3) {
      throw const FormatException('The library gave an unknown kind of answer');
    }
    return Caller._(fields);
  }

  final Map<String, Object?> _fields;

  /// Id of the key that signed the token.
  late final String keyId = _fields['kid'] as String;

  /// Who issued the token.
  late final String issuer = _fields['iss'] as String;

  /// The API that the token is for.
  late final String audience = _fields['aud'] as String;

  /// Who this is. `service:<client id>` for a service.
  late final String subject = _fields['sub'] as String;

  /// The application that asked for the token.
  late final String clientId = _fields['client_id'] as String;

  /// Id of this token.
  late final String tokenId = _fields['jti'] as String;

  /// What kind of caller it is.
  late final PrincipalKind kind = PrincipalKind.values.byName(
    _fields['principal_kind'] as String,
  );

  /// UUID of the organization.
  late final String tenantId = _fields['tenant_id'] as String;

  /// UUID of the place. Only a service may have none.
  late final String? placeId = _fields['place_id'] as String?;

  /// Id of the session. A service has none.
  late final String? sessionId = _fields['sid'] as String?;

  /// Version of the person's membership. The issuer only increases it.
  late final int? membershipVersion = _fields['membership_ver'] as int?;

  /// When the person last proved who they are.
  late final DateTime? authenticatedAt = switch (_fields['auth_time']) {
    final int seconds => _time(seconds),
    _ => null,
  };

  /// When the token was issued.
  late final DateTime issuedAt = _time(_fields['iat'] as int);

  /// From when the token is valid.
  late final DateTime notBefore = _time(_fields['nbf'] as int);

  /// Until when the token is valid.
  late final DateTime expiresAt = _time(_fields['exp'] as int);

  /// Scopes of the token.
  late final List<String> scopes = _strings('scopes');

  /// How the person signed in, such as `pwd` and `totp`.
  late final List<String> authenticationMethods = _strings('amr');

  /// DPoP key thumbprint from `cnf.jkt` (RFC 9449), if present.
  late final String? cnfJkt = _fields['cnf_jkt'] as String?;

  List<String> _strings(String name) =>
      List.unmodifiable((_fields[name] as List<Object?>).cast<String>());

  // The contract allows seconds up to 2^53 - 1. DateTime ends much earlier.
  static DateTime _time(int seconds) => DateTime.fromMillisecondsSinceEpoch(
    seconds.clamp(0, 8640000000000) * 1000,
    isUtc: true,
  );
}
