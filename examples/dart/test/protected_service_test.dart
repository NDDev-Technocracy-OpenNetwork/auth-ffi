// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:oxi_auth_verify_example/protected_service.dart';
import 'package:test/test.dart';

const _issuer = 'https://issuer.example.test';
const _audience = 'https://api.example.test';
const _tenantId = '0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01';
const _placeId = '3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01';
const _personSub = '6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01';

String _b64UrlNoPad(List<int> bytes) =>
    base64Url.encode(bytes).replaceAll('=', '');

void _runOpenSsl(List<String> args) {
  final res = Process.runSync('openssl', args);
  if (res.exitCode != 0) {
    fail('openssl ${args.join(' ')} failed (${res.exitCode}): ${res.stderr}');
  }
}

final class _Ed25519Key {
  _Ed25519Key._({
    required this.kid,
    required this.privateKeyPath,
    required this.publicKeyX,
    required Directory scratchDir,
  }) : _scratchDir = scratchDir;

  factory _Ed25519Key.generate(Directory dir, String kid) {
    final sep = Platform.pathSeparator;
    final pemPath = '${dir.path}$sep$kid.pem';
    final pubDerPath = '${dir.path}$sep$kid.pub.der';
    _runOpenSsl(['genpkey', '-algorithm', 'ED25519', '-out', pemPath]);
    _runOpenSsl([
      'pkey',
      '-in',
      pemPath,
      '-pubout',
      '-outform',
      'DER',
      '-out',
      pubDerPath,
    ]);
    final der = File(pubDerPath).readAsBytesSync();
    // RFC 8410 Ed25519 SubjectPublicKeyInfo is a 12-byte header + 32-byte key.
    if (der.length != 44) {
      fail('Unexpected Ed25519 SPKI DER length: ${der.length}');
    }
    return _Ed25519Key._(
      kid: kid,
      privateKeyPath: pemPath,
      publicKeyX: _b64UrlNoPad(der.sublist(12)),
      scratchDir: dir,
    );
  }

  final String kid;
  final String privateKeyPath;
  final String publicKeyX;
  final Directory _scratchDir;
  int _signCounter = 0;

  Map<String, Object?> toJwk() => {
    'kty': 'OKP',
    'crv': 'Ed25519',
    'kid': kid,
    'use': 'sig',
    'alg': 'EdDSA',
    'key_ops': ['verify'],
    'x': publicKeyX,
  };

  String signJwt(Map<String, Object?> payload) {
    final header = {'alg': 'EdDSA', 'typ': 'at+jwt', 'kid': kid};
    final input =
        '${_b64UrlNoPad(utf8.encode(jsonEncode(header)))}.'
        '${_b64UrlNoPad(utf8.encode(jsonEncode(payload)))}';
    final sep = Platform.pathSeparator;
    final id = _signCounter++;
    final msgFile = File('${_scratchDir.path}${sep}msg_${kid}_$id.bin')
      ..writeAsBytesSync(utf8.encode(input));
    final sigFile = File('${_scratchDir.path}${sep}sig_${kid}_$id.bin');
    _runOpenSsl([
      'pkeyutl',
      '-sign',
      '-inkey',
      privateKeyPath,
      '-rawin',
      '-in',
      msgFile.path,
      '-out',
      sigFile.path,
    ]);
    final sig = sigFile.readAsBytesSync();
    if (sig.length != 64) {
      fail('Unexpected Ed25519 signature length: ${sig.length}');
    }
    return '$input.${_b64UrlNoPad(sig)}';
  }
}

final class _MockAuthStand {
  _MockAuthStand._({
    required this.tempDir,
    required this.caCertPath,
    required this.server,
    required this.key1,
    required this.key2,
    required this.strangerKey,
  }) : _activeKeys = [key1];

  final Directory tempDir;
  final String caCertPath;
  final HttpServer server;
  final _Ed25519Key key1;
  final _Ed25519Key key2;
  final _Ed25519Key strangerKey;

  int _generation = 1;
  List<_Ed25519Key> _activeKeys;
  final Set<String> activeSessions = {'session-1', 'session-2'};
  int jwksHits = 0;
  int meHits = 0;

  String get jwksUrl =>
      'https://127.0.0.1:${server.port}/v1/auth/.well-known/jwks.json';
  String get meUrl => 'https://127.0.0.1:${server.port}/v1/auth/me';

  void rotateToKey2() {
    _generation += 1;
    _activeKeys = [key1, key2];
  }

  void revokeSession(String sid) {
    activeSessions.remove(sid);
  }

  static Future<_MockAuthStand> start() async {
    final tempDir = Directory.systemTemp.createTempSync('oxi_auth_ex_');
    final sep = Platform.pathSeparator;
    final caKey = '${tempDir.path}${sep}ca.key';
    final caCert = '${tempDir.path}${sep}ca.pem';
    final leafKey = '${tempDir.path}${sep}leaf.key';
    final leafCsr = '${tempDir.path}${sep}leaf.csr';
    final leafExt = '${tempDir.path}${sep}leaf.ext';
    final leafCert = '${tempDir.path}${sep}leaf.pem';

    _runOpenSsl([
      'req',
      '-x509',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-keyout',
      caKey,
      '-out',
      caCert,
      '-days',
      '1',
      '-subj',
      '/CN=oxi-auth-verify-example-ca',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
      '-addext',
      'keyUsage=critical,keyCertSign,cRLSign',
    ]);
    _runOpenSsl([
      'req',
      '-newkey',
      'ec',
      '-pkeyopt',
      'ec_paramgen_curve:prime256v1',
      '-nodes',
      '-keyout',
      leafKey,
      '-out',
      leafCsr,
      '-subj',
      '/CN=127.0.0.1',
    ]);
    File(leafExt).writeAsStringSync(
      'basicConstraints=critical,CA:FALSE\n'
      'keyUsage=critical,digitalSignature\n'
      'extendedKeyUsage=serverAuth\n'
      'subjectAltName=IP:127.0.0.1,DNS:localhost\n',
    );
    _runOpenSsl([
      'x509',
      '-req',
      '-in',
      leafCsr,
      '-CA',
      caCert,
      '-CAkey',
      caKey,
      '-CAcreateserial',
      '-out',
      leafCert,
      '-days',
      '1',
      '-extfile',
      leafExt,
    ]);

    final key1 = _Ed25519Key.generate(tempDir, 'access-1');
    final key2 = _Ed25519Key.generate(tempDir, 'access-2');
    final stranger = _Ed25519Key.generate(tempDir, 'stranger-1');

    final serverContext = SecurityContext()
      ..useCertificateChain(leafCert)
      ..usePrivateKey(leafKey);
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      serverContext,
    );

    final stand = _MockAuthStand._(
      tempDir: tempDir,
      caCertPath: caCert,
      server: server,
      key1: key1,
      key2: key2,
      strangerKey: stranger,
    );

    server.listen((request) {
      unawaited(stand._handle(request));
    });
    return stand;
  }

  Future<void> _handle(HttpRequest request) async {
    final path = request.uri.path;
    if (request.method == 'GET' && path == '/v1/auth/.well-known/jwks.json') {
      jwksHits += 1;
      final etag = '"gen-$_generation"';
      if (request.headers.value(HttpHeaders.ifNoneMatchHeader) == etag) {
        request.response
          ..statusCode = HttpStatus.notModified
          ..headers.set(HttpHeaders.etagHeader, etag)
          ..headers.set(HttpHeaders.cacheControlHeader, 'max-age=60');
        await request.response.close();
        return;
      }
      final body = jsonEncode({
        'generation': _generation,
        'keys': [for (final k in _activeKeys) k.toJwk()],
      });
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.json
        ..headers.set(HttpHeaders.etagHeader, etag)
        ..headers.set(HttpHeaders.cacheControlHeader, 'max-age=60')
        ..write(body);
      await request.response.close();
      return;
    }

    if (request.method == 'GET' && path == '/v1/auth/me') {
      meHits += 1;
      final token = extractBearerToken(request.headers);
      final sid = token == null ? null : _extractUnverifiedSid(token);
      if (sid != null && activeSessions.contains(sid)) {
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType.json
          ..write(jsonEncode({'sid': sid, 'active': true}));
      } else {
        request.response
          ..statusCode = HttpStatus.unauthorized
          ..headers.contentType = ContentType.json
          ..write(jsonEncode({'error': 'session_revoked'}));
      }
      await request.response.close();
      return;
    }

    request.response.statusCode = HttpStatus.notFound;
    await request.response.close();
  }

  static String? _extractUnverifiedSid(String jwt) {
    final parts = jwt.split('.');
    if (parts.length != 3) return null;
    try {
      final decoded = utf8.decode(
        base64Url.decode(base64Url.normalize(parts[1])),
      );
      final map = jsonDecode(decoded);
      if (map is Map<String, Object?> && map['sid'] is String) {
        return map['sid'] as String;
      }
    } on FormatException {
      return null;
    }
    return null;
  }

  String mintInteractiveToken(
    _Ed25519Key key, {
    String sid = 'session-1',
    String issuer = _issuer,
    String audience = _audience,
    int expOffsetSecs = 600,
  }) {
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    final exp = now + expOffsetSecs;
    final iat = expOffsetSecs < 0 ? exp - 60 : now - 10;
    return key.signJwt({
      'iss': issuer,
      'aud': audience,
      'sub': _personSub,
      'client_id': 'web',
      'jti': '01a29c49-73a1-711e-b277-d8afbb4b2522',
      'token_use': 'access',
      'principal_kind': 'interactive',
      'tenant_id': _tenantId,
      'place_id': _placeId,
      'sid': sid,
      'membership_ver': 7,
      'auth_time': iat - 100,
      'iat': iat,
      'nbf': iat,
      'exp': exp,
      'scopes': ['profile'],
      'amr': ['pwd'],
    });
  }

  String mintServiceToken(_Ed25519Key key) {
    final now = DateTime.now().toUtc().millisecondsSinceEpoch ~/ 1000;
    return key.signJwt({
      'iss': _issuer,
      'aud': _audience,
      'sub': 'service:worker',
      'client_id': 'worker',
      'jti': '01a29c49-73a1-711e-b277-d8afbb4b2523',
      'token_use': 'access',
      'principal_kind': 'service',
      'tenant_id': _tenantId,
      'iat': now - 10,
      'nbf': now - 10,
      'exp': now + 600,
      'scopes': ['metrics:read'],
    });
  }

  Future<void> close() async {
    await server.close(force: true);
    tempDir.deleteSync(recursive: true);
  }
}

Future<int> _pickUnusedPort() async {
  final socket = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
  final port = socket.port;
  await socket.close();
  return port;
}

Future<({int status, String body, String? contentType})> _get(
  HttpClient client,
  String url, {
  String? authorization,
}) async {
  final request = await client.getUrl(Uri.parse(url));
  if (authorization != null) {
    request.headers.set(HttpHeaders.authorizationHeader, authorization);
  }
  final response = await request.close();
  final body = await utf8.decodeStream(response);
  return (
    status: response.statusCode,
    body: body,
    contentType: response.headers.contentType?.mimeType,
  );
}

void main() {
  test('validates required environment variables', () {
    expect(() => ServiceConfig.fromEnvironment(const {}), throwsArgumentError);
    expect(
      () => ServiceConfig.fromEnvironment({
        'PORT': '8080',
        'AUTH_ISSUER': _issuer,
        'AUTH_AUDIENCE': _audience,
        'AUTH_JWKS_URL': 'http://insecure.example/jwks.json',
      }),
      throwsArgumentError,
    );
    final config = ServiceConfig.fromEnvironment({
      'PORT': '9090',
      'AUTH_ISSUER': _issuer,
      'AUTH_AUDIENCE': _audience,
      'AUTH_JWKS_URL': 'https://issuer.example.test/jwks.json',
      'AUTH_CA_CERT': '',
      'AUTH_ME_URL': '',
    });
    expect(config.port, 9090);
    expect(config.caCertPath, isNull);
    expect(config.meUrl, isNull);
  });

  test(
    'protected_service.dart handles valid, invalid, revoked, and rotated keys',
    () async {
      final stand = await _MockAuthStand.start();
      addTearDown(stand.close);

      final port = await _pickUnusedPort();
      final sep = Platform.pathSeparator;
      final packageConfig = File(
        '.dart_tool${sep}package_config.json',
      ).absolute.path;
      final entrypoint = File('bin${sep}protected_service.dart').absolute.path;

      final env = Map<String, String>.of(Platform.environment)
        ..['PORT'] = '$port'
        ..['AUTH_ISSUER'] = _issuer
        ..['AUTH_AUDIENCE'] = _audience
        ..['AUTH_JWKS_URL'] = stand.jwksUrl
        ..['AUTH_CA_CERT'] = stand.caCertPath
        ..['AUTH_ME_URL'] = stand.meUrl;

      final process = await Process.start(
        Platform.resolvedExecutable,
        ['--packages=$packageConfig', entrypoint],
        environment: env,
        includeParentEnvironment: false,
      );
      final stderrLog = StringBuffer();
      final stderrSub = process.stderr
          .transform(utf8.decoder)
          .listen(stderrLog.write);
      addTearDown(() async {
        process.kill(ProcessSignal.sigterm);
        await process.exitCode.timeout(
          const Duration(seconds: 5),
          onTimeout: () {
            process.kill(ProcessSignal.sigkill);
            return process.exitCode;
          },
        );
        await stderrSub.cancel();
      });

      final client = HttpClient()..findProxy = (_) => 'DIRECT';
      addTearDown(() => client.close(force: true));

      final baseUrl = 'http://127.0.0.1:$port';
      var healthy = false;
      final readyDeadline = DateTime.now().add(const Duration(seconds: 10));
      while (DateTime.now().isBefore(readyDeadline)) {
        try {
          final res = await _get(client, '$baseUrl/healthz');
          if (res.status == HttpStatus.ok && res.body == 'ok') {
            healthy = true;
            break;
          }
        } on SocketException {
          await Future<void>.delayed(const Duration(milliseconds: 50));
        }
      }
      expect(healthy, isTrue, reason: 'Service did not start:\n$stderrLog');

      // 1. Valid interactive token -> 200 OK with caller JSON.
      final validToken = stand.mintInteractiveToken(
        stand.key1,
        sid: 'session-1',
      );
      final okRes = await _get(
        client,
        '$baseUrl/protected',
        authorization: 'Bearer $validToken',
      );
      expect(okRes.status, HttpStatus.ok, reason: 'stderr:\n$stderrLog');
      expect(okRes.contentType, 'application/json');
      expect(jsonDecode(okRes.body), {
        'sub': _personSub,
        'tenant_id': _tenantId,
        'place_id': _placeId,
        'principal_kind': 'interactive',
      });
      expect(stand.meHits, 1);

      // 2. Missing header, broken, expired, wrong issuer, wrong audience, foreign key -> 401.
      final refusedCases = <String, String?>{
        'missing': null,
        'non_bearer': 'Basic dXNlcjpwYXNz',
        'broken': 'Bearer not.a.valid.jwt',
        'expired':
            'Bearer ${stand.mintInteractiveToken(stand.key1, expOffsetSecs: -120)}',
        'wrong_issuer':
            'Bearer ${stand.mintInteractiveToken(stand.key1, issuer: 'https://other.example')}',
        'wrong_audience':
            'Bearer ${stand.mintInteractiveToken(stand.key1, audience: 'https://other-api.example')}',
        'foreign_key':
            'Bearer ${stand.mintInteractiveToken(stand.strangerKey)}',
      };
      for (final entry in refusedCases.entries) {
        final res = await _get(
          client,
          '$baseUrl/protected',
          authorization: entry.value,
        );
        expect(res.status, HttpStatus.unauthorized, reason: entry.key);
        expect(res.contentType, 'application/json', reason: entry.key);
        final decoded = jsonDecode(res.body) as Map<String, Object?>;
        expect(decoded['error'], isA<String>(), reason: entry.key);
        expect(res.body, isNot(contains('expired')), reason: entry.key);
        expect(res.body, isNot(contains('iss_mismatch')), reason: entry.key);
        expect(res.body, isNot(contains('key_unknown')), reason: entry.key);
      }
      expect(stderrLog.toString(), contains('Token refused: expired'));

      // 3. Revoked session (simulated logout) -> 401 even though JWT is still valid.
      stand.revokeSession('session-1');
      final revokedRes = await _get(
        client,
        '$baseUrl/protected',
        authorization: 'Bearer $validToken',
      );
      expect(revokedRes.status, HttpStatus.unauthorized);
      expect(revokedRes.contentType, 'application/json');
      expect(jsonDecode(revokedRes.body), {'error': 'unauthorized'});

      // 4. Hot JWKS rotation without restarting the service -> 200 OK with new key.
      stand.rotateToKey2();
      final rotatedToken = stand.mintInteractiveToken(
        stand.key2,
        sid: 'session-2',
      );
      final rotatedRes = await _get(
        client,
        '$baseUrl/protected',
        authorization: 'Bearer $rotatedToken',
      );
      expect(
        rotatedRes.status,
        HttpStatus.ok,
        reason: 'Hot key rotation failed:\n$stderrLog',
      );
      expect(rotatedRes.contentType, 'application/json');
      expect(jsonDecode(rotatedRes.body), {
        'sub': _personSub,
        'tenant_id': _tenantId,
        'place_id': _placeId,
        'principal_kind': 'interactive',
      });
    },
  );

  test('runs without AUTH_ME_URL and accepts service tokens', () async {
    final stand = await _MockAuthStand.start();
    addTearDown(stand.close);

    final service = await ProtectedService.start(
      ServiceConfig(
        port: 0,
        issuer: _issuer,
        audience: _audience,
        jwksUrl: stand.jwksUrl,
        caCertPath: stand.caCertPath,
      ),
    );
    addTearDown(service.close);

    final client = HttpClient()..findProxy = (_) => 'DIRECT';
    addTearDown(() => client.close(force: true));

    final serviceToken = stand.mintServiceToken(stand.key1);
    final res = await _get(
      client,
      'http://127.0.0.1:${service.port}/protected',
      authorization: 'Bearer $serviceToken',
    );
    expect(res.status, HttpStatus.ok);
    expect(jsonDecode(res.body), {
      'sub': 'service:worker',
      'tenant_id': _tenantId,
      'place_id': null,
      'principal_kind': 'service',
    });
    expect(stand.meHits, 0);
  });
}
