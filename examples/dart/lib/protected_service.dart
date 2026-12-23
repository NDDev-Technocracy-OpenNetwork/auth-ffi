// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:oxi_auth_verify/oxi_auth_verify.dart';

/// Runtime configuration read from environment variables.
final class ServiceConfig {
  const ServiceConfig({
    required this.port,
    required this.issuer,
    required this.audience,
    required this.jwksUrl,
    this.caCertPath,
    this.meUrl,
  });

  /// Parses the standard six environment variables:
  /// `PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`,
  /// optional `AUTH_CA_CERT`, and optional `AUTH_ME_URL`.
  factory ServiceConfig.fromEnvironment([Map<String, String>? environment]) {
    final env = environment ?? Platform.environment;

    String requiredVar(String name) {
      final value = env[name]?.trim();
      if (value == null || value.isEmpty) {
        throw ArgumentError.value(value, name, 'Required environment variable');
      }
      return value;
    }

    String? optionalVar(String name) {
      final value = env[name]?.trim();
      return (value == null || value.isEmpty) ? null : value;
    }

    final rawPort = env['PORT']?.trim();
    final port = (rawPort == null || rawPort.isEmpty)
        ? 8080
        : int.tryParse(rawPort);
    if (port == null || port < 0 || port > 65535) {
      throw ArgumentError.value(rawPort, 'PORT', 'Must be in 0..65535');
    }

    final issuer = requiredVar('AUTH_ISSUER');
    final audience = requiredVar('AUTH_AUDIENCE');
    final jwksUrl = requiredVar('AUTH_JWKS_URL');
    final jwksUri = Uri.tryParse(jwksUrl);
    if (jwksUri == null || jwksUri.scheme != 'https' || jwksUri.host.isEmpty) {
      throw ArgumentError.value(
        jwksUrl,
        'AUTH_JWKS_URL',
        'Must be an https:// URL',
      );
    }

    final caCertPath = optionalVar('AUTH_CA_CERT');
    final meUrl = optionalVar('AUTH_ME_URL');
    if (meUrl != null) {
      final meUri = Uri.tryParse(meUrl);
      if (meUri == null ||
          (meUri.scheme != 'https' && meUri.scheme != 'http') ||
          meUri.host.isEmpty) {
        throw ArgumentError.value(
          meUrl,
          'AUTH_ME_URL',
          'Must be an http:// or https:// URL',
        );
      }
    }

    return ServiceConfig(
      port: port,
      issuer: issuer,
      audience: audience,
      jwksUrl: jwksUrl,
      caCertPath: caCertPath,
      meUrl: meUrl,
    );
  }

  final int port;
  final String issuer;
  final String audience;
  final String jwksUrl;
  final String? caCertPath;
  final String? meUrl;
}

enum _RevocationOutcome { active, revoked, unavailable }

/// Minimal `dart:io` HTTP service behind `oxi_auth_verify` token verification.
final class ProtectedService {
  ProtectedService._({
    required HttpServer server,
    required AuthVerifier verifier,
    required Uri? meUri,
    required HttpClient? httpClient,
    required Duration coldStartTimeout,
    required Duration keyRotationTimeout,
    required Duration minRefreshInterval,
  }) : _server = server,
       _verifier = verifier,
       _meUri = meUri,
       _httpClient = httpClient,
       _coldStartTimeout = coldStartTimeout,
       _keyRotationTimeout = keyRotationTimeout,
       _minRefreshInterval = minRefreshInterval;

  static const _pollInterval = Duration(milliseconds: 25);
  static const _revocationTimeout = Duration(seconds: 5);

  final HttpServer _server;
  final AuthVerifier _verifier;
  final Uri? _meUri;
  final HttpClient? _httpClient;
  final Duration _coldStartTimeout;
  final Duration _keyRotationTimeout;
  final Duration _minRefreshInterval;

  DateTime? _lastRefreshAt;
  Future<void>? _refreshInFlight;
  bool _closed = false;

  /// Bound TCP port on `127.0.0.1`.
  int get port => _server.port;

  /// Starts the HTTP server on `127.0.0.1:${config.port}`.
  static Future<ProtectedService> start(
    ServiceConfig config, {
    String? libraryPath,
    Duration coldStartTimeout = const Duration(seconds: 3),
    Duration keyRotationTimeout = const Duration(milliseconds: 1500),
    Duration minRefreshInterval = const Duration(milliseconds: 500),
  }) async {
    Uint8List? caPemBytes;
    String? caPem;
    if (config.caCertPath != null) {
      caPemBytes = File(config.caCertPath!).readAsBytesSync();
      caPem = utf8.decode(caPemBytes);
    }

    final policy = jsonEncode({
      'issuer': config.issuer,
      'audience': config.audience,
      'allowed_principal_kinds': ['interactive', 'service'],
      'jwks_uri': config.jwksUrl,
      'tls_ca_pem': ?caPem,
    });

    final verifier = AuthVerifier.open(policy, libraryPath: libraryPath);
    Uri? meUri;
    HttpClient? httpClient;
    HttpServer? server;
    try {
      if (config.meUrl != null) {
        meUri = Uri.parse(config.meUrl!);
        httpClient = _createHttpClient(caPemBytes);
      }
      server = await HttpServer.bind(InternetAddress.loopbackIPv4, config.port);
    } catch (_) {
      httpClient?.close(force: true);
      verifier.close();
      rethrow;
    }

    final service = ProtectedService._(
      server: server,
      verifier: verifier,
      meUri: meUri,
      httpClient: httpClient,
      coldStartTimeout: coldStartTimeout,
      keyRotationTimeout: keyRotationTimeout,
      minRefreshInterval: minRefreshInterval,
    );
    service._serve();
    return service;
  }

  static HttpClient _createHttpClient(Uint8List? caPemBytes) {
    final context = caPemBytes == null
        ? null
        : (SecurityContext(withTrustedRoots: false)
            ..setTrustedCertificatesBytes(caPemBytes));
    final client = HttpClient(context: context)
      ..connectionTimeout = _revocationTimeout;
    client.findProxy = (uri) {
      if (uri.host == '127.0.0.1' ||
          uri.host == 'localhost' ||
          uri.host == '::1') {
        return 'DIRECT';
      }
      return HttpClient.findProxyFromEnvironment(uri);
    };
    return client;
  }

  void _serve() {
    _server.listen((request) {
      unawaited(_handleRequest(request));
    });
  }

  Future<void> _handleRequest(HttpRequest request) async {
    try {
      final path = request.uri.path;
      if (path == '/healthz') {
        if (request.method != 'GET') {
          await _writeJson(request.response, HttpStatus.methodNotAllowed, {
            'error': 'method_not_allowed',
          });
          return;
        }
        request.response
          ..statusCode = HttpStatus.ok
          ..headers.contentType = ContentType('text', 'plain', charset: 'utf-8')
          ..write('ok');
        await request.response.close();
        return;
      }

      if (path == '/protected') {
        if (request.method != 'GET') {
          await _writeJson(request.response, HttpStatus.methodNotAllowed, {
            'error': 'method_not_allowed',
          });
          return;
        }
        await _handleProtected(request);
        return;
      }

      await _writeJson(request.response, HttpStatus.notFound, {
        'error': 'not_found',
      });
    } on Object catch (error) {
      stderr.writeln('Unhandled request error: $error');
      try {
        await _writeJson(request.response, HttpStatus.internalServerError, {
          'error': 'internal_error',
        });
      } on Object {
        // Response already closed.
      }
    }
  }

  Future<void> _handleProtected(HttpRequest request) async {
    final token = extractBearerToken(request.headers);
    if (token == null) {
      await _writeJson(request.response, HttpStatus.unauthorized, {
        'error': 'unauthorized',
      });
      return;
    }

    final Caller caller;
    try {
      caller = await _verifyToken(token);
    } on TokenRefused catch (refused) {
      // Log the reason locally only; never return it to the caller.
      stderr.writeln('Token refused: ${refused.reason}');
      await _writeJson(request.response, HttpStatus.unauthorized, {
        'error': 'unauthorized',
      });
      return;
    } on KeysUnavailable {
      await _writeJson(request.response, HttpStatus.serviceUnavailable, {
        'error': 'keys_unavailable',
      });
      return;
    }

    final session = await _checkSession(token);
    switch (session) {
      case _RevocationOutcome.active:
        await _writeJson(request.response, HttpStatus.ok, {
          'sub': caller.subject,
          'tenant_id': caller.tenantId,
          'place_id': caller.placeId,
          'principal_kind': caller.kind.name,
        });
      case _RevocationOutcome.revoked:
        await _writeJson(request.response, HttpStatus.unauthorized, {
          'error': 'unauthorized',
        });
      case _RevocationOutcome.unavailable:
        await _writeJson(request.response, HttpStatus.serviceUnavailable, {
          'error': 'auth_service_unavailable',
        });
    }
  }

  Future<Caller> _verifyToken(String token) async {
    try {
      return _verifier.verify(token);
    } on KeysUnavailable {
      final deadline = DateTime.now().add(_coldStartTimeout);
      while (DateTime.now().isBefore(deadline)) {
        await Future<void>.delayed(_pollInterval);
        if (!_verifier.isOpen) throw const KeysUnavailable();
        try {
          return _verifier.verify(token);
        } on KeysUnavailable {
          continue;
        } on TokenRefused catch (refused) {
          if (refused.reason == 'key_unknown') {
            return _retryAfterUnknownKid(token, refused);
          }
          rethrow;
        }
      }
      rethrow;
    } on TokenRefused catch (refused) {
      if (refused.reason != 'key_unknown') rethrow;
      return _retryAfterUnknownKid(token, refused);
    }
  }

  Future<Caller> _retryAfterUnknownKid(
    String token,
    TokenRefused initialRefusal,
  ) async {
    await _triggerRefresh();
    final deadline = DateTime.now().add(_keyRotationTimeout);
    var lastRefusal = initialRefusal;
    while (DateTime.now().isBefore(deadline)) {
      await Future<void>.delayed(_pollInterval);
      if (!_verifier.isOpen) throw lastRefusal;
      try {
        return _verifier.verify(token);
      } on KeysUnavailable {
        continue;
      } on TokenRefused catch (refused) {
        if (refused.reason != 'key_unknown') rethrow;
        lastRefusal = refused;
      }
    }
    throw lastRefusal;
  }

  Future<void> _triggerRefresh() async {
    final inFlight = _refreshInFlight;
    if (inFlight != null) {
      await inFlight;
      return;
    }
    final completer = Completer<void>();
    _refreshInFlight = completer.future;
    try {
      final last = _lastRefreshAt;
      if (last != null) {
        final elapsed = DateTime.now().difference(last);
        if (elapsed < _minRefreshInterval) {
          await Future<void>.delayed(_minRefreshInterval - elapsed);
        }
      }
      if (_verifier.isOpen) {
        _lastRefreshAt = DateTime.now();
        _verifier.refresh();
      }
    } finally {
      _refreshInFlight = null;
      completer.complete();
    }
  }

  Future<_RevocationOutcome> _checkSession(String token) async {
    final meUri = _meUri;
    final client = _httpClient;
    if (meUri == null || client == null) {
      return _RevocationOutcome.active;
    }
    try {
      final request = await client.getUrl(meUri).timeout(_revocationTimeout);
      request.followRedirects = false;
      request.headers.set(HttpHeaders.authorizationHeader, 'Bearer $token');
      final response = await request.close().timeout(_revocationTimeout);
      await response.drain<void>();
      if (response.statusCode == HttpStatus.ok) {
        return _RevocationOutcome.active;
      }
      if (response.statusCode >= 500) {
        return _RevocationOutcome.unavailable;
      }
      return _RevocationOutcome.revoked;
    } on Object catch (error) {
      stderr.writeln('AUTH_ME_URL check failed: $error');
      return _RevocationOutcome.unavailable;
    }
  }

  static Future<void> _writeJson(
    HttpResponse response,
    int statusCode,
    Map<String, Object?> body,
  ) async {
    response
      ..statusCode = statusCode
      ..headers.contentType = ContentType.json
      ..write(jsonEncode(body));
    await response.close();
  }

  /// Stops the HTTP server and closes the underlying verifier and HTTP client.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _server.close(force: true);
    _httpClient?.close(force: true);
    _verifier.close();
  }
}

/// Strictly parses a single `Authorization: Bearer <token>` header.
String? extractBearerToken(HttpHeaders headers) {
  final values = headers[HttpHeaders.authorizationHeader];
  if (values == null || values.length != 1) return null;
  final header = values.single;
  if (header.length <= 7) return null;
  if (header.substring(0, 7).toLowerCase() != 'bearer ') return null;
  final token = header.substring(7);
  if (token.isEmpty || token.contains(' ') || token.contains('\t')) {
    return null;
  }
  return token;
}
