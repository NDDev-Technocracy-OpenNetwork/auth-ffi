// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:io';
import 'dart:isolate';

import 'package:oxi_auth_verify/oxi_auth_verify.dart';
import 'package:oxi_auth_verify/src/library.dart';
import 'package:oxi_auth_verify/src/verifier.dart' show handleOf;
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
    final nonAscii = File('test/data/ru/non_ascii.txt').readAsStringSync();
    for (final (token, reason) in [
      ('', 'token_size'),
      ('a' * 8193, 'token_size'),
      ('a' * 1000000, 'token_size'),
      ('\u0000', 'token_format'),
      ('\ud800.\ud800.\ud800', 'token_encoding'),
      (nonAscii, 'token_encoding'),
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
    expect(AuthLibrary.defaultPath, contains('oxi_auth_verify'));
    expect(AuthLibrary.legacyDefaultPath, contains('nddev_auth_verify'));
    expect(Platform.operatingSystem, isIn(['linux', 'macos', 'windows']));
  });

  test(
    'resolves library path from explicit argument, env var, or adjacent file',
    () {
      final sep = Platform.pathSeparator;
      final libName = AuthLibrary.defaultPath;
      final binDir = Directory('${sep}opt${sep}app${sep}bin');
      final direct = '${binDir.path}$sep$libName';
      final subLib = '${binDir.path}${sep}lib$sep$libName';
      final siblingLib = '${binDir.parent.path}${sep}lib$sep$libName';

      expect(
        AuthLibrary.resolvePath(
          libraryPath: '/explicit/lib.so',
          environment: {AuthLibrary.libraryEnvVar: '/env/lib.so'},
          searchDirectories: [binDir],
          fileExists: (_) => true,
        ),
        '/explicit/lib.so',
      );
      expect(
        AuthLibrary.resolvePath(
          environment: {AuthLibrary.libraryEnvVar: '/env/lib.so'},
          searchDirectories: [binDir],
          fileExists: (_) => true,
        ),
        '/env/lib.so',
      );
      expect(
        AuthLibrary.resolvePath(
          environment: {
            AuthLibrary.libraryEnvVar: '',
            AuthLibrary.legacyLibraryEnvVar: '/legacy/lib.so',
          },
          searchDirectories: [binDir],
          fileExists: (_) => true,
        ),
        '/legacy/lib.so',
      );
      expect(
        AuthLibrary.resolvePath(
          environment: {
            AuthLibrary.libraryEnvVar: '',
            AuthLibrary.legacyLibraryEnvVar: '',
          },
          searchDirectories: [binDir],
          fileExists: (path) => path == direct,
        ),
        direct,
      );
      expect(
        AuthLibrary.resolvePath(
          environment: const {},
          searchDirectories: [binDir],
          fileExists: (path) => path == subLib,
        ),
        subLib,
      );
      expect(
        AuthLibrary.resolvePath(
          environment: const {},
          searchDirectories: [binDir],
          fileExists: (path) => path == siblingLib,
        ),
        siblingLib,
      );
      expect(
        AuthLibrary.resolvePath(
          environment: const {},
          searchDirectories: [binDir],
          fileExists: (_) => false,
        ),
        libName,
      );
    },
  );

  test(
    'opens without libraryPath via OXI_AUTH_VERIFY_LIB, NDDEV_AUTH_VERIFY_LIB, or adjacent library',
    () async {
      final tempDir = Directory.systemTemp.createTempSync('oxi_auth_probe_');
      addTearDown(() => tempDir.deleteSync(recursive: true));

      final sep = Platform.pathSeparator;
      final policyFile = File('${tempDir.path}${sep}policy.json')
        ..writeAsStringSync(policy('default'));
      final tokenFile = File('${tempDir.path}${sep}token.txt')
        ..writeAsStringSync(token('person'));
      final scriptFile = File('${tempDir.path}${sep}probe.dart')
        ..writeAsStringSync('''
import 'dart:io';
import 'package:oxi_auth_verify/oxi_auth_verify.dart';

void main(List<String> args) {
  final verifier = AuthVerifier.open(File(args[0]).readAsStringSync());
  try {
    final caller = verifier.verify(File(args[1]).readAsStringSync());
    stdout.write(caller.subject);
  } finally {
    verifier.close();
  }
}
''');

      final expectedVerifier = openDefault();
      addTearDown(expectedVerifier.close);
      final expectedSubject = expectedVerifier.verify(token('person')).subject;
      final packageConfig = File(
        '.dart_tool${sep}package_config.json',
      ).absolute.path;

      Future<ProcessResult> runProbe(Map<String, String> env) => Process.run(
        Platform.resolvedExecutable,
        [
          '--packages=$packageConfig',
          scriptFile.path,
          policyFile.path,
          tokenFile.path,
        ],
        environment: env,
        includeParentEnvironment: false,
      );

      final envWithLib = Map<String, String>.of(Platform.environment)
        ..remove(AuthLibrary.legacyLibraryEnvVar)
        ..[AuthLibrary.libraryEnvVar] = File(libraryPath).absolute.path;
      final fromEnv = await runProbe(envWithLib);
      expect(fromEnv.exitCode, 0, reason: '${fromEnv.stderr}');
      expect(fromEnv.stdout, expectedSubject);

      final envWithLegacyLib = Map<String, String>.of(Platform.environment)
        ..remove(AuthLibrary.libraryEnvVar)
        ..[AuthLibrary.legacyLibraryEnvVar] = File(libraryPath).absolute.path;
      final fromLegacyEnv = await runProbe(envWithLegacyLib);
      expect(fromLegacyEnv.exitCode, 0, reason: '${fromLegacyEnv.stderr}');
      expect(fromLegacyEnv.stdout, expectedSubject);

      final envWithoutLib = Map<String, String>.of(Platform.environment)
        ..remove(AuthLibrary.libraryEnvVar)
        ..remove(AuthLibrary.legacyLibraryEnvVar);
      final adjacent = File('${tempDir.path}$sep${AuthLibrary.defaultPath}');
      File(libraryPath).copySync(adjacent.path);
      final fromAdjacent = await runProbe(envWithoutLib);
      expect(fromAdjacent.exitCode, 0, reason: '${fromAdjacent.stderr}');
      expect(fromAdjacent.stdout, expectedSubject);

      final subLibDir = Directory('${tempDir.path}${sep}lib')..createSync();
      adjacent.renameSync('${subLibDir.path}$sep${AuthLibrary.defaultPath}');
      final fromSubLib = await runProbe(envWithoutLib);
      expect(fromSubLib.exitCode, 0, reason: '${fromSubLib.stderr}');
      expect(fromSubLib.stdout, expectedSubject);
    },
  );

  test('rejects malformed tls_ca_pem', () {
    for (final badPem in [
      'not a certificate',
      '-----BEGIN CERTIFICATE-----\ninvalid\n-----END CERTIFICATE-----\n',
    ]) {
      final settings = jsonDecode(policy('default')) as Map<String, Object?>
        ..remove('static_jwks')
        ..['jwks_uri'] = 'https://127.0.0.1:1/keys.json'
        ..['tls_ca_pem'] = badPem;
      expect(
        () => AuthVerifier.open(jsonEncode(settings), libraryPath: libraryPath),
        throwsArgumentError,
      );
    }
  });

  test('fetches JWKS over HTTPS TLS 1.3 with custom tls_ca_pem', () async {
    ProcessResult? opensslCheck;
    try {
      opensslCheck = Process.runSync('openssl', ['version']);
    } on ProcessException {
      opensslCheck = null;
    }
    if (opensslCheck == null || opensslCheck.exitCode != 0) {
      if (!Platform.isWindows) {
        fail('openssl is required on Unix platforms');
      }
      return;
    }

    final tempDir = Directory.systemTemp.createTempSync('oxi_auth_tls_');
    addTearDown(() => tempDir.deleteSync(recursive: true));
    final sep = Platform.pathSeparator;

    String openssl(List<String> args) {
      final res = Process.runSync('openssl', args);
      if (res.exitCode != 0) {
        fail('openssl ${args.first} failed with exit code ${res.exitCode}');
      }
      return res.stdout as String;
    }

    final caKey = '${tempDir.path}${sep}ca.key';
    final caCert = '${tempDir.path}${sep}ca.pem';
    final leafKey = '${tempDir.path}${sep}leaf.key';
    final leafCsr = '${tempDir.path}${sep}leaf.csr';
    final leafExt = '${tempDir.path}${sep}leaf.ext';
    final leafCert = '${tempDir.path}${sep}leaf.pem';

    // OpenSSL 1.1.1 appends -addext to the host's v3_ca extensions, which
    // can give the CA two basicConstraints entries.
    final reqConfig = '${tempDir.path}${sep}req.cnf';
    File(reqConfig).writeAsStringSync(
      '[req]\n'
      'distinguished_name=dn\n'
      'x509_extensions=ca\n'
      '[dn]\n'
      '[ca]\n'
      'subjectKeyIdentifier=hash\n'
      'authorityKeyIdentifier=keyid:always,issuer\n'
      'basicConstraints=critical,CA:TRUE\n'
      'keyUsage=critical,keyCertSign,cRLSign\n',
    );
    openssl([
      'req',
      '-config',
      reqConfig,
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
      '/CN=oxi-auth-verify-test-ca',
    ]);
    final caText = openssl(['x509', '-in', caCert, '-noout', '-text']);
    for (final extension in ['Basic Constraints', 'Key Usage']) {
      final label = 'X509v3 $extension:';
      expect(label.allMatches(caText).length, 1, reason: extension);
      expect(caText.contains('$label critical'), isTrue, reason: extension);
    }

    openssl([
      'req',
      '-config',
      reqConfig,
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
    openssl([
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

    final defaultSettings =
        jsonDecode(policy('default')) as Map<String, Object?>;
    final jwksBody = jsonEncode(defaultSettings['static_jwks']);

    final serverContext = SecurityContext()
      ..useCertificateChain(leafCert)
      ..usePrivateKey(leafKey);
    final server = await HttpServer.bindSecure(
      InternetAddress.loopbackIPv4,
      0,
      serverContext,
    );
    addTearDown(() => server.close(force: true));
    server.listen((request) async {
      request.response
        ..statusCode = HttpStatus.ok
        ..headers.contentType = ContentType.json
        ..write(jwksBody);
      await request.response.close();
    });

    final jwksUri = 'https://127.0.0.1:${server.port}/jwks.json';
    final caPem = File(caCert).readAsStringSync();

    final untrustedSettings = Map<String, Object?>.of(defaultSettings)
      ..remove('static_jwks')
      ..['jwks_uri'] = jwksUri;
    final untrusted = AuthVerifier.open(
      jsonEncode(untrustedSettings),
      libraryPath: libraryPath,
    );
    addTearDown(untrusted.close);

    final trustedSettings = Map<String, Object?>.of(untrustedSettings)
      ..['tls_ca_pem'] = caPem;
    final trusted = AuthVerifier.open(
      jsonEncode(trustedSettings),
      libraryPath: libraryPath,
    );
    addTearDown(trusted.close);

    final sampleToken = token('person');
    Caller? verified;
    final deadline = DateTime.now().add(const Duration(seconds: 5));
    while (DateTime.now().isBefore(deadline)) {
      try {
        verified = trusted.verify(sampleToken);
        break;
      } on KeysUnavailable {
        await Future<void>.delayed(const Duration(milliseconds: 25));
      }
    }

    expect(verified, isNotNull);
    expect(verified!.kind, PrincipalKind.interactive);
    expect(
      () => untrusted.verify(sampleToken),
      throwsA(isA<KeysUnavailable>()),
    );
  });
}
