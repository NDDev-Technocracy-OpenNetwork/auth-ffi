# oxi_auth_verify

Checks access tokens on servers and in tools, and says **who** is calling: which person or service, in which organization and at which place. It uses the C library of [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify).

It does not say what the caller may do, and it cannot know that a token was revoked. Both are for your application to check.

## Install

Add the package with one command (replace `v0.4.0` with the latest `v0.4.x` release tag):

```sh
dart pub add 'oxi_auth_verify@{git:{url: https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify, ref: v0.4.0, path: bindings/dart}}'
```

Download the prebuilt C library for your platform from the matching [oxi-auth-verify release](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases) (0.4.0 or later), then either point `OXI_AUTH_VERIFY_LIB` at it or place it next to your binary.

## Usage

```dart
import 'dart:convert';
import 'dart:io';
import 'package:oxi_auth_verify/oxi_auth_verify.dart';

final caPem = switch (Platform.environment['AUTH_CA_CERT']) {
  final path? when path.isNotEmpty => File(path).readAsStringSync(),
  _ => null,
};

final verifier = AuthVerifier.open(
  jsonEncode({
    'issuer': 'https://issuer.example',
    'audience': 'https://api.example',
    'allowed_principal_kinds': ['interactive'],
    'jwks_uri': 'https://issuer.example/access-keys.json',
    'tls_ca_pem': ?caPem,
  }),
);

int statusFor(String token) {
  try {
    final caller = verifier.verify(token);
    print('${caller.subject} of ${caller.tenantId}');
    return 200;
  } on TokenRefused catch (refused) {
    log(refused.reason); // For your log only. The sender just gets the 401.
    return 401;
  } on KeysUnavailable {
    return 503; // This says nothing about the token.
  }
}
```

- **Library:** take it from a release of oxi-auth-verify, 0.4.0 or later. When `libraryPath` is omitted, the package checks `OXI_AUTH_VERIFY_LIB` (falling back to `NDDEV_AUTH_VERIFY_LIB`), then looks next to the running binary or script (`<dir>/<lib>`, `<dir>/lib/<lib>`, `<dir>/../lib/<lib>`), and finally asks the system loader by name (`liboxi_auth_verify.*`, falling back to `libnddev_auth_verify.*`). Linux x86_64 and ARM, macOS on Apple silicon and Windows x86_64 are supported.
- **HTTPS & custom CA:** `jwks_uri` requires TLS 1.3. Pass custom root CA PEM certificates in `tls_ca_pem` (for example read from `AUTH_CA_CERT`).
- **Policy:** the settings are in the [README of oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify#policy). A policy that is not completely understood is an `ArgumentError`.
- **Reasons** are the names from the [access token contract](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md). They help someone who is trying to build a token, so never send them to the caller. `TokenRefused.toString()` does not contain the reason.
- **Closing:** call `close()`. A forgotten verifier is closed when it is garbage collected or its isolate ends.
- **Isolates:** a verifier belongs to one isolate. Open one in each. A closure for `Isolate.run` must not capture one, Dart refuses to send it.
- **Event loop:** `verify` never waits for the network. On a GitHub runner one call takes 0.05 ms for a usual token and 0.08 ms for the longest one, so there is no need for another isolate.
- **Guide & example:** see [`docs/connect-dart.md`](../../docs/connect-dart.md) and [`examples/dart/`](../../examples/dart).
