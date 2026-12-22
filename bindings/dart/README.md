# nddev_auth

Checks access tokens on servers and in tools, and says **who** is calling: which person, service, guest or kiosk, in which organization and at which place. It uses the C library of [auth-ffi](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi).

It does not say what the caller may do, and it cannot know that a token was revoked. Both are for your application to check.

```dart
import 'dart:convert';
import 'package:nddev_auth/nddev_auth.dart';

final verifier = AuthVerifier.open(
  jsonEncode({
    'issuer': 'https://issuer.example',
    'audience': 'https://api.example',
    'allowed_principal_kinds': ['interactive'],
    'jwks_uri': 'https://issuer.example/access-keys.json',
  }),
  libraryPath: '/opt/auth-ffi/lib/libnddev_auth_verify.so.1',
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

- **Library:** take it from a release of auth-ffi, 0.2.0 or later. Without `libraryPath` the system looks for it by name. Linux x86_64 and ARM, macOS on Apple silicon and Windows x86_64 are supported.
- **Policy:** the settings are in the [README of auth-ffi](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi#policy). A policy that is not completely understood is an `ArgumentError`.
- **Reasons** are the names from the [access token contract](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/blob/main/docs/access-token.md). They help someone who is trying to build a token, so never send them to the caller. `TokenRefused.toString()` does not contain the reason.
- **Closing:** call `close()`. A forgotten verifier is closed when it is garbage collected or its isolate ends.
- **Isolates:** a verifier belongs to one isolate. Open one in each. A closure for `Isolate.run` must not capture one, Dart refuses to send it.
- **Event loop:** `verify` never waits for the network. On a GitHub runner one call takes 0.05 ms for a usual token and 0.08 ms for the longest one, so there is no need for another isolate.
