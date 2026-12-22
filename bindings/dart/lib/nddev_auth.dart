// SPDX-License-Identifier: Apache-2.0

/// Checks access tokens and says **who** is calling: which person, service,
/// guest or kiosk, in which organization and at which place.
///
/// It does not say what the caller may do, and it cannot know that a token was
/// revoked. Both are for your application to check.
///
/// This package is for servers and tools. An application on a phone or in a
/// browser does not check tokens, its server does.
library;

export 'src/caller.dart' show Caller, PrincipalKind;
export 'src/verifier.dart'
    show AuthVerifier, KeysUnavailable, TokenRefused, VerifierException;
