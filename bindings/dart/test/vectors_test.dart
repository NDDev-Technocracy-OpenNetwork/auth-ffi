// SPDX-License-Identifier: Apache-2.0

import 'package:oxi_auth_verify/oxi_auth_verify.dart';
import 'package:test/test.dart';

import 'live.dart';

void main() {
  test('every policy and key set is opened or refused as expected', () {
    expect(policies.length, greaterThan(100));
    for (final [name, expected, policy] in policies) {
      AuthVerifier open() =>
          AuthVerifier.open(policy, libraryPath: libraryPath);
      if (expected == 'opens') {
        open().close();
      } else {
        expect(open, throwsArgumentError, reason: name);
      }
    }
  });

  test('every token gives the expected answer and reason', () {
    expect(tokens.length, greaterThan(300));
    final verifiers = openVerifiers();
    final wrong = [for (final line in tokens) ?difference(verifiers, line)];
    expect(wrong, isEmpty);
    for (final verifier in verifiers.values) {
      verifier.close();
    }
  });

  test('every damaged answer is noticed', () {
    final verifiers = openVerifiers();
    for (final line in tokens) {
      final [name, policy, outcome, hex, answer] = line;
      final damaged = [
        [name, policy, 'other', hex, answer],
        [name, policy, outcome, hex, '$answer '],
        if (answer.isNotEmpty) ...[
          [
            name,
            policy,
            outcome,
            hex,
            answer.replaceFirst('"sub":"', '"sub":"x'),
          ],
          // One changed character of the signature.
          [
            name,
            policy,
            outcome,
            hex.replaceRange(
              hex.length - 80,
              hex.length - 78,
              hex.substring(hex.length - 80, hex.length - 78) == '41'
                  ? '42'
                  : '41',
            ),
            answer,
          ],
        ],
      ];
      for (final line in damaged) {
        expect(difference(verifiers, line), isNotNull, reason: name);
      }
    }
    for (final verifier in verifiers.values) {
      verifier.close();
    }
  });
}
