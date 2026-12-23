// SPDX-License-Identifier: Apache-2.0

// How long one call keeps the event loop busy. Usage:
//   dart run benchmark/verify.dart <library> <live directory>

import 'dart:convert';
import 'dart:io';

import 'package:oxi_auth_verify/oxi_auth_verify.dart';

void main(List<String> arguments) {
  final [library, directory] = arguments;
  List<List<String>> lines(String name) => [
    for (final line in File('$directory/$name').readAsLinesSync())
      line.split('\t'),
  ];
  final policy = lines('policies.tsv').firstWhere((l) => l[0] == 'default')[2];
  final verifier = AuthVerifier.open(policy, libraryPath: library);
  final tokens = lines('tokens.tsv');
  for (final name in ['person', 'longest_token', 'unknown_key']) {
    final hex = tokens.firstWhere((line) => line[0] == name)[3];
    final token = utf8.decode([
      for (var i = 0; i < hex.length; i += 2)
        int.parse(hex.substring(i, i + 2), radix: 16),
    ]);
    final times = <int>[];
    for (var i = 0; i < 25000; i++) {
      final watch = Stopwatch()..start();
      try {
        verifier.verify(token);
      } on TokenRefused {
        // Expected for one of them.
      }
      watch.stop();
      if (i >= 5000) times.add(watch.elapsedTicks);
    }
    times.sort();
    String at(double part) {
      final ticks = times[((times.length - 1) * part).round()];
      return (ticks * 1e6 / Stopwatch().frequency).toStringAsFixed(1);
    }

    print(
      '${name.padRight(14)} ${token.length.toString().padLeft(5)} bytes: '
      'median ${at(0.5)} us, 99% ${at(0.99)} us, longest ${at(1)} us',
    );
  }
  verifier.close();
}
