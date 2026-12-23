// SPDX-License-Identifier: Apache-2.0

import 'dart:async';
import 'dart:io';

import 'package:oxi_auth_verify_example/protected_service.dart';

Future<void> main() async {
  final ServiceConfig config;
  try {
    config = ServiceConfig.fromEnvironment();
  } on ArgumentError catch (error) {
    stderr.writeln('Configuration error: $error');
    exitCode = 2;
    return;
  }

  final ProtectedService service;
  try {
    service = await ProtectedService.start(config);
  } on Object catch (error) {
    stderr.writeln('Failed to start service: $error');
    exitCode = 1;
    return;
  }

  stderr.writeln('Listening on http://127.0.0.1:${service.port}');

  final done = Completer<void>();
  Future<void> shutdown(ProcessSignal signal) async {
    if (done.isCompleted) return;
    await service.close();
    done.complete();
  }

  final subs = <StreamSubscription<ProcessSignal>>[
    ProcessSignal.sigint.watch().listen((s) => unawaited(shutdown(s))),
    if (!Platform.isWindows)
      ProcessSignal.sigterm.watch().listen((s) => unawaited(shutdown(s))),
  ];

  await done.future;
  for (final sub in subs) {
    await sub.cancel();
  }
}
