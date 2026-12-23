// SPDX-License-Identifier: Apache-2.0

import 'dart:convert';
import 'dart:ffi';
import 'dart:io';
import 'dart:typed_data';

import 'package:ffi/ffi.dart';

/// Status codes of `nddev_auth.h`.
abstract final class Status {
  /// Done.
  static const ok = 0;

  /// A pointer is wrong or the policy was refused.
  static const invalidArgument = 1;

  /// The verifier was closed.
  static const invalidHandle = 2;

  /// There are no current keys.
  static const keysetUnavailable = 3;

  /// The token is not valid.
  static const invalidToken = 4;
}

/// Status, name of the reason if the token was refused, and the answer.
typedef RawResult = ({int status, String? reason, Uint8List answer});

/// The functions of the C library that this package needs.
final class AuthLibrary {
  AuthLibrary._(DynamicLibrary library)
    : _abiVersion = library.lookupFunction<Uint32 Function(), int Function()>(
        'nddev_auth_v1_abi_version',
      ),
      _open = library
          .lookupFunction<
            Int32 Function(Pointer<Uint8>, Size, Pointer<Uint64>),
            int Function(Pointer<Uint8>, int, Pointer<Uint64>)
          >('nddev_auth_v1_open'),
      _refresh = library
          .lookupFunction<Int32 Function(Uint64), int Function(int)>(
            'nddev_auth_v1_refresh',
          ),
      _close = library.lookup<NativeFunction<Int32 Function(Uint64)>>(
        'nddev_auth_v1_close',
      );

  /// Loads the library once per isolate and path.
  factory AuthLibrary.load(String path) => _loaded.putIfAbsent(path, () {
    final library = DynamicLibrary.open(path);
    final loaded = AuthLibrary._(library);
    final version = loaded._abiVersion();
    // Schema version 3 and cnf_invalid came with 1.2. A newer minor version only adds functions.
    if (version >> 16 != 1 || version & 0xffff < 2) {
      throw UnsupportedError(
        '$path has ABI version ${version >> 16}.${version & 0xffff}, '
        'this package needs 1.2 or a later 1.x',
      );
    }
    return loaded.._lookUpReasons(library);
  });

  static final _loaded = <String, AuthLibrary>{};

  /// Environment variable naming the path to the native library file.
  static const libraryEnvVar = 'NDDEV_AUTH_VERIFY_LIB';

  /// File name of the library on this platform.
  static String get defaultPath => switch (Platform.operatingSystem) {
    'linux' => 'libnddev_auth_verify.so.1',
    'macos' => 'libnddev_auth_verify.1.dylib',
    'windows' => 'nddev_auth_verify.dll',
    final other => throw UnsupportedError('There is no library for $other'),
  };

  /// Resolves the native library path in lookup order:
  ///
  /// 1. Explicit [libraryPath] argument.
  /// 2. The [libraryEnvVar] environment variable when set and non-empty.
  /// 3. Next to the running executable or script (`<dir>/<name>`,
  ///    `<dir>/lib/<name>`, `<dir>/../lib/<name>`).
  /// 4. [defaultPath] so the operating system dynamic loader resolves it.
  static String resolvePath({
    String? libraryPath,
    Map<String, String>? environment,
    List<Directory>? searchDirectories,
    bool Function(String path)? fileExists,
  }) {
    if (libraryPath != null) return libraryPath;

    final env = environment ?? Platform.environment;
    final fromEnv = env[libraryEnvVar];
    if (fromEnv != null && fromEnv.isNotEmpty) {
      return fromEnv;
    }

    final fileName = defaultPath;
    final exists = fileExists ?? (String path) => File(path).existsSync();
    final dirs = searchDirectories ?? _defaultSearchDirectories();
    for (final dir in dirs) {
      final base = dir.path;
      final parent = dir.parent.path;
      for (final candidate in [
        _join(base, fileName),
        _join(_join(base, 'lib'), fileName),
        if (parent != base) _join(_join(parent, 'lib'), fileName),
      ]) {
        if (exists(candidate)) return candidate;
      }
    }

    return fileName;
  }

  static List<Directory> _defaultSearchDirectories() {
    final seen = <String>{};
    final dirs = <Directory>[];
    void addParentOf(String filePath) {
      if (filePath.isEmpty) return;
      final dir = File(filePath).parent;
      if (seen.add(dir.path)) {
        dirs.add(dir);
      }
    }

    addParentOf(Platform.resolvedExecutable);
    if (Platform.script.scheme == 'file') {
      try {
        addParentOf(Platform.script.toFilePath());
      } on UnsupportedError {
        // Ignore non-file script URIs.
      }
    }
    return dirs;
  }

  static String _join(String dir, String child) {
    final sep = Platform.pathSeparator;
    return dir.endsWith(sep) ? '$dir$child' : '$dir$sep$child';
  }

  /// A longer token is refused because of its length alone, so one byte more
  /// than the limit is all that has to be copied.
  static const _maxTokenBytes = 8192;
  static const _maxAnswerBytes = 16384;

  final int Function() _abiVersion;
  final int Function(Pointer<Uint8>, int, Pointer<Uint64>) _open;
  final int Function(int) _refresh;
  final Pointer<NativeFunction<Int32 Function(Uint64)>> _close;
  late final int Function(int) _closeNow = _close.asFunction();
  late final int Function(
    int,
    Pointer<Uint8>,
    int,
    Pointer<Uint8>,
    int,
    Pointer<Size>,
    Pointer<Int32>,
  )
  _verify;
  late final Pointer<Utf8> Function(int) _reasonName;

  /// Closes a handle when its owner is garbage collected or its isolate ends.
  ///
  /// The token of a finalizer is an address. On every platform of this library
  /// an address and a `uint64_t` are passed in the same register, and nobody
  /// reads the returned status. So the handle itself is the token.
  late final finalizer = NativeFinalizer(_close.cast());

  void _lookUpReasons(DynamicLibrary library) {
    _verify = library
        .lookupFunction<
          Int32 Function(
            Uint64,
            Pointer<Uint8>,
            Size,
            Pointer<Uint8>,
            Size,
            Pointer<Size>,
            Pointer<Int32>,
          ),
          int Function(
            int,
            Pointer<Uint8>,
            int,
            Pointer<Uint8>,
            int,
            Pointer<Size>,
            Pointer<Int32>,
          )
        >('nddev_auth_v1_verify_with_reason');
    _reasonName = library
        .lookupFunction<
          Pointer<Utf8> Function(Int32),
          Pointer<Utf8> Function(int)
        >('nddev_auth_v1_reason_name');
  }

  /// Opens a verifier. The handle is 0 if that failed.
  ({int status, int handle}) open(String policy) => using((arena) {
    final bytes = utf8.encode(policy);
    final handle = arena<Uint64>();
    final status = _open(_copy(arena, bytes), bytes.length, handle);
    return (status: status, handle: handle.value);
  });

  /// Asks for new keys in the background.
  int refresh(int handle) => _refresh(handle);

  /// Closes a verifier.
  int close(int handle) => _closeNow(handle);

  /// Checks a token.
  RawResult verify(int handle, String token) => using((arena) {
    var bytes = utf8.encode(token);
    if (bytes.length > _maxTokenBytes) {
      bytes = Uint8List.sublistView(bytes, 0, _maxTokenBytes + 1);
    }
    final answer = arena<Uint8>(_maxAnswerBytes);
    final written = arena<Size>();
    final reason = arena<Int32>();
    final status = _verify(
      handle,
      _copy(arena, bytes),
      bytes.length,
      answer,
      _maxAnswerBytes,
      written,
      reason,
    );
    return (
      status: status,
      reason: reason.value == 0
          ? null
          : _reasonName(reason.value).toDartString(),
      answer: Uint8List.fromList(answer.asTypedList(written.value)),
    );
  });

  static Pointer<Uint8> _copy(Arena arena, Uint8List bytes) {
    // Never ask for zero bytes: the result could be a null pointer.
    final copy = arena<Uint8>(bytes.length + 1);
    copy.asTypedList(bytes.length).setAll(0, bytes);
    return copy;
  }
}
