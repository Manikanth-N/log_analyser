import 'dart:convert';
import 'dart:typed_data';

import 'package:cryptography/cryptography.dart';

const int secureLogHeaderSize = 64;
const int secureLogChunkMagic = 0x48434831;
const int secureLogEndMagic = 0x534C4F47;
const int secureLogChunkRecordSize = 44;
const int secureLogEndRecordSize = 101;
const int secureLogAlgorithmSha256 = 1;
const int secureLogAlgorithmBlake2b = 2;

class SecureLogVerifier {
  const SecureLogVerifier();

  Future<SecureLogReport> verify(
    Uint8List data, {
    Uint8List? publicKeyBytes,
    String fileName = 'log',
  }) async {
    if (data.length < secureLogHeaderSize) {
      return SecureLogReport.failure(
        fileName: fileName,
        fileSize: data.length,
        summary: 'File too small to contain a secure log header.',
      );
    }

    if (data[0] != 0xA5) {
      return SecureLogReport.failure(
        fileName: fileName,
        fileSize: data.length,
        summary:
            'Not a secure log. Expected magic 0xA5, found 0x${_hexByte(data[0])}.',
      );
    }

    final ByteData bytes = ByteData.sublistView(data);
    final int version = data[1];
    final int algorithm = data[2];
    final int deviceId = bytes.getUint16(4, Endian.little);
    final int firmwareVersion = bytes.getUint16(6, Endian.little);
    final int timestamp = bytes.getUint32(8, Endian.little);
    final int logCounter = bytes.getUint16(12, Endian.little);
    final Uint8List storedHeaderHash = Uint8List.sublistView(data, 16, 48);

    if (algorithm != secureLogAlgorithmSha256 &&
        algorithm != secureLogAlgorithmBlake2b) {
      return SecureLogReport.failure(
        fileName: fileName,
        fileSize: data.length,
        version: version,
        algorithm: algorithm,
        deviceId: deviceId,
        firmwareVersion: firmwareVersion,
        timestamp: timestamp,
        logCounter: logCounter,
        summary: 'Unsupported secure log algorithm: $algorithm.',
      );
    }

    final Uint8List computedHeaderHash = await _headerHash(
      algorithm,
      Uint8List.sublistView(data, 0, 16),
    );

    final bool headerOk = _bytesEqual(storedHeaderHash, computedHeaderHash);
    if (!headerOk) {
      return SecureLogReport.failure(
        fileName: fileName,
        fileSize: data.length,
        version: version,
        algorithm: algorithm,
        deviceId: deviceId,
        firmwareVersion: firmwareVersion,
        timestamp: timestamp,
        logCounter: logCounter,
        storedHeaderHash: storedHeaderHash,
        computedHeaderHash: computedHeaderHash,
        summary: 'Header hash mismatch. The secure log header was tampered.',
      );
    }

    Uint8List previous = computedHeaderHash;
    int chunks = 0;
    int position = secureLogHeaderSize;
    SecureLogEndRecord? endRecord;
    final List<String> errors = <String>[];

    while (position <= data.length - 4) {
      final int magic = bytes.getUint32(position, Endian.little);

      if (magic == secureLogChunkMagic) {
        if (position + secureLogChunkRecordSize > data.length) {
          errors.add('Truncated chunk record at offset $position.');
          break;
        }

        final int offset = bytes.getUint32(position + 4, Endian.little);
        final int length = bytes.getUint32(position + 8, Endian.little);
        final Uint8List stored =
            Uint8List.sublistView(data, position + 12, position + 44);

        if (offset < 0 || length < 0 || offset + length > data.length) {
          errors.add('Chunk $chunks points outside the log data.');
          break;
        }

        final Uint8List computed = await _chainHash(
          algorithm,
          Uint8List.sublistView(data, offset, offset + length),
          previous,
        );

        if (!_bytesEqual(computed, stored)) {
          errors.add(
            'Chunk $chunks mismatch at offset $position. '
            'Computed ${_hex(computed)}, stored ${_hex(stored)}.',
          );
        }

        previous = computed;
        chunks += 1;
        position += secureLogChunkRecordSize;
      } else if (magic == secureLogEndMagic) {
        if (position + secureLogEndRecordSize > data.length) {
          errors.add('Truncated SLOG end record at offset $position.');
          break;
        }

        final Uint8List finalHash =
            Uint8List.sublistView(data, position + 4, position + 36);
        final int signatureLength = data[position + 36];
        final int signatureEnd = position + 37 + signatureLength;
        final Uint8List signature = signatureEnd <= data.length
            ? Uint8List.sublistView(data, position + 37, signatureEnd)
            : Uint8List(0);

        endRecord = SecureLogEndRecord(
          offset: position,
          finalHash: finalHash,
          signatureLength: signatureLength,
          signature: signature,
        );
        position += secureLogEndRecordSize;
      } else {
        position += 1;
      }
    }

    final bool hashChainOk = errors.isEmpty;
    final bool hasEndRecord = endRecord != null;
    final bool finalHashMatches =
        endRecord != null && _bytesEqual(endRecord.finalHash, previous);
    bool signatureChecked = false;
    bool signatureOk = false;
    String? signatureMessage;

    if (endRecord != null && endRecord.signatureLength == 64) {
      if (publicKeyBytes == null) {
        signatureMessage = 'Signature present, but no public key was loaded.';
      } else if (publicKeyBytes.length != 32) {
        signatureChecked = true;
        signatureMessage =
            'Public key is ${publicKeyBytes.length} bytes; expected 32 bytes.';
      } else {
        signatureChecked = true;
        signatureOk = await Ed25519Blake2b.verify(
          publicKeyBytes,
          endRecord.signature,
          endRecord.finalHash,
        );
        signatureMessage =
            signatureOk ? 'Signature verified.' : 'Signature invalid.';
      }
    } else if (endRecord != null && endRecord.signatureLength == 0) {
      signatureMessage = 'No signature present; key was not provisioned.';
    } else if (endRecord != null) {
      signatureMessage =
          'Unexpected signature length: ${endRecord.signatureLength}.';
    }

    final SecureLogStatus status;
    final String summary;
    if (!hashChainOk) {
      status = SecureLogStatus.fail;
      summary = 'Hash chain failed.';
    } else if (!hasEndRecord) {
      status = SecureLogStatus.incomplete;
      summary = 'Chain intact, but no SLOG end record was found.';
    } else if (!finalHashMatches) {
      status = SecureLogStatus.fail;
      summary = 'SLOG final hash does not match the chain tail.';
    } else if (endRecord.signatureLength != 64) {
      status = SecureLogStatus.chainPass;
      summary = 'Hash chain passes, but device signature is not available.';
    } else if (!signatureChecked) {
      status = SecureLogStatus.chainPass;
      summary =
          'Hash chain passes. Load a public key to verify device binding.';
    } else if (signatureOk) {
      status = SecureLogStatus.fullPass;
      summary = 'Full pass. Hash chain and device signature are valid.';
    } else {
      status = SecureLogStatus.fail;
      summary = 'Signature invalid for this public key.';
    }

    return SecureLogReport(
      fileName: fileName,
      fileSize: data.length,
      version: version,
      algorithm: algorithm,
      deviceId: deviceId,
      firmwareVersion: firmwareVersion,
      timestamp: timestamp,
      logCounter: logCounter,
      storedHeaderHash: storedHeaderHash,
      computedHeaderHash: computedHeaderHash,
      chunks: chunks,
      chainTail: previous,
      errors: errors,
      endRecord: endRecord,
      headerOk: headerOk,
      finalHashMatches: finalHashMatches,
      signatureChecked: signatureChecked,
      signatureOk: signatureOk,
      signatureMessage: signatureMessage,
      status: status,
      summary: summary,
    );
  }
}

enum SecureLogStatus {
  fail,
  incomplete,
  chainPass,
  fullPass,
}

class SecureLogReport {
  const SecureLogReport({
    required this.fileName,
    required this.fileSize,
    required this.summary,
    required this.status,
    this.version,
    this.algorithm,
    this.deviceId,
    this.firmwareVersion,
    this.timestamp,
    this.logCounter,
    this.storedHeaderHash,
    this.computedHeaderHash,
    this.chunks = 0,
    this.chainTail,
    this.errors = const <String>[],
    this.endRecord,
    this.headerOk = false,
    this.finalHashMatches = false,
    this.signatureChecked = false,
    this.signatureOk = false,
    this.signatureMessage,
  });

  factory SecureLogReport.failure({
    required String fileName,
    required int fileSize,
    required String summary,
    int? version,
    int? algorithm,
    int? deviceId,
    int? firmwareVersion,
    int? timestamp,
    int? logCounter,
    Uint8List? storedHeaderHash,
    Uint8List? computedHeaderHash,
  }) {
    return SecureLogReport(
      fileName: fileName,
      fileSize: fileSize,
      summary: summary,
      status: SecureLogStatus.fail,
      version: version,
      algorithm: algorithm,
      deviceId: deviceId,
      firmwareVersion: firmwareVersion,
      timestamp: timestamp,
      logCounter: logCounter,
      storedHeaderHash: storedHeaderHash,
      computedHeaderHash: computedHeaderHash,
    );
  }

  final String fileName;
  final int fileSize;
  final int? version;
  final int? algorithm;
  final int? deviceId;
  final int? firmwareVersion;
  final int? timestamp;
  final int? logCounter;
  final Uint8List? storedHeaderHash;
  final Uint8List? computedHeaderHash;
  final int chunks;
  final Uint8List? chainTail;
  final List<String> errors;
  final SecureLogEndRecord? endRecord;
  final bool headerOk;
  final bool finalHashMatches;
  final bool signatureChecked;
  final bool signatureOk;
  final String? signatureMessage;
  final SecureLogStatus status;
  final String summary;

  bool get hasEndRecord => endRecord != null;

  String get algorithmLabel {
    return switch (algorithm) {
      secureLogAlgorithmSha256 => 'SHA-256 + Ed25519',
      secureLogAlgorithmBlake2b => 'Blake2b-256 + Ed25519',
      null => 'Unknown',
      _ => 'Unknown ($algorithm)',
    };
  }

  String get firmwareLabel {
    final int? value = firmwareVersion;
    if (value == null) {
      return '--';
    }
    return '${value >> 8}.${value & 0xFF}';
  }

  String get deviceIdLabel {
    final int? value = deviceId;
    if (value == null) {
      return '--';
    }
    return '0x${value.toRadixString(16).padLeft(4, '0').toUpperCase()}';
  }
}

class SecureLogEndRecord {
  const SecureLogEndRecord({
    required this.offset,
    required this.finalHash,
    required this.signatureLength,
    required this.signature,
  });

  final int offset;
  final Uint8List finalHash;
  final int signatureLength;
  final Uint8List signature;
}

class PublicKeyLoader {
  const PublicKeyLoader();

  Uint8List load(Uint8List content) {
    final String? text = _tryDecodeUtf8(content);
    if (text != null) {
      final String trimmed = text.trim();
      if (trimmed.contains('KEYV1:')) {
        final String encoded = trimmed.split(':').last.trim();
        final Uint8List key = base64Decode(encoded);
        if (key.length == 32) {
          return key;
        }
        throw FormatException(
          'KEYV1 payload is ${key.length} bytes; expected 32 bytes.',
        );
      }

      final String hex = trimmed.replaceAll(RegExp(r'\s+'), '');
      if (RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hex)) {
        return Uint8List.fromList(_decodeHex(hex));
      }
    }

    if (content.length < 32) {
      throw FormatException(
        'Binary key is ${content.length} bytes; expected at least 32 bytes.',
      );
    }
    return Uint8List.sublistView(content, 0, 32);
  }
}

class Ed25519Blake2b {
  Ed25519Blake2b._();

  static final BigInt _p = (BigInt.one << 255) - BigInt.from(19);
  static final BigInt _q = (BigInt.one << 252) +
      BigInt.parse('27742317777372353535851937790883648493');
  static final BigInt _d =
      (-BigInt.from(121665) * _modInv(BigInt.from(121666))) % _p;
  static final BigInt _gy = (BigInt.from(4) * _modInv(BigInt.from(5))) % _p;
  static final BigInt _gx = _recoverX(_gy, 0);
  static final _Point _g = _Point(_gx, _gy, BigInt.one, (_gx * _gy) % _p);
  static final _Point _identity = _Point(
    BigInt.zero,
    BigInt.one,
    BigInt.one,
    BigInt.zero,
  );

  static Future<bool> verify(
    Uint8List publicKey,
    Uint8List signature,
    Uint8List message,
  ) async {
    if (signature.length != 64 || publicKey.length != 32) {
      return false;
    }

    late final _Point r;
    late final _Point a;
    try {
      r = _decompress(Uint8List.sublistView(signature, 0, 32));
      a = _decompress(publicKey);
    } catch (_) {
      return false;
    }

    final Uint8List compressedR = _compress(r);
    final Uint8List hash = await _blake2b512(<Uint8List>[
      compressedR,
      publicKey,
      message,
    ]);
    final BigInt k = _intFromLittle(hash) % _q;
    final BigInt s = _intFromLittle(Uint8List.sublistView(signature, 32, 64));

    if (s >= _q) {
      return false;
    }

    final Uint8List lhs = _compress(_ptMul(s, _g));
    final Uint8List rhs = _compress(_ptAdd(r, _ptMul(k, a)));
    return _bytesEqual(lhs, rhs);
  }

  static BigInt _modInv(BigInt x) => x.modPow(_p - BigInt.two, _p);

  static BigInt _recoverX(BigInt y, int sign) {
    final BigInt x2 =
        ((y * y - BigInt.one) * _modInv((_d * y * y + BigInt.one) % _p)) % _p;
    BigInt x = x2.modPow((_p + BigInt.from(3)) ~/ BigInt.from(8), _p);
    if (((x * x - x2) % _p) != BigInt.zero) {
      x = (x * BigInt.two.modPow((_p - BigInt.one) ~/ BigInt.from(4), _p)) % _p;
    }
    if ((x & BigInt.one).toInt() != sign) {
      x = _p - x;
    }
    return x;
  }

  static _Point _ptAdd(_Point a, _Point b) {
    final BigInt aa = ((a.y - a.x) * (b.y - b.x)) % _p;
    final BigInt bb = ((a.y + a.x) * (b.y + b.x)) % _p;
    final BigInt c = (BigInt.two * a.t * b.t * _d) % _p;
    final BigInt dd = (BigInt.two * a.z * b.z) % _p;
    final BigInt e = bb - aa;
    final BigInt f = dd - c;
    final BigInt g = dd + c;
    final BigInt h = bb + aa;
    return _Point(
      (e * f) % _p,
      (g * h) % _p,
      (f * g) % _p,
      (e * h) % _p,
    );
  }

  static _Point _ptMul(BigInt scalar, _Point point) {
    _Point result = _identity;
    _Point addend = point;
    BigInt s = scalar;
    while (s > BigInt.zero) {
      if ((s & BigInt.one) == BigInt.one) {
        result = _ptAdd(result, addend);
      }
      addend = _ptAdd(addend, addend);
      s >>= 1;
    }
    return result;
  }

  static Uint8List _compress(_Point point) {
    final BigInt zi = _modInv(point.z);
    final BigInt x = (point.x * zi) % _p;
    final BigInt y = (point.y * zi) % _p;
    return _intToLittle(y | ((x & BigInt.one) << 255), 32);
  }

  static _Point _decompress(Uint8List bytes) {
    BigInt y = _intFromLittle(bytes);
    final int sign = (y >> 255).toInt();
    y &= (BigInt.one << 255) - BigInt.one;
    final BigInt x = _recoverX(y, sign);
    return _Point(x, y, BigInt.one, (x * y) % _p);
  }

  static Future<Uint8List> _blake2b512(List<Uint8List> parts) async {
    final Uint8List data = _concat(parts);
    final Hash hash = await Blake2b(hashLengthInBytes: 64).hash(data);
    return Uint8List.fromList(hash.bytes);
  }
}

class _Point {
  const _Point(this.x, this.y, this.z, this.t);

  final BigInt x;
  final BigInt y;
  final BigInt z;
  final BigInt t;
}

Future<Uint8List> _headerHash(int algorithm, Uint8List data) async {
  final Hash hash = algorithm == secureLogAlgorithmSha256
      ? await Sha256().hash(data)
      : await Blake2b(hashLengthInBytes: 32).hash(data);
  return Uint8List.fromList(hash.bytes);
}

Future<Uint8List> _chainHash(
  int algorithm,
  Uint8List data,
  Uint8List previous,
) async {
  final Uint8List input = _concat(<Uint8List>[data, previous]);
  final Hash hash = algorithm == secureLogAlgorithmSha256
      ? await Sha256().hash(input)
      : await Blake2b(hashLengthInBytes: 32).hash(input);
  return Uint8List.fromList(hash.bytes);
}

Uint8List _concat(List<Uint8List> parts) {
  final int length = parts.fold<int>(
    0,
    (int total, Uint8List part) => total + part.length,
  );
  final Uint8List result = Uint8List(length);
  int offset = 0;
  for (final Uint8List part in parts) {
    result.setRange(offset, offset + part.length, part);
    offset += part.length;
  }
  return result;
}

bool _bytesEqual(List<int> a, List<int> b) {
  if (a.length != b.length) {
    return false;
  }
  int diff = 0;
  for (int i = 0; i < a.length; i += 1) {
    diff |= a[i] ^ b[i];
  }
  return diff == 0;
}

String _hex(Uint8List bytes) {
  final StringBuffer buffer = StringBuffer();
  for (final int byte in bytes) {
    buffer.write(_hexByte(byte));
  }
  return buffer.toString();
}

String _hexByte(int byte) => byte.toRadixString(16).padLeft(2, '0');

List<int> _decodeHex(String value) {
  final List<int> bytes = <int>[];
  for (int i = 0; i < value.length; i += 2) {
    bytes.add(int.parse(value.substring(i, i + 2), radix: 16));
  }
  return bytes;
}

String? _tryDecodeUtf8(Uint8List bytes) {
  try {
    return utf8.decode(bytes);
  } catch (_) {
    return null;
  }
}

BigInt _intFromLittle(Uint8List bytes) {
  BigInt result = BigInt.zero;
  for (int i = bytes.length - 1; i >= 0; i -= 1) {
    result = (result << 8) | BigInt.from(bytes[i]);
  }
  return result;
}

Uint8List _intToLittle(BigInt value, int length) {
  final Uint8List bytes = Uint8List(length);
  BigInt remaining = value;
  for (int i = 0; i < length; i += 1) {
    bytes[i] = (remaining & BigInt.from(0xFF)).toInt();
    remaining >>= 8;
  }
  return bytes;
}
