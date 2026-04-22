import 'dart:io';
import 'dart:typed_data';

import 'package:flutter_test/flutter_test.dart';
import 'package:log_analyser/core/dataflash_parser.dart';
import 'package:log_analyser/core/secure_log_verifier.dart';

void main() {
  test('verifies bundled secure log with SN-01 public key', () async {
    final Uint8List logBytes = await File('00000001.BIN').readAsBytes();
    final Uint8List keyFile =
        await File('assets/keys/SN-01_log_public.bin').readAsBytes();
    final Uint8List publicKey = const PublicKeyLoader().load(keyFile);

    final SecureLogReport report = await const SecureLogVerifier().verify(
      logBytes,
      publicKeyBytes: publicKey,
      fileName: '00000001.BIN',
    );

    expect(report.status, SecureLogStatus.fullPass);
    expect(report.headerOk, isTrue);
    expect(report.chunks, 469);
    expect(report.finalHashMatches, isTrue);
    expect(report.signatureOk, isTrue);
    expect(report.deviceIdLabel, '0x3366');
    expect(report.firmwareLabel, '4.6');
  });

  test('parses bundled log into DataFlash analysis records', () async {
    final Uint8List logBytes = await File('00000001.BIN').readAsBytes();

    final DataFlashLog log = const DataFlashParser().parse(
      logBytes,
      fileName: '00000001.BIN',
    );

    expect(log.formats.length, greaterThan(100));
    expect(log.messageCounts['ATT'], 250);
    expect(log.messageCounts['GPS'], greaterThan(0));
    expect(log.messageCounts['BARO'], greaterThan(0));
    expect(log.chartSeries, isNotEmpty);
    expect(log.durationSeconds, isNotNull);
  });
}
