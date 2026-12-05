import 'dart:io';

import 'package:flutter_test/flutter_test.dart';

void main() {
  test('vault DB is not kept in Documents', () {
    final source = File(
      'lib/services/database_service.dart',
    ).readAsStringSync();
    final body = source.split('static Future<String> vaultDbPath()')[1];
    expect(body, contains('getApplicationSupportDirectory()'));
    expect(body, contains("invokeMethod('excludeFromBackup'"));
    expect(source, isNot(contains('getApplicationDocumentsDirectory')));
    final delegate = File('ios/Runner/AppDelegate.swift').readAsStringSync();
    expect(delegate, contains('isExcludedFromBackup = true'));
    expect(delegate, contains('"sk.sezam/storage"'));
  });

  test('Android disables backup and device transfer', () {
    final manifest = File(
      'android/app/src/main/AndroidManifest.xml',
    ).readAsStringSync();
    expect(manifest, contains('android:allowBackup="false"'));
    expect(manifest, contains('android:fullBackupContent="false"'));
    expect(
      manifest,
      contains('android:dataExtractionRules="@xml/data_extraction_rules"'),
    );
    final rules = File(
      'android/app/src/main/res/xml/data_extraction_rules.xml',
    ).readAsStringSync();
    expect(rules, contains('<cloud-backup>'));
    expect(rules, contains('<device-transfer>'));
  });
}
