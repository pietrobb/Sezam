// Review 11 R11-P1-6, phone: the core's refusals are an Exception, an input
// jsonEncode cannot take leaks nothing, and the bundled core is checked at
// start. Run by tests/test_r11_p1_6_phone_core_errors.py.
import 'dart:convert';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/sync_core.dart';

void main() {
  test('a refusal of the core is an Exception, not a StateError', () {
    // As a StateError it passed `on Exception` in _syncOnce: a refusal in
    // the pull before the push held the personal tree's rows back.
    expect(
      () => syncCore('no_such_operation', {}),
      throwsA(isA<SyncCoreRefusal>()),
    );
    expect(() => syncCore('no_such_operation', {}), throwsException);
  });

  test('an input jsonEncode cannot take throws before any allocation', () {
    expect(
      () => syncCore('version', {'x': Object()}),
      throwsA(isA<JsonUnsupportedObjectError>()),
    );
  });

  test('the bundled core is the one this app is built for', () {
    expect(syncCore('version', {}), syncCoreVersion);
    checkSyncCoreVersion();
  });
}
