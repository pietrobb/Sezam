// Package 3.2: tests/vectors/decide_pulled.json, what a pulled copy does to an
// unsent change, through the core as this phone loads it. The desktop and the
// page run the same cases (tests/test_decide_pulled_vectors.py).
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/sync_core.dart';

void main() {
  final cases =
      (jsonDecode(
                File('../tests/vectors/decide_pulled.json').readAsStringSync(),
              )
              as Map<String, dynamic>)['cases']
          as List;
  for (final c in cases.cast<Map<String, dynamic>>()) {
    test(c['name'], () {
      expect(
        syncCore('decide_pulled', {
          'unsent': c['unsent'],
          'pulled': c['pulled'],
        }),
        c['expect'],
      );
    });
  }
}
