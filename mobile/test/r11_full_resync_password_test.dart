// R11-P0-4 (review 11 of de4a8891): taking a restored server's state set the
// phone's unsent work aside on one tap. The account password confirms it now.
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/sync_recovery.dart';
import 'package:sezam_mobile/services/sync_service.dart';

void main() {
  Future<(FullResyncResult?, int, List<String>)> confirm(String? typed) async {
    var resyncs = 0;
    final refused = <String>[];
    final result = await fullResyncConfirmedByPassword(
      askPassword: () async => typed,
      passwordOk: (password) async => password == 'right',
      fullResync: () async {
        resyncs++;
        return null;
      },
      onRefused: refused.add,
    );
    return (result, resyncs, refused);
  }

  test('a wrong password takes nothing', () async {
    final (result, resyncs, refused) = await confirm('wrong');
    expect(result, isNull);
    expect(resyncs, 0);
    expect(refused.single, contains('Wrong password'));
  });

  test('no password takes nothing', () async {
    for (final typed in [null, '']) {
      final (_, resyncs, refused) = await confirm(typed);
      expect(resyncs, 0);
      expect(refused, isEmpty);
    }
  });

  test('the right password runs the full resync', () async {
    final (_, resyncs, refused) = await confirm('right');
    expect(resyncs, 1);
    expect(refused, isEmpty);
  });
}
