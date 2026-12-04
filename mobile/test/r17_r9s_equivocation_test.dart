// Review c02cc47 (R17, open from review 9): the phone kept the copy held
// against an equivocation without a word; it now tells the user, in the
// desktop's words (tests/test_r17_r9s_equivocation.py).
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_service.dart';

const _hash =
    'aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11aa11';

String _decide({String? parentRef = 'P', int version = 3}) => heldDecision(
  {
    'object_type': 'entry',
    'parent_ref': 'P',
    'target_user_id': null,
    'is_deleted': 0,
    'version': 3,
    'payload_hash': _hash,
    'queued': 0,
    'commit_seq': 7,
  },
  objectType: 'entry',
  version: version,
  hash: _hash,
  gcFloor: 0,
  parentRef: parentRef,
);

void main() {
  test('the held version with another parent is an equivocation', () {
    expect(_decide(parentRef: 'Q'), 'equivocation');
    expect(_decide(), 'same');
    expect(_decide(version: 4), 'apply');
    expect(_decide(version: 2), 'keep_held');
  });

  test('the phone warns in the desktop\'s words', () {
    expect(
      equivocationWarning(['01BBB', '01AAA']),
      'EQUIVOCATION: the server served 2 item(s) at a version this device '
      'holds, signed with other content; the copy held was kept. The server '
      'is not to be trusted: 01AAA, 01BBB',
    );
    const pulled = PullResult(
      newObjects: 0,
      maxCommitSeq: 1,
      conflicts: [],
      equivocations: ['01AAA'],
    );
    expect(pulled.equivocations, ['01AAA']);
  });
}
