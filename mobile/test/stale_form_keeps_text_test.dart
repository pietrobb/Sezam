// Review A of package 3.2: what is typed in the form of an item stays there
// until it is stored, whatever keeps it from being stored: the item changed
// meanwhile (a sync in the background), was deleted, or is too large to send.
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter_test/flutter_test.dart';
import 'package:sezam_mobile/models/vault_models.dart';
import 'package:sezam_mobile/screens/entry_detail_screen.dart';
import 'package:sezam_mobile/services/database_service.dart';
import 'package:sezam_mobile/services/sync_limits.dart';
import 'package:sezam_mobile/services/vault_service.dart';

import 'support/push_only_phone.dart';

void main() {
  final phone = PushOnlyPhone();
  final vault = VaultService();
  late Directory appDir;
  setUpAll(() async {
    appDir = await Directory.systemTemp.createTemp('sezam_form_');
    await phone.open(appDir.path);
  });
  tearDownAll(() async {
    await DatabaseService().close();
    await appDir.delete(recursive: true);
  });

  List<EntryField> user(String value) => [
    EntryField(key: 'user', value: value, sensitive: false),
  ];
  String says(String id) => vault.readEntry(id)!.fields.single.value;
  Finder form(String text) => find.widgetWithText(TextField, text);

  /// The form of a new item, with [text] typed in it.
  Future<String> typed(WidgetTester tester, String text) async {
    final id = (await tester.runAsync(
      () => vault.createEntry(
        parentRef: vault.rootNodeId!,
        name: 'db',
        fields: user('v1'),
      ),
    ))!.id;
    await tester.pumpWidget(
      MaterialApp(
        key: Key(id),
        home: EntryDetailScreen(entryArgs: {'entryId': id}),
      ),
    );
    await tester.pump(const Duration(seconds: 1));
    await tester.tap(find.byIcon(Icons.edit_rounded).first);
    await tester.pump(const Duration(seconds: 1));
    await tester.enterText(form('v1'), text);
    return id;
  }

  Future<void> save(WidgetTester tester) async {
    await tester.runAsync(() async {
      await tester.tap(find.text('Save'));
      await Future<void>.delayed(const Duration(milliseconds: 500));
    });
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
  }

  testWidgets('the item changed meanwhile: the form says so, and the next '
      'save is the user\'s word', (tester) async {
    final id = await typed(tester, 'typed here');
    await tester.runAsync(
      () => vault.updateEntry(entryId: id, fields: user('theirs')),
    );
    await save(tester);
    expect(form('typed here'), findsOneWidget);
    expect(find.textContaining('zmenený'), findsOneWidget);
    expect(find.textContaining('theirs'), findsOneWidget, reason: 'behind it');
    expect(says(id), 'theirs');
    await save(tester);
    expect(says(id), 'typed here');
    expect(find.text('Save'), findsNothing);
    expect(form('typed here'), findsNothing);
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('it was deleted, or is too large to send: the form says why', (
    tester,
  ) async {
    final id = await typed(tester, 'typed here');
    await tester.runAsync(() => vault.deleteEntry(id));
    await save(tester);
    expect(form('typed here'), findsOneWidget);
    expect(find.textContaining('Entry not found: $id'), findsOneWidget);

    final large = 'x' * (maxObjectPayloadBytes + 1);
    final other = await typed(tester, large);
    await save(tester);
    expect(form(large), findsOneWidget);
    expect(find.textContaining('Shorten the note'), findsOneWidget);
    expect(says(other), 'v1');
    await tester.pumpWidget(const SizedBox.shrink());
  });

  testWidgets('it is gone once the text is stored, before anything is sent: '
      'nobody types into a form that is about to close', (tester) async {
    final id = await typed(tester, 'typed here');
    final sent = Future<void>.delayed(const Duration(milliseconds: 400));
    var out = false;
    phone.during = () async {
      out = true;
      await sent;
    };
    await tester.runAsync(() async {
      await tester.tap(find.text('Save'));
      while (!out) {
        await Future<void>.delayed(const Duration(milliseconds: 10));
      }
    });
    await tester.pump();
    await tester.pump(const Duration(seconds: 1));
    expect(find.text('Save'), findsNothing);
    expect(says(id), 'typed here');
    expect(find.text('typed here'), findsOneWidget, reason: 'the screen');
    await tester.runAsync(
      () => Future<void>.delayed(const Duration(milliseconds: 600)),
    );
    await tester.pumpWidget(const SizedBox.shrink());
  });
}
