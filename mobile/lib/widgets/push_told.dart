import 'package:flutter/material.dart';

import '../services/database_service.dart' show equivocationWarning;
import '../services/sync_service.dart';

/// Package 3.2: a push ends with a pull. What that pull has to say is said
/// once, so the screens that only push show it too; a question waits for the
/// Sync button.
String? pushedText(PullResult? pulled) {
  if (pulled == null) return null;
  final said = [
    if (pulled.equivocations.isNotEmpty)
      equivocationWarning(pulled.equivocations),
    if (pulled.heldForRetiredKey.isNotEmpty)
      retiredKeyHeldWarning(pulled.heldForRetiredKey),
    if (pulled.notServed.isNotEmpty) notServedWarning(pulled.notServed.length),
    if (pulled.conflicts.isNotEmpty)
      '${pulled.conflicts.length} change(s) of yours were changed elsewhere '
          'too. Both texts are kept: tap Sync to choose.',
  ];
  return said.isEmpty ? null : said.join('\n\n');
}

/// Sends what was just saved. Without the server it stays unsent on this
/// phone, and the next sync sends it. [context]: null once the screen is gone.
Future<void> pushAndTell(BuildContext? context, SyncService sync) async {
  final messenger = context == null ? null : ScaffoldMessenger.of(context);
  try {
    final text = pushedText((await sync.push()).pulled);
    if (text != null) {
      messenger?.showSnackBar(
        SnackBar(content: Text(text), duration: const Duration(seconds: 8)),
      );
    }
  } catch (_) {}
}
