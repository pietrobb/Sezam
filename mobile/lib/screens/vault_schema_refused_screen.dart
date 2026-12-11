import 'package:flutter/material.dart';

import '../theme/sezam_theme.dart';

/// Review 13 (06c2adf) item 2: the vault database on this phone is of another
/// Sezam version. Not a wrong password: retrying it never helps, and deleting
/// the app's data would lose what this phone never sent.
String vaultSchemaRefusedAdvice(String refusal) {
  final older = refusal.contains('older Sezam');
  return [
    refusal,
    'This is not a wrong password, and nothing was changed.',
    if (older) ...[
      'Changes this phone never sent can be sent only by the Sezam version '
          'that made this vault. Do not delete the app or its data before they '
          'are sent.',
      "Then follow 'Upgrading Sezam' in the user guide: connect this phone "
          'to your account again; the data on the sync server is not affected.',
    ] else
      'Update Sezam on this phone to open the vault.',
  ].join('\n\n');
}

class VaultSchemaRefusedScreen extends StatelessWidget {
  final String refusal;

  const VaultSchemaRefusedScreen({super.key, required this.refusal});

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      appBar: AppBar(title: const Text('Vault from another Sezam version')),
      body: SafeArea(
        child: SingleChildScrollView(
          padding: const EdgeInsets.all(24),
          child: Column(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              const Icon(Icons.update, size: 48, color: SezamColors.error),
              const SizedBox(height: 16),
              Text(
                vaultSchemaRefusedAdvice(refusal),
                style: const TextStyle(color: SezamColors.text, fontSize: 15),
              ),
              const SizedBox(height: 24),
              OutlinedButton(
                onPressed: () => Navigator.of(context).maybePop(),
                child: const Text('Back'),
              ),
            ],
          ),
        ),
      ),
    );
  }
}
