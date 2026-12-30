import 'package:flutter/material.dart';

import '../services/auth_service.dart';

/// The person changes the account's password. [publishTrust]: right after the team
/// founder was confirmed here (review 1141a20 H2), so the account's new
/// devices trust him too.
class PasswordChangeDialog extends StatefulWidget {
  const PasswordChangeDialog({super.key, this.publishTrust = false});

  final bool publishTrust;

  @override
  State<PasswordChangeDialog> createState() => _PasswordChangeDialogState();
}

/// What the person should know after the change of the password.
String passwordChangedText(AuthResult result) => [
  'Heslo je zmenené. Na ostatných zariadeniach sa prihláste novým.',
  if (result.unopenedKeys > 0)
    'Kľúče, ktoré sa tu neotvoria (${result.unopenedKeys}), ostali, ako boli.',
  if (result.printShares)
    'Vytlačené diely obnovy patria k predchádzajúcemu heslu. Nastavte obnovu '
        'organizácie znova na počítači alebo na webe a vytlačte nové.',
].join('\n\n');

class _PasswordChangeDialogState extends State<PasswordChangeDialog> {
  final _current = TextEditingController();
  final _new = TextEditingController();
  final _confirm = TextEditingController();
  bool _saving = false;
  String? _error;
  String? _done;

  @override
  void dispose() {
    _current.dispose();
    _new.dispose();
    _confirm.dispose();
    super.dispose();
  }

  Future<void> _change() async {
    if (_saving) return;
    if (_new.text != _confirm.text) {
      setState(() => _error = 'Nové heslá sa nezhodujú');
      return;
    }
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final auth = AuthService();
      final result =
          await (widget.publishTrust ? auth.publishTeamAnchor : auth.changePassword)(
            currentPassword: _current.text,
            newPassword: _new.text,
          );
      if (!mounted) return;
      setState(() {
        _error = result.error;
        _done = result.success ? passwordChangedText(result) : null;
      });
    } catch (e) {
      if (mounted) setState(() => _error = e.toString());
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  Widget _field(TextEditingController controller, String label) => TextField(
    controller: controller,
    enabled: !_saving,
    obscureText: true,
    autocorrect: false,
    enableSuggestions: false,
    decoration: InputDecoration(labelText: label),
  );

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_saving,
    child: AlertDialog(
      title: Text(
        widget.publishTrust ? 'Dôvera tímu pre nové zariadenia' : 'Zmeniť heslo účtu',
      ),
      content: SingleChildScrollView(
        child: _done != null
            ? Text(_done!)
            : Column(
                mainAxisSize: MainAxisSize.min,
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    widget.publishTrust
                        ? 'Nové zariadenia tohto účtu budú dôverovať '
                              'zakladateľovi, ktorého ste potvrdili na tomto '
                              'telefóne. Uloží sa to len spolu so zmenou na nové '
                              'heslo účtu: so starým heslom by server novému '
                              'zariadeniu mohol podstrčiť kľúče bez tejto dôvery.'
                        : 'Nové heslo platí na všetkých zariadeniach. Kým ho '
                              'server neprevezme, nič sa nemení a platí súčasné.',
                  ),
                  const SizedBox(height: 12),
                  _field(_current, 'Súčasné heslo účtu'),
                  _field(
                    _new,
                    'Nové heslo účtu (aspoň $newPasswordMinLength znakov)',
                  ),
                  _field(_confirm, 'Nové heslo znova'),
                  if (_error != null)
                    Text(
                      _error!,
                      style: TextStyle(
                        color: Theme.of(context).colorScheme.error,
                      ),
                    ),
                ],
              ),
      ),
      actions: _done != null
          ? [
              ElevatedButton(
                onPressed: () => Navigator.pop(context, true),
                child: const Text('OK'),
              ),
            ]
          : [
              TextButton(
                onPressed: _saving ? null : () => Navigator.pop(context),
                child: const Text('Zrušiť'),
              ),
              ElevatedButton(
                onPressed: _saving ? null : _change,
                child: Text(
                  widget.publishTrust ? 'Zmeniť heslo a zverejniť' : 'Zmeniť heslo',
                ),
              ),
            ],
    ),
  );
}
