import 'package:flutter/material.dart';
import 'package:flutter/services.dart';

import '../services/sync_service.dart';
import '../services/team_log_client.dart';

/// Review 2 of d14-tl: the server's team log is refused for a lost change of
/// another account its author may never make again (it handed the admin role
/// away for good, or its user discarded it). The user asks the author, types
/// the fingerprint of an admin at the server's head as that admin's own
/// device shows it, and the phone follows the server's log without those
/// lost records (the desktop's 'sezam team-log follow-server').
class TeamFollowServerDialog extends StatefulWidget {
  const TeamFollowServerDialog({super.key, required this.plan});

  final TeamLogFollowServer plan;

  @override
  State<TeamFollowServerDialog> createState() => _TeamFollowServerDialogState();
}

class _TeamFollowServerDialogState extends State<TeamFollowServerDialog> {
  final _fingerprint = TextEditingController();
  bool _saving = false;
  String? _error;

  @override
  void dispose() {
    _fingerprint.dispose();
    super.dispose();
  }

  Future<void> _follow() async {
    if (_saving) return;
    setState(() {
      _saving = true;
      _error = null;
    });
    try {
      final sync = SyncService();
      await sync.followServerTeamLog(_fingerprint.text);
      await sync.sync();
      if (mounted) Navigator.pop(context, true);
    } catch (e) {
      if (mounted) setState(() => _error = '$e');
    } finally {
      if (mounted) setState(() => _saving = false);
    }
  }

  @override
  Widget build(BuildContext context) => PopScope(
    canPop: !_saving,
    child: AlertDialog(
      title: const Text('Nasledovať denník servera'),
      content: SingleChildScrollView(
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const Text(
              'Len ak autor zmeny, ktorú server stratil, mimo servera potvrdí, '
              'že ju vzdal (rolu admina odovzdal natrvalo alebo zmenu zahodil). '
              'Porovnajte odtlačok admina na hlave servera s tým, ktorý '
              'ukazuje jeho vlastné zariadenie (nie zariadenie autora, ak rola '
              'ostala inému členovi). Telefón potom nasleduje denník servera '
              'bez stratených zmien iných účtov; vlastné zmeny urobí znova.',
            ),
            const SizedBox(height: 8),
            const Text('Admin na hlave servera:'),
            for (final (id, fingerprint) in widget.plan.admins)
              SelectableText('$id\n$fingerprint'),
            const SizedBox(height: 12),
            TextField(
              key: const Key('team-follow-server-fingerprint'),
              controller: _fingerprint,
              enabled: !_saving,
              autocorrect: false,
              enableSuggestions: false,
              inputFormatters: [LengthLimitingTextInputFormatter(200)],
              decoration: const InputDecoration(
                labelText:
                    'Odtlačok admina, ako ho ukazuje jeho zariadenie (64 hex znakov)',
              ),
            ),
            if (_error != null)
              Text(
                _error!,
                style: TextStyle(color: Theme.of(context).colorScheme.error),
              ),
          ],
        ),
      ),
      actions: [
        TextButton(
          onPressed: _saving ? null : () => Navigator.pop(context, false),
          child: const Text('Zrušiť'),
        ),
        ElevatedButton(
          key: const Key('team-follow-server-submit'),
          onPressed: _saving ? null : _follow,
          child: const Text('Nasledovať'),
        ),
      ],
    ),
  );
}
