// Master password -> KDF input (lockout review M8).
//
// The same visible password can arrive as different code points: an accented
// letter precomposed or as letter + combining mark, depending on keyboard,
// OS or paste. Desktop, web and mobile all derive the KEK from its Unicode
// NFC form, so it opens the account on every client. The core computes the
// forms with one table set (review 11 part 5.6: unorm_dart, Python and each
// browser carried their own Unicode version).

import 'sync_core.dart';

Map<String, Object?> _forms(String password) =>
    syncCore('password_forms', {'password': password}) as Map<String, Object?>;

/// The KDF input for a master password: its NFC form.
String canonicalPassword(String password) =>
    _forms(password)['canonical'] as String;

/// KDF inputs to try for an EXISTING password, canonical first.
///
/// An account or vault created before normalization derived from the
/// password exactly as typed; it may also have been typed decomposed. New
/// passwords use [canonicalPassword] only.
List<String> passwordForms(String password) =>
    (_forms(password)['forms'] as List).cast<String>();
