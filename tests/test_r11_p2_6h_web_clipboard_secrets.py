"""Review 11 part 5.6 (R11-P2-6h, W6): the invite link and a TOTP code go
through the page's clipboard guard like a copied field.

copyFieldBtn claims what it copies and clears it after 15 s, but the
invite link (it carries the invitation secret in #g=) and the TOTP code
were written with navigator.clipboard.writeText alone: never claimed,
never cleared, left on the clipboard for good."""

from __future__ import annotations

from tests.test_review_web import APP, _run, pytestmark  # noqa: F401

APP_FUNCTIONS = ["showInviteModal", "renderEntry", "claimClipboard", "clearClipboardIfUnchanged"]
# Since R11-P2-6h they copy through these.
FUNCTIONS = APP_FUNCTIONS + [n for n in ("copySecretToClipboard", "claimCopiedSecret") if f"function {n}(" in APP]

STUBS = """
  t = key => key;
  escapeHtml = value => String(value);
  clipboardGuard = { value: null, focusLost: false, pendingClear: null };
  const written = [];
  navigator = { clipboard: {
    writeText: async value => { written.push(value); },
    readText: async () => written[written.length - 1],
  } };
  const timers = [];
  setTimeout = (fn, ms) => { timers.push([fn, ms]); return timers.length; };
  const el = () => ({ value: '', textContent: '', innerHTML: '', classList: { add() {}, remove() {}, toggle() {} },
                      addEventListener() {}, select() {}, querySelectorAll: () => [] });
  const els = {};
  document.getElementById = id => els[id] || (els[id] = el());
  document.createElement = () => el();
  document.body = { appendChild() {} };
  document.execCommand = () => true;
  closeInviteModal = () => {};
  const settle = async () => { for (let i = 0; i < 20; i++) await Promise.resolve(); };
  const cleared = async value => {
    for (const [fn, ms] of timers.filter(([, ms]) => ms === 15000)) await fn();
    return { claimed: clipboardGuard.value === value || written.at(-1) === '', last: written.at(-1),
             clear_timers: timers.filter(([, ms]) => ms === 15000).length };
  };
"""


def test_the_invite_link_is_claimed_and_cleared():
    script = STUBS + """
      const link = 'https://sezam.example/#g=SECRET';
      showInviteModal('tok', link);
      els['invite-copy-btn'].onclick();
      await settle();
      const claimed = clipboardGuard.value === link;
      return { claimed, ...(await cleared(link)) };
    """
    out = _run(FUNCTIONS, f"(async () => {{ {script} }})()", {})
    assert out["claimed"] is True
    assert out["clear_timers"] == 1
    assert out["last"] == ""


def test_a_totp_code_is_claimed_and_cleared():
    script = STUBS + """
      _totpTimers = [];
      canEditObject = () => true;
      isTOTPField = f => f.key === 'otp';
      let click = null;
      const copyBtn = { dataset: { totpIdx: '0' }, addEventListener: (_kind, fn) => { click = fn; } };
      els['entry-fields'] = { ...el(), querySelectorAll: selector =>
        selector === '.field-btn[data-action="copy-totp"]' ? [copyBtn] : [] };
      els['totp-code-0'] = { ...el(), textContent: ' 123456 ' };
      renderEntry({ name: 'x', tags: [], fields: [{ key: 'otp', value: 'JBSWY3DPEHPK3PXP' }] });
      click();
      await settle();
      const claimed = clipboardGuard.value === '123456';
      return { claimed, ...(await cleared('123456')) };
    """
    out = _run(FUNCTIONS, f"(async () => {{ {script} }})()", {})
    assert out["claimed"] is True
    assert out["clear_timers"] == 1
    assert out["last"] == ""
