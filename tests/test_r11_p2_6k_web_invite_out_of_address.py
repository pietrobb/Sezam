"""Review 11 part 5.6 (R11-P2-6k, W6): the invitation leaves the address bar
once the page has read it.

An invite link is /?invite=<token>#g=<team genesis>. The page read both from
window.location when the user registered and left them in the address the
whole time: in the browser's history, in a bookmark, in what a screenshot or
a shared screen shows. The page now takes the invitation into memory when it
starts and removes it from the address with history.replaceState (as the
share page does with its key), and registration uses the kept copy."""

from __future__ import annotations

from tests.test_review_web import APP, _run, pytestmark  # noqa: F401

GENESIS = "ab" * 32
INIT = ["init", "registerServiceWorker", "invitationTeamGenesis"]
# Since R11-P2-6k init takes the invitation through this.
INIT += [n for n in ("takeInvitationFromAddress",) if f"function {n}(" in APP]

STUBS = """
  const replaced = [];
  t = key => key;
  navigator = {};
  history = { replaceState: (_state, _title, url) => { replaced.push(url); } };
  window.location = { pathname: '/', search: '?invite=TOKEN-1', hash: '#g=%s' };
  document.title = 'Sezam';
  setupEventListeners = () => {};
  showScreen = () => {};
  const el = () => ({ textContent: '', classList: { add() {}, remove() {} }, focus() {} });
  document.getElementById = () => el();
""" % GENESIS


def test_the_invitation_is_taken_out_of_the_address_and_kept():
    script = STUBS + """
      await init();
      return { replaced, token: state.invitation && state.invitation.token,
               genesis: state.invitation && invitationTeamGenesis(state.invitation.fragment) };
    """
    out = _run(INIT, f"(async () => {{ {script} }})()", {})
    assert out["replaced"] == ["/"]
    assert out["token"] == "TOKEN-1"
    assert out["genesis"] == GENESIS


def test_registration_uses_the_kept_invitation_not_the_address():
    script = STUBS + """
      await init();
      window.location = { pathname: '/', search: '', hash: '' };
      const sent = [];
      document.getElementById = id => ({ value: id === 'onboard-username' ? 'alice' : 'correct horse battery staple',
                                         textContent: '', classList: { add() {}, remove() {} } });
      normalizeUsername = value => value;
      meetsNewPasswordPolicy = () => true;
      normalizeKdfParams = () => ({});
      ensureSodium = async () => sodium;
      apiFetch = async (path, options) => {
        sent.push([path, options ? options.body : null]);
        if (path === '/api/meta') return { argon2_web_params: null };
        throw new Error('stop after the registration request');
      };
      deriveKEK = async () => new Uint8Array(64);
      await handleOnboarding({ preventDefault() {} });
      const register = sent.find(([path]) => path === '/api/users/register');
      return { token: register ? register[1].invitation_token : 'no registration request' };
    """
    out = _run(
        INIT + ["handleOnboarding"],
        f"(async () => {{ {script} }})()",
        {},
    )
    assert out["token"] == "TOKEN-1"
