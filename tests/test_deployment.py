from __future__ import annotations

import json
from pathlib import Path
import subprocess

from tests.node_support import node_cmd


ROOT = Path(__file__).resolve().parents[1]


def test_web_login_assets_and_guidance_are_complete():
    index = (ROOT / "web/templates/index.html").read_text(encoding="utf-8")
    css = (ROOT / "web/static/css/app.css").read_text(encoding="utf-8")
    manifest = json.loads(
        (ROOT / "web/static/manifest.json").read_text(encoding="utf-8")
    )

    assert "Zadajte svoje existujúce používateľské meno" in index
    assert "Prihlásenie do existujúceho trezoru" not in index
    assert "Nové heslo si na tejto obrazovke nevytvárate" not in index
    assert "Pri bežnom prihlásení túto možnosť nepotrebujete" in index
    assert '/static/css/app.css?v=20261109-1' in index
    assert '/static/js/i18n.js?v=20261228-1' in index
    assert index.index('/static/js/teamlog.js?v=20261113-1') < index.index('/static/js/app.js')
    assert '/static/js/app.js?v=20261228-1' in index
    assert '<details class="backup-import">' in index
    assert index.count('action="about:blank" method="post" autocomplete="on"') == 4
    assert 'id="username" name="username"' in index
    assert 'id="password" name="password"' in index
    assert 'autocomplete="current-password"' in index
    assert index.count('name="username"') == 3
    assert index.count('name="password"') == 3
    assert index.count('name="password-confirmation"') == 2
    assert index.count('autocomplete="new-password"') == 8
    assert 'data-lpignore' not in index
    assert 'data-1p-ignore' not in index
    assert "url('/static/img/bg.jpg')" in css
    assert "url('/static/img/panel-clean.png')" in css
    for asset in (
        "web/static/img/bg.jpg",
        "web/static/img/logo.png",
        "web/static/img/panel-clean.png",
        *("web/static" + icon["src"].removeprefix("/static") for icon in manifest["icons"]),
    ):
        assert (ROOT / asset).is_file(), asset


def test_tree_panel_splitter_is_resizable_accessible_and_persistent():
    index = (ROOT / "web/templates/index.html").read_text(encoding="utf-8")
    css = (ROOT / "web/static/css/app.css").read_text(encoding="utf-8")
    app = (ROOT / "web/static/js/app.js").read_text(encoding="utf-8")
    app_path = json.dumps(str(ROOT / "web/static/js/app.js"))

    assert 'id="tree-splitter"' in index
    assert 'role="separator" tabindex="0"' in index
    assert 'aria-orientation="vertical" aria-controls="tree-panel" aria-valuemin="240"' in index
    assert 'data-i18n-aria-label="vault.resize_tree_panel"' in index
    assert "initTreePanelSplitter();" in app
    assert ".tree-splitter {" in css
    assert "touch-action: none" in css
    assert "body.resizing-tree-panel" in css
    assert "@media (pointer: coarse)" in css
    assert "flex-basis: 24px" in css
    assert "flex-wrap: wrap" in css
    assert "@media (max-width: 768px)" in css
    assert ".tree-splitter { display: none; }" in css
    assert "max-width: none" in css
    assert "flex-basis: auto" in css

    script = r"""
const fs = require('fs');
let storedWidth = '320';
let layoutWidth = 1000;
const handlers = {};
const windowHandlers = {};
const panel = { style: {} };
const splitter = {
    attrs: {},
    captured: null,
    addEventListener(name, handler) { handlers[name] = handler; },
    setAttribute(name, value) { this.attrs[name] = value; },
    setPointerCapture(id) { this.captured = id; },
    hasPointerCapture(id) { return this.captured === id; },
    releasePointerCapture() { this.captured = null; },
};
const mainContent = {
    style: { setProperty(name, value) { this[name] = value; } },
    getBoundingClientRect() { return { width: layoutWidth, left: 10 }; },
};
const bodyClasses = new Set();
globalThis.window = {
    location: { origin: 'https://example.invalid' },
    innerWidth: 1000,
    addEventListener(name, handler) { windowHandlers[name] = handler; },
};
globalThis.document = {
    body: { classList: {
        add(name) { bodyClasses.add(name); },
        remove(name) { bodyClasses.delete(name); },
    } },
    addEventListener() {},
    getElementById(id) {
        if (id === 'tree-panel') return panel;
        if (id === 'tree-splitter') return splitter;
        return null;
    },
    querySelector(selector) { return selector === '.main-content' ? mainContent : null; },
};
globalThis.navigator = {};
globalThis.localStorage = {
    getItem(key) { return key === 'sezam-tree-panel-width' ? storedWidth : null; },
    setItem(key, value) { if (key === 'sezam-tree-panel-width') storedWidth = value; },
};
eval(fs.readFileSync(APP_PATH, 'utf8'));
globalThis.SezamTreePanelSplitter.init();
if (mainContent.style['--tree-panel-width'] !== '320px' || splitter.attrs['aria-valuemax'] !== '450') process.exit(1);
handlers.pointerdown({ button: 0, pointerId: 7, preventDefault() {} });
handlers.pointerdown({ button: 0, pointerId: 8, preventDefault() {} });
handlers.pointermove({ pointerId: 8, clientX: 600 });
if (mainContent.style['--tree-panel-width'] !== '320px') process.exit(2);
handlers.pointermove({ pointerId: 7, clientX: 600 });
if (mainContent.style['--tree-panel-width'] !== '450px' || !bodyClasses.has('resizing-tree-panel')) process.exit(3);
handlers.pointerup({ pointerId: 8 });
if (!bodyClasses.has('resizing-tree-panel') || storedWidth !== '320') process.exit(4);
handlers.lostpointercapture({ pointerId: 7 });
if (storedWidth !== '450' || bodyClasses.has('resizing-tree-panel')) process.exit(5);
handlers.keydown({ key: 'ArrowLeft', preventDefault() {} });
if (mainContent.style['--tree-panel-width'] !== '434px' || storedWidth !== '434') process.exit(6);
handlers.keydown({ key: 'Home', preventDefault() {} });
if (mainContent.style['--tree-panel-width'] !== '240px' || storedWidth !== '240') process.exit(7);
handlers.keydown({ key: 'End', preventDefault() {} });
layoutWidth = 800;
windowHandlers.resize();
if (mainContent.style['--tree-panel-width'] !== '360px' || splitter.attrs['aria-valuemax'] !== '360' || splitter.attrs['aria-valuenow'] !== '360') process.exit(8);
""".replace("APP_PATH", app_path)

    result = subprocess.run(
        [node_cmd(), "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr or result.stdout


def test_web_password_policy_and_i18n_behavior():
    i18n_path = json.dumps(str(ROOT / "web/static/js/i18n.js"))
    app_path = json.dumps(str(ROOT / "web/static/js/app.js"))
    script = r"""
const fs = require('fs');
globalThis.window = {
    location: { origin: 'https://example.invalid' },
    addEventListener() {},
};
globalThis.document = { addEventListener() {} };
globalThis.navigator = {};
globalThis.localStorage = { getItem() { return null; }, setItem() {} };
eval(fs.readFileSync(I18N_PATH, 'utf8'));
eval(fs.readFileSync(APP_PATH, 'utf8'));
const policy = globalThis.SezamPasswordPolicy;
const translations = globalThis.SezamTranslations;
const rejected = [
    'abcdefghijklmn!',
    'ABCDEFGHIJKLMN!',
    'Abcdefghijklmn',
    'Abcdefghij!',
    'Abcdefghijklmn ',
];
if (policy.minLength !== 14 || rejected.some((password) => policy.meets(password))) {
    process.exit(1);
}
if (!policy.meets('\u017dlt\u00fdK\u00f4\u0148-Be\u017e\u00ed123') || !policy.meets('Abcdefghijklmn!')) {
    process.exit(2);
}
const defaultKeys = Object.keys(translations.sk).sort().join('\n');
for (const [language, messages] of Object.entries(translations)) {
    if (defaultKeys !== Object.keys(messages).sort().join('\n')) process.exit(4);
    for (const key of ['bootstrap.intro', 'password.requirements', 'error.password_policy', 'vault.search_placeholder', 'vault.resize_tree_panel', 'entry.modal.new', 'audit.title', 'admin.users', 'recovery.title', 'recovery.print_heading', 'share.title', 'share.error.modified']) {
        if (!translations[language][key]) process.exit(3);
    }
}
""".replace("I18N_PATH", i18n_path).replace("APP_PATH", app_path)

    result = subprocess.run(
        [node_cmd(), "-e", script],
        capture_output=True,
        text=True,
        check=False,
    )

    assert result.returncode == 0, result.stderr or result.stdout

    i18n = (ROOT / 'web/static/js/i18n.js').read_text(encoding='utf-8')
    app = (ROOT / 'web/static/js/app.js').read_text(encoding='utf-8')
    index = (ROOT / 'web/templates/index.html').read_text(encoding='utf-8')
    assert app.count("const meta = await apiFetch('/api/meta');") == 2
    # Login uses the account's own KDF params (per-user, from /api/meta).
    assert "const kdfParams = accountKdfParams(meta);" in app
    assert "deriveKEK(passwordForm, argon2Salt, kdfParams, { exact: true })" in app
    assert "const onboardingKdfParams = normalizeKdfParams(meta.argon2_web_params);" in app
    assert "argon2_params: onboardingKdfParams" in app
    assert 'listLanguages' in i18n
    assert 'resolveLanguage' in i18n
    assert '<option value="sk">' not in index
    assert 'data-i18n="vault.no_selection"' in index


def test_all_web_surfaces_use_the_shared_i18n_catalog():
    index = (ROOT / "web/templates/index.html").read_text(encoding="utf-8")
    share = (ROOT / "web/templates/share.html").read_text(encoding="utf-8")
    app = (ROOT / "web/static/js/app.js").read_text(encoding="utf-8")
    share_js = (ROOT / "web/static/js/share.js").read_text(encoding="utf-8")

    assert 'data-i18n="share.title"' in share
    assert 'data-i18n="share.instructions"' in share
    assert 'data-i18n="share.pin_label"' in share
    assert 'data-i18n="share.open"' in share
    assert '/static/css/app.css?v=20261109-1' in share
    assert '/static/js/i18n.js?v=20260724-3' in share
    assert 'data-i18n="audit.ip"' in index
    for hardcoded in (
        "Nastavit Org Recovery",
        "Generovat kusy",
        "Kusy kluca obnovy",
        "Zrusit",
        "Obnovit pristup",
        "Vytvorene:",
        "'(encrypted entry)'",
    ):
        assert hardcoded not in app
    for hardcoded in (
        "PIN je povinný alebo nesprávny.",
        "Načítavam a dešifrujem záznam…",
        "Záznam bol dešifrovaný iba v tomto prehliadači.",
        "Zdieľaný odkaz sa nepodarilo otvoriť.",
    ):
        assert hardcoded not in share_js
    assert "I18N.applyDocument(document, language)" in app
    assert "I18N.applyDocument(document, language)" in share_js


def test_tracked_compose_is_self_contained_and_requires_secrets():
    compose = (ROOT / "compose.yaml").read_text(encoding="utf-8")
    dockerfile = (ROOT / "Dockerfile").read_text(encoding="utf-8")

    assert "sezam-api:" in compose
    assert "sezam-db:" in compose
    assert "SEZAM_DB_PASSWORD:?" in compose
    assert "SEZAM_HMAC_SECRET:?" in compose
    assert "condition: service_healthy" in compose
    assert "sezam-api-data-init:" in compose
    assert "chown -R sezam:sezam /app/data" in compose
    assert "condition: service_completed_successfully" in compose
    assert "${SEZAM_DB_CONTAINER_NAME:-sezam-db}" in compose
    assert "${SEZAM_API_CONTAINER_NAME:-sezam-api}" in compose
    assert "--require-hashes" in dockerfile
    assert 'USER sezam' in dockerfile
    # Review #12: behind the reverse proxy each client keeps its own IP.
    assert '"--proxy-headers"' in dockerfile



def _init(tmp_path: Path, refuses: str = "nothing") -> tuple[int, list[str]]:
    """Runs what compose.yaml runs before the server, on directories here and
    with a chown that only writes down what it was asked for: exit code, paths."""
    import yaml

    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    shell, option, script = compose["services"]["sezam-api-data-init"]["command"]
    (tmp_path / "bin").mkdir(exist_ok=True)
    chown = tmp_path / "bin" / "chown"
    chown.write_text(f"""#!/bin/sh
echo "$(pwd): $*" >> {tmp_path}/asked
case "$(pwd) $*" in *{refuses}*) echo "chown: Read-only file system" >&2; exit 1;; esac
""")
    chown.chmod(0o755)
    (tmp_path / "asked").write_text("")
    done = subprocess.run([shell, option, script.replace("/app/", f"{tmp_path}/app/")], check=False,
                          env={"PATH": f"{tmp_path}/bin:/usr/bin:/bin"}, cwd="/")
    return done.returncode, (tmp_path / "asked").read_text().splitlines()


def test_the_backups_never_stop_the_server_and_a_shared_directory_keeps_its_files(tmp_path):
    """Review of 316fb50: a disk that was read-only kept the server from starting,
    and everything in a directory with other files got a new owner."""
    app = tmp_path / "app"
    (app / "data").mkdir(parents=True)
    (app / "backups" / "photos").mkdir(parents=True)
    ours = ("sezam-20260101T000000Z.sql.gz", "sezam-20260102T000000Z-before-upgrade.sql.gz", "team-changes.log")
    for name in (*ours, "notes.txt", "photos/sezam-20260101T000000Z.sql.gz"):
        (app / "backups" / name).write_text("x")
        (app / "backups" / name).chmod(0o644)
    code, asked = _init(tmp_path)
    assert code == 0
    data, directory, files = asked
    assert data.endswith(f"-R sezam:sezam {app}/data") and directory == f"{app}/backups: sezam:sezam ."
    assert sorted(files.split()[2:]) == [f"./{name}" for name in ours]
    modes = {p.relative_to(app / "backups").as_posix(): p.stat().st_mode & 0o777
             for p in (app / "backups").rglob("*") if p.is_file()}
    assert modes == {name: 0o600 for name in ours} | {"notes.txt": 0o644, "photos/sezam-20260101T000000Z.sql.gz": 0o644}
    assert app.joinpath("backups").stat().st_mode & 0o022 == 0

    assert _init(tmp_path, refuses="app/backups")[0] == 0
    (app / "backups").rename(app / "gone")
    assert _init(tmp_path)[0] == 0
    assert _init(tmp_path, refuses="app/data")[0] != 0  # without its own data it cannot run


def test_forwarded_for_is_trusted_only_from_the_own_network_gateway():
    """Review 2052248: 172.16.0.0/12 trusted every Docker container, so any
    of them could spoof X-Forwarded-For (PIN limits, audit IPs)."""
    import ipaddress
    import re

    import yaml

    compose = yaml.safe_load((ROOT / "compose.yaml").read_text(encoding="utf-8"))
    api = compose["services"]["sezam-api"]
    default = re.fullmatch(
        r"\$\{SEZAM_FORWARDED_ALLOW_IPS:-([^}]*)\}",
        api["environment"]["FORWARDED_ALLOW_IPS"],
    ).group(1)
    trusted = ipaddress.ip_address(default)  # one address, not a range

    assert api["networks"] == ["sezam-net"]
    (ipam,) = compose["networks"]["sezam-net"]["ipam"]["config"]
    assert trusted == ipaddress.ip_address(ipam["gateway"])
    assert trusted in ipaddress.ip_network(ipam["subnet"])


def test_docker_context_excludes_generated_and_conventional_private_keys():
    patterns = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    assert {"jwt_key.bin", "*.key", "*.pem", "*.p8", "*.p12", "*.pfx", ".env*"} <= set(patterns)


def test_generated_and_conventional_private_keys_are_git_ignored():
    secret_paths = [
        "jwt_key.bin",
        ".env",
        ".env.production",
        "signing.key",
        "signing.pem",
        "signing.p8",
        "signing.p12",
        "signing.pfx",
    ]
    for secret_path in secret_paths:
        result = subprocess.run(
            ["git", "check-ignore", "--quiet", secret_path],
            cwd=ROOT,
            check=False,
        )
        assert result.returncode == 0, secret_path
