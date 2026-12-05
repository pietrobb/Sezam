"""Review 11 part 5.6 (R11-P2-6f, W6): the page's asset versions follow the
files on disk. _web_shell was lru_cached by the template's name, so a worker
that served the page once kept naming the old ?v= of every asset after a
deploy replaced the files without a restart: the new app.js under the old
URL, which a browser holding the old one never fetched again (the c78fd19
bug the versions were made to end)."""

from __future__ import annotations

import hashlib

from server.app import main


def _version(html: str, ref: str) -> str:
    return html.split(f'src="{ref}?v=', 1)[1].split('"', 1)[0]


def test_a_changed_asset_gets_a_new_version_without_a_restart(tmp_path, monkeypatch):
    (tmp_path / "templates").mkdir()
    (tmp_path / "static" / "js").mkdir(parents=True)
    asset = tmp_path / "static" / "js" / "app.js"
    asset.write_text("one", encoding="utf-8")
    (tmp_path / "templates" / "r11_shell.html").write_text(
        '<script src="/static/js/app.js"></script>', encoding="utf-8"
    )
    monkeypatch.setattr(main, "_WEB_ROOT", tmp_path)

    first = _version(main._web_shell("r11_shell.html"), "/static/js/app.js")
    assert first == hashlib.sha256(b"one").hexdigest()[:16]
    asset.write_text("two, longer", encoding="utf-8")
    second = _version(main._web_shell("r11_shell.html"), "/static/js/app.js")
    assert second == hashlib.sha256(b"two, longer").hexdigest()[:16]


def test_a_changed_template_is_served_without_a_restart(tmp_path, monkeypatch):
    (tmp_path / "templates").mkdir()
    page = tmp_path / "templates" / "r11_page.html"
    page.write_text("<p>old</p>", encoding="utf-8")
    monkeypatch.setattr(main, "_WEB_ROOT", tmp_path)

    assert main._web_shell("r11_page.html") == "<p>old</p>"
    page.write_text("<p>new page</p>", encoding="utf-8")
    assert main._web_shell("r11_page.html") == "<p>new page</p>"
