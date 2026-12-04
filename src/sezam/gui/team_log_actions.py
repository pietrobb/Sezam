"""The Team dialog's team log actions (review f474fc4 R18-M2).

An organisation an older server made has members and no team log; only the
CLI founded it ('sezam team-log init') and trusted it ('sezam team-log
confirm-founder'). The questions are asked here, on the GUI thread; the
founding runs on the network thread with the answers already given, and signs
only the plan the admin saw.
"""

from __future__ import annotations

from PySide6.QtWidgets import QInputDialog, QMessageBox

from .background import run_in_background

TITLE = "Start Team Log"


def start_team_log(owner, vault, get_client, done=lambda: None) -> None:
    """Admin: found the log of the organisation as it is now."""
    from ..vault.team_migration import found_team_log, plan_lines

    answers: dict[str, str] = {}  # user id -> the fingerprint confirmed ("" if not)

    def failed(exc):
        QMessageBox.critical(owner, TITLE, f"The team log was not started: {exc}")

    def dry_run():
        asked: dict[str, str] = {}
        shown = []

        def confirm(user_id, fingerprint):
            if user_id in answers:
                return answers[user_id] == fingerprint
            asked[user_id] = fingerprint
            return False

        try:
            found_team_log(vault, get_client(), confirm, confirm_plan=lambda plan: shown.append(plan) and False)
        except RuntimeError:
            if not shown:
                raise
        return asked, shown[0]

    def planned(outcome):
        asked, plan = outcome
        if asked:
            for user_id, fingerprint in asked.items():
                reply = QMessageBox.question(
                    owner, TITLE,
                    f"Key fingerprint of account {user_id}:\n{fingerprint}\n\n"
                    "Does it match the fingerprint the member's device shows? "
                    "Compare it in person or by phone.",
                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
                )
                answers[user_id] = fingerprint if reply == QMessageBox.Yes else ""
            run_in_background(owner, dry_run, planned, failed)
            return
        reply = QMessageBox.question(
            owner, TITLE, "\n".join(plan_lines(vault, plan)) + "\n\nSign these members and rights?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.No,
        )
        if reply != QMessageBox.Yes:
            return

        def sign():
            return found_team_log(
                vault, get_client(), lambda user_id, fingerprint: answers.get(user_id) == fingerprint,
                confirm_plan=lambda now: now == plan,
            )

        run_in_background(owner, sign, signed, failed)

    def signed(result):
        lines = [f"Team log started: {len(result.members)} member(s), {len(result.folders)} shared folder(s)."]
        lines += [f"Not added (key not confirmed): {user_id}" for user_id in result.unconfirmed]
        if result.hidden:
            lines.append(f"{len(result.hidden)} item(s) hidden until their author gets write access.")
        lines.append(
            "Each member now confirms your fingerprint on their device (Team → Confirm Founder, "
            f"or 'sezam team-log confirm-founder'):\n{vault.keypair.fingerprint}"
        )
        QMessageBox.information(owner, TITLE, "\n".join(lines))
        done()

    run_in_background(owner, dry_run, planned, failed)


def confirm_founder_dialog(owner, vault, get_client) -> None:
    """Member: trust the log once the founder's fingerprint matches theirs."""
    from ..vault.team_migration import confirm_founder

    fingerprint, ok = QInputDialog.getText(
        owner, "Confirm Founder",
        "The team log founder's key fingerprint, as their device shows it\n"
        "(compare it in person or by phone, not by mail or chat):",
    )
    if not ok or not fingerprint.strip():
        return
    run_in_background(
        owner,
        lambda: confirm_founder(vault, get_client(), fingerprint),
        lambda _result: QMessageBox.information(
            owner, "Confirm Founder",
            "The team log is trusted on this device. Sync to open the folders shared with you.",
        ),
        lambda exc: QMessageBox.critical(owner, "Confirm Founder", str(exc)),
    )
