"""The phone as a device of the state machine (review 10 section 6, section 7
point 4): mobile/test/phone_device_test.dart, the unmodified app services in
one long `flutter test`, driven one command at a time through files.

``PhoneDevice(url, work).do("create_entry", parent=..., name=..., value=...)``
returns ``{"error": str | None, "view": {...}}``; an error starting with
``threw:`` is a programming error of the phone, ``refused:`` an exception it
raised on purpose.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
from pathlib import Path

from tests.test_cross_client_password_change import MOBILE, _mobile_build_lock

PHONE_TEST = "test/phone_device_test.dart"


def flutter() -> str | None:
    return shutil.which("flutter")


class PhoneDevice:
    def __init__(self, url: str, work: Path, timeout: float = 600):
        self.work = work
        self.timeout = timeout
        self.n = 0
        (work / "app").mkdir(parents=True, exist_ok=True)
        self.log_path = work / "flutter.log"
        env = {**os.environ, "SEZAM_X3_SERVER": url, "SEZAM_X3_DIR": str(work)}
        self._log = open(self.log_path, "w", encoding="utf-8")
        # The build is the part two flutter runs must not share; the first
        # answer comes once the test runs.
        with _mobile_build_lock():
            self.proc = subprocess.Popen(
                [flutter(), "test", "--reporter", "expanded", PHONE_TEST], cwd=MOBILE, env=env,
                stdout=self._log, stderr=subprocess.STDOUT, start_new_session=os.name != "nt",
            )
            self.first = self.do("view")

    def _output(self) -> str:
        return self.log_path.read_text(encoding="utf-8", errors="replace")[-4000:]

    def do(self, action: str, **step) -> dict:
        n, self.n = self.n, self.n + 1
        tmp = self.work / f"cmd{n}.json.tmp"
        tmp.write_text(json.dumps({"action": action, **step}), encoding="utf-8")
        tmp.replace(self.work / f"cmd{n}.json")
        if action == "quit":
            return {"error": None, "view": {}}
        answer = self.work / f"res{n}.json"
        deadline = time.monotonic() + self.timeout
        while not answer.exists():
            assert self.proc.poll() is None, f"the phone ended at {action}:\n{self._output()}"
            assert time.monotonic() < deadline, f"the phone never answered {action}:\n{self._output()}"
            time.sleep(0.05)
        while True:
            try:
                return json.loads(answer.read_text(encoding="utf-8"))
            except PermissionError:
                # Windows: a scanner may hold the just-renamed file for a moment.
                assert time.monotonic() < deadline, f"the phone's answer to {action} stays locked"
                time.sleep(0.05)

    def close(self) -> str:
        if self.proc.poll() is None:
            self.do("quit")
            try:
                self.proc.wait(timeout=120)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                self.proc.wait(timeout=30)
        self._log.close()
        return self._output()
