"""Which commit's `scripts/deploy.sh` performs a deploy: real git repositories, stubbed Docker."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(
    GIT is None or not (ROOT / "scripts/deploy.sh").is_file(),
    reason="host-side deployment tests need git and the checkout's scripts/",
)
STRICT_MODE = "set -eEuo pipefail\n"


class _Host:
    """A production checkout on `old`, which is live, with `new` waiting on origin/main.

    Both commits carry the real deploy script, tagged so that the Docker stub records which
    commit's script started each `compose up`.
    """

    def __init__(self, tmp_path: Path) -> None:
        self.origin = tmp_path / "origin"
        self.app = tmp_path / "app"
        self.state = tmp_path / "state"
        self.calls = tmp_path / "compose-up.log"
        self.fail_up = tmp_path / "fail-next-up"
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        self._write_stub(bin_dir / "id", "echo 0")
        self._write_stub(
            bin_dir / "docker",
            f"""case "$*" in
  *"config --services"*) printf 'web\\ncaddy\\nmigrate\\n' ;;
  *" ps -q web") echo web-1 ;;
  inspect*) echo attacksurf-web:previous ;;
  *" up -d "*)
    echo "$SCRIPT_VERSION" >>'{self.calls}'
    if [ -e '{self.fail_up}' ]; then rm '{self.fail_up}'; exit 1; fi ;;
esac""",
        )
        self.env = {
            "PATH": f"{bin_dir}:{os.environ['PATH']}",
            "HOME": str(tmp_path),
            "GIT_CONFIG_NOSYSTEM": "1",
            "APP_DIR": str(self.app),
            "REPO_URL": str(self.origin),
            "STATE_DIR": str(self.state),
            "HEALTH_ATTEMPTS": "1",
            "HEALTH_DELAY": "0",
        }

        self.git(tmp_path, "init", "--quiet", "--initial-branch=main", str(self.origin))
        (self.origin / "scripts").mkdir()
        (self.origin / ".gitignore").write_text("deploy/attacksurf.env\n", encoding="utf-8")
        self.old = self.commit("old")
        self.git(tmp_path, "clone", "--quiet", str(self.origin), str(self.app))
        self.new = self.commit("new")
        (self.app / "deploy").mkdir()
        (self.app / "deploy/attacksurf.env").touch()
        self.record_deployed(self.old)

    @staticmethod
    def _write_stub(path: Path, body: str) -> None:
        path.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
        path.chmod(0o755)

    def git(self, cwd: Path, *args: str) -> str:
        assert GIT is not None
        identity = ["-c", "user.name=test", "-c", "user.email=test@example.invalid"]
        result = subprocess.run(  # noqa: S603 (local repositories under tmp_path)
            [GIT, *identity, *args],
            cwd=cwd,
            env=self.env,
            capture_output=True,
            text=True,
            check=True,
        )
        return result.stdout.strip()

    def commit(self, version: str, *, tag_script: str | None = None) -> str:
        script = (ROOT / "scripts/deploy.sh").read_text(encoding="utf-8")
        assert STRICT_MODE in script
        tag = f"export SCRIPT_VERSION={tag_script or version}\n"
        path = self.origin / "scripts/deploy.sh"
        path.write_text(script.replace(STRICT_MODE, STRICT_MODE + tag), encoding="utf-8")
        path.chmod(0o755)
        (self.origin / "compose.prod.yaml").write_text(f"# {version}\n", encoding="utf-8")
        self.git(self.origin, "add", "--all")
        self.git(self.origin, "commit", "--quiet", "--message", version)
        return self.git(self.origin, "rev-parse", "HEAD")

    def record_deployed(self, sha: str) -> None:
        self.state.mkdir(exist_ok=True)
        (self.state / "deployed-sha").write_text(f"{sha}\n", encoding="utf-8")

    def deploy(self, *args: str) -> subprocess.CompletedProcess[str]:
        """Run the script in the checkout, as the systemd unit does."""
        return subprocess.run(  # noqa: S603 (stubbed Docker, temporary checkout)
            [str(self.app / "scripts/deploy.sh"), *args],
            env=self.env,
            capture_output=True,
            text=True,
            check=False,
        )

    def head(self) -> str:
        return self.git(self.app, "rev-parse", "HEAD")

    def deployed(self) -> str:
        return (self.state / "deployed-sha").read_text(encoding="utf-8").strip()

    def up_versions(self) -> list[str]:
        return self.calls.read_text(encoding="utf-8").split()


def test_retry_after_a_rollback_deploys_with_the_target_commits_script(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    host.fail_up.touch()
    failed = host.deploy()
    assert failed.returncode != 0
    assert host.head() == host.old, "the rollback leaves the previous commit checked out"
    host.calls.unlink()

    retry = host.deploy()

    assert retry.returncode == 0, retry.stderr
    assert host.up_versions() == ["new"]
    assert host.head() == host.deployed() == host.new


def test_deploying_an_older_commit_uses_that_commits_script(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    assert host.deploy().returncode == 0
    host.calls.unlink()

    result = host.deploy(host.old)

    assert result.returncode == 0, result.stderr
    assert host.up_versions() == ["old"]
    assert host.head() == host.deployed() == host.old


def test_deploy_does_not_hand_over_when_the_script_is_unchanged(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    assert host.deploy().returncode == 0
    newest = host.commit("compose-only", tag_script="new")

    result = host.deploy()

    assert result.returncode == 0, result.stderr
    assert "handing over" not in result.stdout
    assert host.deployed() == newest


def test_a_dirty_checkout_is_refused_before_the_target_script_runs(tmp_path: Path) -> None:
    host = _Host(tmp_path)
    with (host.app / "compose.prod.yaml").open("a", encoding="utf-8") as compose:
        compose.write("# edited on the host\n")

    result = host.deploy()

    assert result.returncode != 0
    assert "is dirty" in result.stderr
    assert "handing over" not in result.stdout
    assert host.head() == host.old
    assert not host.calls.exists()
