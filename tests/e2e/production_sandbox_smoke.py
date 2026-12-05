"""Upload to the disposable prod-profile stack and verify all archive scanners finish."""

import hashlib
import io
import json
import re
import secrets
import time
import zipfile

from flask.testing import FlaskClient
from sqlalchemy import select
from sqlalchemy.orm import Session

from attacksurf.app import create_app
from attacksurf.config import get_settings
from attacksurf.domain.scans import ScanStatus
from attacksurf.infra.db.models import Evidence, Finding, Membership, Scan, User
from attacksurf.infra.db.session import create_db_engine

BASE_URL = "https://localhost"
EMAIL = "sandbox-smoke@example.com"


def csrf(client: FlaskClient, path: str) -> str:
    page = client.get(path, base_url=BASE_URL)
    match = re.search(r'name="csrf_token" value="([^"]+)"', page.get_data(as_text=True))
    assert page.status_code == 200, f"GET {path} returned {page.status_code}"
    assert match is not None, f"no form at {path}"
    return match.group(1)


def main() -> None:
    client = create_app().test_client()
    result = client.post(
        "/signup",
        base_url=BASE_URL,
        headers={"Referer": f"{BASE_URL}/signup"},
        data={
            "email": EMAIL,
            "password": secrets.token_urlsafe(24),
            "csrf_token": csrf(client, "/signup"),
        },
    )
    assert result.status_code == 302, f"signup failed: {result.status_code}"

    dummy = "AKIA" + "".join(secrets.choice("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567") for _ in range(16))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("src/config.py", f'AWS_ACCESS_KEY_ID = "{dummy}"\n')
        zf.writestr(
            "src/app.py",
            (
                "def query(cursor, uid):\n"
                '    cursor.execute(f"SELECT * FROM users WHERE id = {uid}")\n'
            ),
        )
        zf.writestr("Dockerfile", "FROM ubuntu:24.04\nUSER root\n")
        zf.writestr("requirements.txt", "requests==2.31.0\n")
    archive.seek(0)
    response = client.post(
        "/assets/upload",
        base_url=BASE_URL,
        headers={"Referer": f"{BASE_URL}/assets"},
        data={"archive": (archive, "smoke.zip"), "csrf_token": csrf(client, "/assets")},
    )
    assert response.status_code in {302, 303}, f"upload failed: {response.status_code}"

    engine = create_db_engine(get_settings())
    with Session(engine) as db:
        org_id = db.scalars(
            select(Membership.org_id)
            .join(User, Membership.user_id == User.id)
            .where(User.email == EMAIL)
        ).one()
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        with Session(engine) as db:
            status = db.scalars(select(Scan.status).where(Scan.org_id == org_id)).one()
            assert status not in (ScanStatus.FAILED, ScanStatus.CANCELLED), status
            if status != ScanStatus.COMPLETED:
                findings = {}
            else:
                findings = dict(
                    db.execute(
                        select(Finding.rule_id, Evidence.data)
                        .join(Finding, Evidence.finding_id == Finding.id)
                        .where(Evidence.org_id == org_id, Finding.org_id == org_id)
                    )
                    .tuples()
                    .all()
                )
        if status == ScanStatus.COMPLETED:
            assert "code.docker.root_user" in findings, "missing config finding"
            assert "code.deps.vulnerable" in findings, "missing dependency finding"
            assert "code.sast.sql_injection" in findings, "missing SAST finding"
            data = findings["code.secrets.aws_access_key"]
            evidence = json.dumps(data)
            assert dummy not in evidence, "raw secret was persisted"
            assert hashlib.sha256(dummy.encode()).hexdigest() not in evidence, (
                "raw digest was persisted"
            )
            assert data.get("preview") == f"{dummy[:4]}…{dummy[-4:]}", "expected a redacted preview"
            print(
                "Production sandbox smoke: scan completed with secret, config, deps, SAST findings"
            )
            return
        time.sleep(1)
    raise AssertionError("production archive scan did not complete before the deadline")


if __name__ == "__main__":
    main()
