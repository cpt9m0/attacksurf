"""Upload to the disposable prod-profile stack and wait for persisted, redacted evidence."""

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
from attacksurf.infra.db.models import Evidence, Finding, Membership, User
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
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        with Session(engine) as db:
            data = db.scalar(
                select(Evidence.data)
                .join(Finding, Evidence.finding_id == Finding.id)
                .where(
                    Evidence.org_id == org_id,
                    Finding.org_id == org_id,
                    Finding.rule_id == "code.secrets.aws_access_key",
                )
            )
        if data is not None:
            evidence = json.dumps(data)
            assert dummy not in evidence, "raw secret was persisted"
            assert hashlib.sha256(dummy.encode()).hexdigest() not in evidence, (
                "raw digest was persisted"
            )
            assert data.get("preview") == f"{dummy[:4]}…{dummy[-4:]}", "expected a redacted preview"
            print("Production sandbox smoke: upload produced a redacted finding")
            return
        time.sleep(1)
    raise AssertionError("production analysis produced no AWS finding before the deadline")


if __name__ == "__main__":
    main()
