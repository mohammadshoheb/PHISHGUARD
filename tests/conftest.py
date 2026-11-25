import os
import re
import tempfile
from pathlib import Path

import pytest

from app import create_app
from app.extensions import db
from app.models.user import User
from app.services.seed_service import seed_reference_data


@pytest.fixture()
def app():
    tmp_dir = tempfile.TemporaryDirectory()
    tmp_path = Path(tmp_dir.name)
    os.environ["PHISHGUARD_MASTER_KEY"] = ""

    test_app = create_app("testing")
    test_app.config.update(
        TESTING=True,
        INSTANCE_DIR=tmp_path / "instance",
        ARTIFACTS_DIR=tmp_path / "artifacts",
        ATTACHMENTS_DIR=tmp_path / "attachments",
        REPORTS_DIR=tmp_path / "reports",
        MASTER_KEY_PATH=tmp_path / "instance" / ".master.key",
    )
    for key in ("INSTANCE_DIR", "ARTIFACTS_DIR", "ATTACHMENTS_DIR", "REPORTS_DIR"):
        Path(test_app.config[key]).mkdir(parents=True, exist_ok=True)

    with test_app.app_context():
        db.drop_all()
        db.create_all()
        seed_reference_data()
        yield test_app
        db.session.remove()
        db.drop_all()

    tmp_dir.cleanup()


@pytest.fixture()
def client(app):
    return app.test_client()


@pytest.fixture()
def users(app):
    with app.app_context():
        admin = User(username="admin", email="admin@phishguard.local", full_name="Admin User", role=User.ROLE_ADMIN, is_active=True)
        admin.set_password("AdminPass123!")
        analyst = User(username="analyst", email="analyst@phishguard.local", full_name="SOC Analyst", role=User.ROLE_ANALYST, is_active=True)
        analyst.set_password("AnalystPass123!")
        readonly = User(username="viewer", email="viewer@phishguard.local", full_name="Readonly Viewer", role=User.ROLE_READONLY, is_active=True)
        readonly.set_password("ViewerPass123!")
        db.session.add_all([admin, analyst, readonly])
        db.session.commit()
        return {"admin": admin.id, "analyst": analyst.id, "readonly": readonly.id}


def extract_csrf(html_bytes: bytes) -> str:
    text = html_bytes.decode("utf-8", errors="ignore")
    m = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', text)
    return m.group(1) if m else ""


def login_as(client, username: str, password: str):
    resp = client.get("/auth/login")
    token = extract_csrf(resp.data)
    return client.post(
        "/auth/login",
        data={"username": username, "password": password, "csrf_token": token},
        follow_redirects=True,
    )
