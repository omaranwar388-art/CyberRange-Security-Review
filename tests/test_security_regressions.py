import pytest
from app import app


@pytest.fixture
def client(tmp_path):
    db_path = tmp_path / "test_cyberrange.sqlite"
    upload_dir = tmp_path / "uploads"
    upload_dir.mkdir()
    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret-key-for-ci",
        DATABASE=str(db_path),
        UPLOAD_FOLDER=str(upload_dir),
    )
    with app.test_client() as test_client:
        yield test_client


def login_as(client, identity, password):
    return client.post(
        "/login",
        data={"identity": identity, "password": password},
        follow_redirects=True,
    )


def test_vuln_01_profile_mass_assignment_blocked(client):
    login_as(client, "maya", "MayaPass!2026")
    res = client.post(
        "/profile",
        data={"email": "maya@cyberrange.local", "role": "admin"},
        follow_redirects=True,
    )
    assert res.status_code == 200
    me = client.get("/api/me").get_json()
    assert me["role"] == "player"
    manage_res = client.get("/manage")
    assert manage_res.status_code == 403
