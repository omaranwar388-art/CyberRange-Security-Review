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


def test_vuln_02_login_sqli_blocked(client):
    res = client.post(
        "/login",
        data={"identity": "' OR 1=1 --", "password": "wrong"},
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Invalid credentials." in res.data
    assert b"SELECT" not in res.data
    assert client.get("/manage").status_code in (302, 401, 403)


def test_vuln_03_no_hardcoded_secret_key():
    with open("app.py", "r", encoding="utf-8") as f:
        source = f.read()
    assert "cyberrange-dev-secret-change-me" not in source
    assert app.config["SECRET_KEY"] != "cyberrange-dev-secret-change-me"
    assert len(app.config["SECRET_KEY"]) >= 24
    assert app.config.get("SESSION_COOKIE_HTTPONLY") is True
    assert app.config.get("SESSION_COOKIE_SAMESITE") == "Lax"

def test_vuln_04_path_traversal_blocked(client):
    client.post("/login", data={"identity": "maya", "password": "MayaPass!2026"})
    res = client.get("/challenge-file/../../app.py")
    assert res.status_code in (400, 403, 404)
    assert b"SECRET_KEY" not in res.data
    assert b"Flask(__name__)" not in res.data

import io
import os


def test_vuln_05_unrestricted_file_upload_blocked(client):
    with client.session_transaction() as sess:
        sess["user_id"] = 1
        sess["username"] = "admin"
        sess["role"] = "admin"
    data = {
        "title": "Malicious Test",
        "category": "web",
        "description": "test",
        "points": "100",
        "flag": "FLAG{test}",
        "file": (io.BytesIO(b"print('pwned')"), "shell.py"),
    }
    res = client.post(
        "/manage/new",
        data=data,
        content_type="multipart/form-data",
        follow_redirects=True,
    )
    assert res.status_code == 200
    assert b"Invalid file type" in res.data
    assert not os.path.exists(os.path.join(app.config["UPLOAD_FOLDER"], "shell.py"))

def test_vuln_06_search_sqli_blocked(client):
    login_as(client, "maya", "MayaPass!2026")
    payload = "' UNION SELECT 1, password_hash, 'x', 1 FROM users --"
    res = client.get("/search", query_string={"q": payload})
    assert res.status_code == 200
    assert b"scrypt:" not in res.data
    assert b"pbkdf2:" not in res.data
    assert b"Team Spirit" not in res.data


def test_vuln_07_idor_and_flag_leak_blocked(client):
    login_as(client, "maya", "MayaPass!2026")
    comp_res = client.get("/competition/1")
    assert comp_res.status_code == 200
    assert b"Team Spirit" not in comp_res.data
    assert b"The Scorekeeper" not in comp_res.data
    assert client.get("/challenge/3").status_code in (403, 404)
    assert client.get("/api/challenge/3").status_code in (403, 404)
    api_ch1 = client.get("/api/challenge/1")
    assert api_ch1.status_code == 200
    assert "flag_hash" not in api_ch1.get_json()
    assert client.get("/team/2").status_code == 403
    assert client.get("/api/team/2/activity").status_code == 403
    own_act = client.get("/api/team/1/activity")
    assert own_act.status_code == 200
    for item in own_act.get_json():
        assert "submitted_flag" not in item
def test_vuln_08_duplicate_flag_submission_blocked(client):
    login_as(client, "maya", "MayaPass!2026")
    res1 = client.post(
        "/submit/1",
        data={"flag": "flag{cookie_crumbs}"},
        follow_redirects=True,
    )
    assert res1.status_code == 200
    assert b"Correct flag! Points added." in res1.data
    res2 = client.post(
        "/submit/1",
        data={"flag": "flag{cookie_crumbs}"},
        follow_redirects=True,
    )
    assert res2.status_code == 200
    assert b"already solved" in res2.data
    lb = client.get("/leaderboard/1").data.decode("utf-8")
    assert "<td>NullPointers</td><td>100</td>" in lb
    assert "<td>NullPointers</td><td>200</td>" not in lb

def test_vuln_09_xss_and_ssti_blocked(client):
    login_as(client, "admin", "AdminPass!2026")
    client.post(
        "/manage/announcement",
        data={"title": "<script>alert(1)</script>", "body": "{{7*7}}"},
        follow_redirects=True,
    )
    dash = client.get("/dashboard")
    assert dash.status_code == 200
    assert b"<script>alert(1)</script>" not in dash.data
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in dash.data
    assert b"<div>{{7*7}}</div>" in dash.data
    assert b"<div>49</div>" not in dash.data

    search_res = client.get("/search", query_string={"q": "<img src=x onerror=alert(1)>{{7*7}}"})
    assert search_res.status_code == 200
    assert b"<img src=x onerror=alert(1)>" not in search_res.data
    assert b"{{7*7}}" in search_res.data
    assert b">49<" not in search_res.data

import re


def test_vuln_10_csrf_protection_enforced(client):
    app.config["ENFORCE_CSRF_IN_TESTS"] = True
    try:
        login_page = client.get("/login").data.decode("utf-8")
        match = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', login_page)
        assert match is not None
        token = match.group(1)

        login_res = client.post(
            "/login",
            data={"identity": "maya", "password": "MayaPass!2026", "csrf_token": token},
            follow_redirects=True,
        )
        assert login_res.status_code == 200

        no_csrf = client.post(
            "/profile",
            data={"email": "attacker@evil.local"},
        )
        assert no_csrf.status_code == 403

        bad_csrf = client.post(
            "/team/join",
            data={"team_id": "2", "invite_code": "PACKET-2026", "csrf_token": "forged-token"},
        )
        assert bad_csrf.status_code == 403

        prof_page = client.get("/profile").data.decode("utf-8")
        prof_token = re.search(r'name="csrf_token"\s+value="([0-9a-f]+)"', prof_page).group(1)
        valid_res = client.post(
            "/profile",
            data={"email": "maya@cyberrange.local", "csrf_token": prof_token},
            follow_redirects=True,
        )
        assert valid_res.status_code == 200
        assert b"Profile updated." in valid_res.data
    finally:
        app.config["ENFORCE_CSRF_IN_TESTS"] = False