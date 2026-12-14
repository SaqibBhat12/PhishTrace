import re

import app as app_module


def _app(tmp_path, **overrides):
    values = {
        "TESTING": True,
        "DATABASE_PATH": str(tmp_path / "phase6.sqlite3"),
        "REPORT_DIR": str(tmp_path / "reports"),
        "SECRET_KEY": "phase6-test-secret",
    }
    values.update(overrides)
    return app_module.create_app(values)


def test_investigation_post_requires_session_csrf_token(tmp_path):
    client = _app(tmp_path).test_client()
    rejected = client.post("/investigate", data={"url": "ftp://example.com"})
    assert rejected.status_code == 400
    assert b"CSRF token" in rejected.data


def test_investigation_forms_issue_csrf_and_session_cookie_flags(tmp_path):
    client = _app(tmp_path).test_client()
    response = client.get("/new")
    assert response.status_code == 200
    assert re.search(rb'name="_csrf_token" value="[A-Za-z0-9_-]{40,}"', response.data)
    cookie = response.headers.get("Set-Cookie", "")
    assert "HttpOnly" in cookie
    assert "SameSite=Lax" in cookie
    with client.session_transaction() as session:
        token = session["_csrf_token"]
    denied = client.post("/investigate", data={"url": "ftp://example.com", "_csrf_token": "wrong"})
    assert denied.status_code == 400
    accepted = client.post("/investigate", data={"url": "ftp://example.com", "_csrf_token": token}, follow_redirects=True)
    assert accepted.status_code == 200
    assert b"Only HTTP and HTTPS URLs are supported" in accepted.data
