import sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path: sys.path.insert(0,str(ROOT))


def post_investigate(client, data=None, **kwargs):
    # Load a form first so Flask creates the session-bound CSRF token.
    client.get("/new")
    with client.session_transaction() as session:
        token = session["_csrf_token"]
    payload = dict(data or {})
    payload["_csrf_token"] = token
    return client.post("/investigate", data=payload, **kwargs)
