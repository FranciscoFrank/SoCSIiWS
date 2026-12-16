"""Lab 6: training mini session server (localhost only).

Run:
    python sessions_app.py --mode insecure                       # task 2: sid without flags, logout only in the browser
    python sessions_app.py --mode httponly                       # task 3: same sid, but HttpOnly
    python sessions_app.py --mode httponly --logout client       # task 4 "before": logout does not kill the server session
    python sessions_app.py --mode httponly --logout server --rotate   # task 4 "after": proper logout + rotation
    python sessions_app.py --mode host --logout server --rotate  # task 5: __Host-sid with the full set of flags
    python sessions_app.py --mode host_bad                       # task 5: __Host-sid + Domain -> rejected by the browser

Open strictly http://localhost:5000 (not 127.0.0.1).
"""
import argparse
import html
import secrets

from flask import Flask, make_response, redirect, request

ap = argparse.ArgumentParser()
ap.add_argument("--mode", choices=["insecure", "httponly", "host", "host_bad"], default="insecure")
ap.add_argument("--logout", choices=["client", "server"], default=None,
                help="client = only delete the cookie in the browser; server = also destroy the session on the server")
ap.add_argument("--rotate", action="store_true", help="issue a new sid right after login")
ap.add_argument("--port", type=int, default=5000)
ARGS = ap.parse_args()
if ARGS.logout is None:
    ARGS.logout = "client" if ARGS.mode == "insecure" else "server"

app = Flask(__name__)
SESSIONS = {}  # sid -> login (None = anonymous session before login)
COOKIE = "__Host-sid" if ARGS.mode in ("host", "host_bad") else "sid"


def short(v):
    return (v[:8] + "…") if v else "—"


def set_sid(resp, sid):
    """Sets the cookie with attributes according to the mode."""
    if ARGS.mode == "insecure":
        resp.set_cookie("sid", sid)  # no flags
    elif ARGS.mode == "httponly":
        resp.set_cookie("sid", sid, httponly=True)
    elif ARGS.mode == "host":
        resp.set_cookie("__Host-sid", sid,
                        secure=True,      # HTTPS only (the browser treats localhost as secure)
                        httponly=True,    # not visible to JavaScript
                        samesite="Lax",   # not sent from other sites
                        path="/")         # prefix requirement; no domain= on purpose
    else:  # host_bad: breaks the prefix contract, has a Domain attribute
        resp.headers.add("Set-Cookie",
                         f"__Host-sid={sid}; Domain=localhost; Path=/; Secure; HttpOnly; SameSite=Lax")
    return resp


def page(title, body):
    banner = (f"mode: <b>{ARGS.mode}</b> · logout: <b>{ARGS.logout}</b> · "
              f"rotation after login: <b>{'yes' if ARGS.rotate else 'no'}</b> · cookie: <b>{COOKIE}</b>")
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Lab 6 · {title}</title>
<style>body{{font:16px system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 16px}}
.b{{background:#eef;padding:8px 12px;border-radius:6px;font-size:13px}}
.ok{{color:#070}}.bad{{color:#b00}} input,button{{font:inherit;padding:6px 10px;margin:4px 0}}
code{{background:#f4f4f4;padding:2px 6px;border-radius:4px}}</style></head>
<body><div class="b">{banner}</div><h1>{title}</h1>{body}</body></html>"""


@app.get("/")
def index():
    sid = request.cookies.get(COOKIE)
    resp = None
    if not sid or sid not in SESSIONS:
        sid = secrets.token_urlsafe(32)
        SESSIONS[sid] = None  # anonymous session before login
        fresh = True
    else:
        fresh = False
    body = f"""<p>sid <b>before login</b>: <code>{short(sid)}</code>{' (just issued)' if fresh else ''}</p>
<form method="post" action="/login">
<input name="user" placeholder="test account login" value="student_a" required><br>
<input name="password" type="password" placeholder="test password" required><br>
<button>Log in</button></form>"""
    resp = make_response(page("Login", body))
    if fresh:
        set_sid(resp, sid)
    return resp


@app.post("/login")
def login():
    user = request.form["user"]
    old = request.cookies.get(COOKIE)
    if ARGS.rotate or not old or old not in SESSIONS:
        SESSIONS.pop(old, None)
        sid = secrets.token_urlsafe(32)  # rotation: new identifier after login
    else:
        sid = old                        # no rotation: the same sid (session fixation)
    SESSIONS[sid] = user
    print(f"[login] {user}: sid before login={short(old)}  after login={short(sid)}")
    return set_sid(make_response(redirect("/me")), sid)


@app.get("/me")
def me():
    sid = request.cookies.get(COOKIE)
    user = SESSIONS.get(sid)
    if not user:
        body = (f"<p class='bad'><b>401 - session not recognized.</b></p>"
                f"<p>The browser presented sid: <code>{short(sid)}</code>, but the server knows no such active session.</p>"
                f"<p><a href='/'>Back to login</a></p>")
        return page("Profile", body), 401
    body = (f"<p class='ok'><b>Logged in as {html.escape(user)}</b></p>"
            f"<p>The server recognized you only by the cookie <code>{COOKIE}</code> = <code>{short(sid)}</code>.<br>"
            f"No password was sent in this request.</p>"
            f"<form method='post' action='/logout'><button>Log out</button></form>")
    return page("Profile", body)


@app.post("/logout")
def logout():
    sid = request.cookies.get(COOKIE)
    if ARGS.logout == "server":
        SESSIONS.pop(sid, None)          # destroy the session on the server
    print(f"[logout:{ARGS.logout}] sid={short(sid)} on server {'deleted' if ARGS.logout == 'server' else 'STILL ALIVE'}")
    resp = make_response(redirect("/"))
    if COOKIE.startswith("__Host-"):
        resp.delete_cookie(COOKIE, path="/", secure=True, httponly=True, samesite="Lax")
    else:
        resp.delete_cookie(COOKIE)       # delete the cookie in the browser
    return resp


if __name__ == "__main__":
    print(f"Lab 6 server: http://localhost:{ARGS.port}  ({ARGS.mode}, logout={ARGS.logout}, rotate={ARGS.rotate})")
    app.run(host="127.0.0.1", port=ARGS.port, debug=False)
