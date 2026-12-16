"""Lab 7: JWT training stand (localhost only).

Servers with the SAME /api/me endpoint and a shared key; only the validation differs:
    python jwt_app.py naive  --port 5001     # tasks 2-3: naive check (signature not verified)
    python jwt_app.py strict --port 5002     # tasks 2-3: strict check as in the manual (error not handled)
    python jwt_app.py fixed  --port 5002     # task 5: correct validation, any error -> 401

Any of them issues a token:
    curl -s -X POST http://localhost:5001/login -d "user=student_a"
"""
import argparse
import datetime as dt
import os
import secrets

import jwt
from flask import Flask, abort, jsonify, request

ap = argparse.ArgumentParser()
ap.add_argument("mode", choices=["naive", "strict", "fixed"])
ap.add_argument("--port", type=int, default=5001)
ARGS = ap.parse_args()

KEY = os.environ.get("LAB7_JWT_KEY") or secrets.token_hex(32)  # key comes from the environment, not from source code
ISS, AUD = "lab7", "students"

app = Flask(__name__)
app.json.ensure_ascii = False  # non-ASCII in responses without \uXXXX


@app.post("/login")
def login():
    """Issues a real HS256-signed token with role user."""
    user = request.form.get("user", "student_a")
    now = dt.datetime.now(dt.timezone.utc)
    claims = {
        "sub": user,
        "role": "user",
        "iss": ISS,
        "aud": AUD,
        "iat": now,
        "exp": now + dt.timedelta(hours=2),
    }
    return jsonify(token=jwt.encode(claims, KEY, algorithm="HS256"))


def verify_naive(tok):
    # NAIVE: payload is just decoded, signature and algorithm are not checked
    return jwt.decode(tok, KEY, options={"verify_signature": False})


def verify_strict(tok):
    # STRICT (task 2): fixed algorithm, iss and aud; the exception is not caught
    return jwt.decode(tok, KEY, algorithms=["HS256"], issuer=ISS, audience=AUD)


def verify_fixed(tok):
    # CORRECT (task 5): fixed algorithm list, iss, aud and exp checked
    try:
        return jwt.decode(
            tok, KEY,
            algorithms=["HS256"],          # only this one: blocks alg swapping (none, RS/HS)
            issuer=ISS,                    # foreign issuer: rejected
            audience=AUD,                  # token for another service: rejected
            options={"require": ["exp", "iss", "aud", "sub"]},
        )
    except jwt.InvalidTokenError as e:     # any validation error -> 401
        app.logger.warning("rejected: %s: %s", type(e).__name__, e)
        abort(401, description=f"{type(e).__name__}: {e}")


VERIFY = {"naive": verify_naive, "strict": verify_strict, "fixed": verify_fixed}[ARGS.mode]


@app.get("/api/me")
def api_me():
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Bearer "):
        abort(401, description="no Bearer token")
    claims = VERIFY(auth[7:])
    role = claims.get("role")
    return jsonify(
        server=ARGS.mode,
        status="accepted",
        sub=claims.get("sub"),
        role=role,
        admin_panel=("ADMIN PANEL ACCESS GRANTED" if role == "admin" else "no access"),
    )


@app.errorhandler(401)
def unauthorized(e):
    return jsonify(server=ARGS.mode, status="401 Unauthorized", error=e.description), 401


@app.errorhandler(Exception)
def crash(e):
    # the naive server may crash on a garbage token: show it explicitly
    code = getattr(e, "code", 500)
    return jsonify(server=ARGS.mode, status=f"{code}", error=f"{type(e).__name__}: {e}"), code


if __name__ == "__main__":
    print(f"Lab 7 server [{ARGS.mode}] on http://localhost:{ARGS.port}  (endpoint /api/me)")
    app.run(host="127.0.0.1", port=ARGS.port)
