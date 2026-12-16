# vnu-security-labs

Training Flask servers from the "Security of Client-Server Interaction" course (VNU, 2026).
They run on localhost only (`127.0.0.1`) and contain deliberate demo weaknesses.

| File | Lab | What it demonstrates |
|---|---|---|
| `sessions_app.py` | Lab 6 | session cookies: flags, logout, rotation, `__Host-` prefix |
| `jwt_app.py` | Lab 7 | naive, strict and correct JWT validation |

Security pipeline (`.github/workflows/security.yml`, Lab 10): semgrep (SAST), pip-audit (SCA),
gitleaks (secrets in git history), ZAP baseline (DAST), in warning mode.
