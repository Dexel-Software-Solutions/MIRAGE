"""
MIRAGE Framework – HTTP Honeypot
Real Flask-based HTTP server that mimics a vulnerable web application.
Captures payloads, headers, and user-agent strings from attackers.
"""

import os
import sys
import threading
import logging

from flask import Flask, request, jsonify, render_template_string

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from modules.profiler.attacker import upsert_attacker

log = logging.getLogger("mirage.http")

# ── Decoy HTML that looks like a real login panel ─────────────────────────────
DECOY_LOGIN_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8"/>
<title>CorpNet Admin Portal</title>
<style>
  body { font-family: Arial, sans-serif; background: #1a1a2e; display:flex; justify-content:center; align-items:center; height:100vh; margin:0; }
  .box { background:#16213e; padding:40px; border-radius:8px; width:340px; box-shadow:0 8px 32px rgba(0,0,0,0.5); }
  h2 { color:#e0e0e0; text-align:center; margin-bottom:24px; }
  input { width:100%; padding:10px; margin:8px 0; box-sizing:border-box; border:1px solid #0f3460; border-radius:4px; background:#0f3460; color:#e0e0e0; }
  button { width:100%; padding:12px; background:#e94560; color:#fff; border:none; border-radius:4px; cursor:pointer; font-size:15px; margin-top:10px; }
  .footer { color:#555; font-size:11px; text-align:center; margin-top:16px; }
</style>
</head>
<body>
<div class="box">
  <h2>🔒 Admin Login</h2>
  <form method="POST" action="/admin/login">
    <input type="text"     name="username" placeholder="Username" autocomplete="off"/>
    <input type="password" name="password" placeholder="Password"/>
    <button type="submit">Sign In</button>
  </form>
  <div class="footer">CorpNet Internal Portal v2.3 &copy; 2024</div>
</div>
</body>
</html>"""

DECOY_PHPMYADMIN = """<!DOCTYPE html>
<html><head><title>phpMyAdmin</title></head>
<body style="font-family:sans-serif;background:#f5f5f5;padding:20px">
<h3>phpMyAdmin 5.2.1</h3>
<form method="POST">
  Server: <input name="pma_servername" value="localhost"><br><br>
  Username: <input name="pma_username"><br><br>
  Password: <input type="password" name="pma_password"><br><br>
  <input type="submit" value="Go">
</form>
</body></html>"""


def _log_request(service_label: str, port: int, session_id: int):
    """Extract and log attacker data from current Flask request context."""
    ip      = request.remote_addr or "0.0.0.0"
    method  = request.method
    path    = request.full_path
    ua      = request.headers.get("User-Agent", "")
    body    = request.get_data(as_text=True)[:1000]
    payload = f"method={method} path={path} ua={ua} body={body}"
    upsert_attacker(ip, service_label, payload, port, session_id)
    log.info(f"[HTTP] {ip} → {method} {path[:80]}")


def create_http_honeypot(session_id: int = 0):
    app = Flask(__name__)
    app.logger.disabled = True
    log_func = logging.getLogger("werkzeug")
    log_func.setLevel(logging.ERROR)

    # ── Admin login decoy ────────────────────────────────────────────────────
    @app.route("/admin", methods=["GET"])
    @app.route("/admin/login", methods=["GET", "POST"])
    @app.route("/login", methods=["GET", "POST"])
    def admin_login():
        _log_request("http", 8080, session_id)
        if request.method == "POST":
            return jsonify({"error": "Invalid credentials"}), 401
        return render_template_string(DECOY_LOGIN_PAGE)

    # ── phpMyAdmin decoy ─────────────────────────────────────────────────────
    @app.route("/phpmyadmin", methods=["GET", "POST"])
    @app.route("/pma", methods=["GET", "POST"])
    def phpmyadmin():
        _log_request("http", 8080, session_id)
        return render_template_string(DECOY_PHPMYADMIN)

    # ── Robots.txt with juicy fake paths ─────────────────────────────────────
    @app.route("/robots.txt")
    def robots():
        _log_request("http", 8080, session_id)
        return (
            "User-agent: *\nDisallow: /admin\nDisallow: /backup\n"
            "Disallow: /config\nDisallow: /.env\nDisallow: /api/v1/internal\n",
            200,
            {"Content-Type": "text/plain"},
        )

    # ── Fake .env file ───────────────────────────────────────────────────────
    @app.route("/.env")
    def env_file():
        _log_request("http", 8080, session_id)
        # Return plausible-looking but entirely fake env values
        return (
            "APP_ENV=production\nDB_HOST=localhost\nDB_USER=root\n"
            "DB_PASS=REDACTED\nSECRET_KEY=REDACTED\nAWS_KEY=REDACTED\n",
            200,
            {"Content-Type": "text/plain"},
        )

    # ── Fake API endpoint ────────────────────────────────────────────────────
    @app.route("/api/v1/users", methods=["GET", "POST"])
    @app.route("/api/v1/internal", methods=["GET", "POST"])
    def fake_api():
        _log_request("http", 8080, session_id)
        return jsonify({"error": "Unauthorized", "code": 401}), 401

    # ── Catch-all — log every other probe ────────────────────────────────────
    @app.route("/", defaults={"path": ""}, methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
    @app.route("/<path:path>",              methods=["GET", "POST", "PUT", "DELETE", "OPTIONS"])
    def catch_all(path):
        _log_request("http", 8080, session_id)
        return jsonify({"status": "ok"}), 200

    return app


def start_http_honeypot(port: int = 8080, session_id: int = 0, stop_event=None):
    app = create_http_honeypot(session_id)

    from werkzeug.serving import make_server
    srv = make_server("0.0.0.0", port, app)
    srv.timeout = 1

    log.info(f"[HTTP Honeypot] Listening on port {port}")

    def _run():
        while stop_event is None or not stop_event.is_set():
            srv.handle_request()
        log.info("[HTTP Honeypot] Stopped.")

    t = threading.Thread(target=_run, daemon=True)
    t.start()
    return t
