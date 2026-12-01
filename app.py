"""Flask backend for the Educational Cybersecurity Vulnerability Scanner."""

import io
import re
from collections import deque
from datetime import datetime

from flask import Flask, jsonify, redirect, render_template, request, send_file, session, url_for

import auth
import database as db
from scanners.header_checker import check_security_headers
from scanners.port_scanner import scan_ports
from scanners.report_generator import build_vulnerability_report, generate_pdf_report
from scanners.ssl_checker import check_ssl_certificate
from scanners.utils import extract_hostname, fetch_http_response, is_local_hostname
from scanners.version_checker import check_software_versions

app = Flask(__name__)
app.secret_key = "shieldcheck-edu-secret-key-2026-change-in-production"

# Initialise database tables on startup
db.init_db()

# In-memory scan history (per-server session, supplements DB logs)
_scan_history: deque = deque(maxlen=20)


# ── Helper: inject current user into every template ───────────────────────────
@app.context_processor
def inject_user():
    return {
        "current_user": {
            "id":       session.get("user_id"),
            "username": session.get("username"),
            "role":     session.get("role"),
            "logged_in": auth.is_logged_in(),
            "is_admin":  auth.is_admin(),
        }
    }


# ── Auth routes ───────────────────────────────────────────────────────────────

@app.route("/login", methods=["GET", "POST"])
def login_page():
    if auth.is_logged_in():
        return redirect(url_for("home"))

    error = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")
        ok, msg  = auth.login_user(username, password)
        if ok:
            return redirect(url_for("home"))
        error = msg

    return render_template("login.html", error=error)


@app.route("/register", methods=["GET", "POST"])
def register_page():
    if auth.is_logged_in():
        return redirect(url_for("home"))

    error   = None
    success = None
    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email    = request.form.get("email", "").strip()
        password = request.form.get("password", "")
        confirm  = request.form.get("confirm_password", "")

        if password != confirm:
            error = "Passwords do not match."
        else:
            ok, msg = auth.register_user(username, email, password)
            if ok:
                success = msg
            else:
                error = msg

    return render_template("register.html", error=error, success=success)


@app.route("/logout")
def logout():
    auth.logout_user()
    return redirect(url_for("login_page"))


# ── Admin dashboard ───────────────────────────────────────────────────────────

@app.route("/admin")
@auth.admin_required
def admin_dashboard():
    users      = db.get_all_users()
    all_scans  = db.get_all_scans(limit=50)
    total_users  = db.count_users()
    total_scans  = db.count_scans()
    average_score = db.avg_score()

    return render_template(
        "admin.html",
        users=users,
        all_scans=all_scans,
        total_users=total_users,
        total_scans=total_scans,
        average_score=average_score,
    )


@app.route("/admin/delete-user/<int:user_id>", methods=["POST"])
@auth.admin_required
def admin_delete_user(user_id):
    if user_id == session.get("user_id"):
        return jsonify({"error": "You cannot delete your own admin account."}), 400
    db.delete_user(user_id)
    return redirect(url_for("admin_dashboard"))


# ── Main dashboard ────────────────────────────────────────────────────────────

@app.route("/")
def home():
    return render_template("index.html")


@app.route("/api/health")
def health_check():
    return jsonify({"status": "ok", "message": "Vulnerability Scanner server is running"})


# ── SPA Auth API ──────────────────────────────────────────────────────────────

@app.route("/api/auth/me", methods=["GET"])
def auth_me():
    if auth.is_logged_in():
        return jsonify({
            "logged_in": True,
            "user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "role": session.get("role"),
                "is_admin": auth.is_admin(),
            }
        })
    return jsonify({"logged_in": False, "user": None})


@app.route("/api/auth/login", methods=["POST"])
def api_login():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    password = data.get("password") or ""

    ok, msg = auth.login_user(username, password)
    if ok:
        return jsonify({
            "success": True,
            "message": msg,
            "user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "role": session.get("role"),
                "is_admin": auth.is_admin(),
            }
        })
    return jsonify({"success": False, "error": msg}), 401


@app.route("/api/auth/register", methods=["POST"])
def api_register():
    data = request.get_json(silent=True) or {}
    username = (data.get("username") or "").strip()
    email = (data.get("email") or "").strip()
    password = data.get("password") or ""
    confirm = data.get("confirm_password") or ""

    if confirm and password != confirm:
        return jsonify({"success": False, "error": "Passwords do not match."}), 400

    ok, msg = auth.register_user(username, email, password)
    if ok:
        # Auto-login after registration
        auth.login_user(username, password)
        return jsonify({
            "success": True,
            "message": msg,
            "user": {
                "id": session.get("user_id"),
                "username": session.get("username"),
                "role": session.get("role"),
                "is_admin": auth.is_admin(),
            }
        })
    return jsonify({"success": False, "error": msg}), 400


@app.route("/api/auth/logout", methods=["POST", "GET"])
def api_logout():
    auth.logout_user()
    return jsonify({"success": True, "message": "Logged out successfully."})


# ── Scan API ──────────────────────────────────────────────────────────────────

@app.route("/api/scan", methods=["POST"])
def run_scan():
    data       = request.get_json(silent=True) or {}
    target     = (data.get("target") or "").strip()
    authorized = bool(data.get("authorized", False))

    hostname = extract_hostname(target)
    if not hostname:
        return jsonify({"error": "Please enter a valid target hostname, IP, or URL."}), 400

    if not is_local_hostname(hostname) and not authorized:
        return jsonify({
            "error": "Permission required: confirm you have authorization before scanning non-localhost systems."
        }), 403

    port_result = scan_ports(target, authorized=authorized)

    http_response, http_error = fetch_http_response(target, authorized=authorized)
    if http_error or http_response is None:
        header_result  = {"error": http_error or "HTTP request failed.", "headers": []}
        version_result = {"error": http_error or "HTTP request failed.", "disclosures": [], "warnings": []}
    else:
        header_result  = check_security_headers(target, authorized=authorized, response=http_response)
        version_result = check_software_versions(target, authorized=authorized, response=http_response)

    ssl_result = check_ssl_certificate(target, authorized=authorized)

    report = build_vulnerability_report(
        target=target,
        port_result=port_result,
        header_result=header_result,
        ssl_result=ssl_result,
        version_result=version_result,
    )

    counts = report.get("counts", {})
    user_id = auth.current_user_id() or 1

    # Persist to DB
    try:
        db.log_scan(
            user_id        = user_id,
            target         = target,
            overall_score  = report.get("overall_score", 0),
            risk_level     = report.get("risk_level", "Unknown"),
            findings_count = len(report.get("findings", [])),
            high           = counts.get("High", 0),
            medium         = counts.get("Medium", 0),
            low            = counts.get("Low", 0),
        )
    except Exception as e:
        pass

    # In-memory history (UI charts)
    _scan_history.appendleft({
        "id":            len(_scan_history) + 1,
        "target":        target,
        "scanned_at":    report.get("scanned_at"),
        "overall_score": report.get("overall_score", 0),
        "risk_level":    report.get("risk_level", "Unknown"),
        "counts":        counts,
        "open_ports_count": len((port_result.get("open_ports") or [])),
        "header_score":  (header_result.get("score") if not header_result.get("error") else None),
        "has_ssl":       (ssl_result.get("has_ssl") if not ssl_result.get("error") else None),
        "username":      session.get("username") or "Demo User",
    })

    return jsonify(report), 200


# ── History & Stats API ───────────────────────────────────────────────────────

@app.route("/api/history", methods=["GET"])
def get_scan_history():
    return jsonify(list(_scan_history)), 200


@app.route("/api/history/clear", methods=["POST"])
def clear_scan_history():
    _scan_history.clear()
    return jsonify({"status": "ok", "message": "Scan history cleared."}), 200


@app.route("/api/scans/db", methods=["GET"])
def get_db_scans():
    limit = request.args.get("limit", default=50, type=int)
    if auth.is_admin():
        raw_scans = db.get_all_scans(limit=limit)
    elif auth.is_logged_in():
        raw_scans = db.get_scans_for_user(auth.current_user_id(), limit=limit)
    else:
        raw_scans = db.get_all_scans(limit=limit)
    
    scans = [dict(r) for r in raw_scans]
    return jsonify(scans), 200


@app.route("/api/stats", methods=["GET"])
def get_system_stats():
    stats = db.get_stats()
    return jsonify(stats), 200


# ── PDF Export ────────────────────────────────────────────────────────────────

@app.route("/api/report/pdf", methods=["POST"])
def download_pdf_report():
    report_data = request.get_json(silent=True)
    if not isinstance(report_data, dict) or "findings" not in report_data:
        return jsonify({"error": "No valid scan report provided to export."}), 400

    pdf_bytes  = generate_pdf_report(report_data)
    safe_target = re.sub(r"[^A-Za-z0-9._-]+", "_", str(report_data.get("target", "target"))).strip("_") or "target"
    filename    = f"vulnerability_report_{safe_target}.pdf"

    return send_file(
        io.BytesIO(pdf_bytes),
        mimetype="application/pdf",
        as_attachment=True,
        download_name=filename,
    )


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000, debug=True)
