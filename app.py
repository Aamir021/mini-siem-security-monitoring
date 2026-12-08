import os
import secrets
from pathlib import Path
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session
)
from flask_wtf.csrf import CSRFProtect
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from werkzeug.security import check_password_hash
from werkzeug.utils import secure_filename

from log_parser import parse_log_file
from detection_engine import detect_suspicious_activity

from database import (
    initialize_database,
    save_scan,
    get_database_summary,
    get_all_events,
    get_all_alerts,
    get_user_by_username,
    record_login_event,
    get_recent_login_events,
    get_all_login_events,
    get_live_login_summary,
    update_failed_login_count,
    reset_failed_login_count,
    is_ip_blocked,
    create_user as create_user_record,
    get_all_users,
    get_failed_login_events_for_ip,
    save_live_alert,
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

BASE_DIR = Path(__file__).resolve().parent

app = Flask(__name__)

# Keep the same secret between restarts.
secret_file = BASE_DIR / ".flask_secret"

if secret_file.exists():
    app.secret_key = secret_file.read_text().strip()
else:
    generated_secret = secrets.token_hex(32)
    secret_file.write_text(generated_secret)
    app.secret_key = generated_secret

app.config["UPLOAD_FOLDER"] = str(BASE_DIR / "uploads")
app.config["MAX_CONTENT_LENGTH"] = 5 * 1024 * 1024

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False  # Local HTTP demonstration only

os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

# Enable CSRF protection for POST forms.
csrf = CSRFProtect(app)

# Limit repeated login requests.
limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=[]
)


# --------------------------------------------------
# AUTHENTICATION HELPERS
# --------------------------------------------------

def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in to continue.")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return wrapper


def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):

        if "user_id" not in session:
            flash("Please log in first.")
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            flash("Administrator access required.")
            return redirect(url_for("dashboard"))

        return function(*args, **kwargs)

    return wrapper


def allowed_file(filename):
    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower() in {"log", "txt"}
    )


# --------------------------------------------------
# LOGIN ROUTE
# --------------------------------------------------

@app.route("/login", methods=["GET", "POST"])
@limiter.limit("10 per minute")
def login():

    if "user_id" in session:
        return redirect(url_for("dashboard"))

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        client_ip = request.remote_addr or "unknown"
        user_agent = request.headers.get("User-Agent", "")[:300]

        # Check whether this IP is temporarily blocked.
        if is_ip_blocked(client_ip):
            record_login_event(
                username or "unknown",
                client_ip,
                "FAILED",
                user_agent
            )

            flash("Access temporarily blocked. Contact the administrator.")
            return redirect(url_for("login"))

        user = get_user_by_username(username)

        # Check account status and temporary lock.
        if user:

            if not user["is_active"]:
                record_login_event(
                    username, client_ip, "FAILED", user_agent
                )
                flash("Invalid username or password.")
                return redirect(url_for("login"))

            locked_until = user["locked_until"]

            if locked_until:
                lock_expiry = datetime.fromisoformat(locked_until)

                if lock_expiry > datetime.now(timezone.utc):
                    record_login_event(
                        username, client_ip, "FAILED", user_agent
                    )
                    flash("Account temporarily locked. Try again later.")
                    return redirect(url_for("login"))

                # The previous account lock has expired.
                reset_failed_login_count(username)

            password_is_correct = check_password_hash(
                user["password_hash"], password
            )

            if password_is_correct:

                reset_failed_login_count(username)

                record_login_event(
                    username, client_ip, "SUCCESS", user_agent
                )

                session.clear()
                session["user_id"] = user["id"]
                session["username"] = user["username"]
                session["role"] = user["role"]

                flash("Login successful!")
                return redirect(url_for("dashboard"))

            # Incorrect password.
            failed_count = user["failed_login_count"] + 1

            lock_expiry = None

            if failed_count >= 5:
                lock_expiry = (
                    datetime.now(timezone.utc)
                    + timedelta(minutes=10)
                ).isoformat()

                failed_count = 0

            update_failed_login_count(
                username,
                failed_count,
                lock_expiry
            )

        # Record failed attempts, including unknown usernames.
        record_login_event(
            username or "unknown",
            client_ip,
            "FAILED",
            user_agent
        )

 # Detect possible brute-force attack within 5 minutes.
        window_start = (
        datetime.now(timezone.utc) - timedelta(minutes=5)
    ).isoformat()

        failed_events = get_failed_login_events_for_ip(
        client_ip,
        window_start
    )

        if len(failed_events) >= 5:
            alert = {
            "ip_address": client_ip,
            "attempts": len(failed_events),
            "severity": "HIGH",
            "message": (
                "Possible brute-force attack detected: "
                f"{len(failed_events)} failed login attempts within 5 minutes."
            ),
            "first_seen": failed_events[0]["timestamp"],
            "last_seen": failed_events[-1]["timestamp"]
        }

            save_live_alert(alert)

        flash("Invalid username or password.")
        return redirect(url_for("login"))

    return render_template("login.html")


# --------------------------------------------------
# LOGOUT ROUTE
# --------------------------------------------------

@app.route("/logout", methods=["POST"])
@login_required
def logout():

    session.clear()
    flash("You have been logged out.")

    return redirect(url_for("login"))


# --------------------------------------------------
# MAIN SECURITY DASHBOARD
# --------------------------------------------------

@app.route("/")
@login_required
def dashboard():
    live_summary = get_live_login_summary()
    old_summary = get_database_summary()

    summary = {
        "total_events": live_summary["total_logins"],
        "failed_logins": live_summary["failed_logins"],
        "total_alerts": old_summary["total_alerts"]
    }

    events = get_all_login_events()
    alerts = get_all_alerts()

    successful_logins = live_summary["successful_logins"]

    return render_template(
        "index.html",
        summary=summary,
        events=events,
        alerts=alerts,
        successful_logins=successful_logins
    )


# --------------------------------------------------
# UPLOAD SECURITY LOGS
# --------------------------------------------------

@app.route("/upload", methods=["POST"])
@admin_required
def upload_log():

    if "logfile" not in request.files:
        flash("No file selected.")
        return redirect(url_for("dashboard"))

    file = request.files["logfile"]

    if file.filename == "":
        flash("Please select a log file.")
        return redirect(url_for("dashboard"))

    if not allowed_file(file.filename):
        flash("Only .log and .txt files are allowed.")
        return redirect(url_for("dashboard"))

    filename = secure_filename(file.filename)

    if not filename:
        flash("Invalid filename.")
        return redirect(url_for("dashboard"))

    filepath = os.path.join(
        app.config["UPLOAD_FOLDER"],
        filename
    )

    file.save(filepath)

    try:
        events = parse_log_file(filepath)

        if not events:
            flash("No valid security events found.")
            return redirect(url_for("dashboard"))

        alerts = detect_suspicious_activity(events)

        save_scan(events, alerts)

        flash(
            f"Analysis complete! {len(events)} events "
            f"and {len(alerts)} alerts detected."
        )

    except Exception:
        app.logger.exception("Log processing failed.")
        flash("Unable to process this log file.")

    return redirect(url_for("dashboard"))

# --------------------------------------------------
# ADMIN USER MANAGEMENT
# --------------------------------------------------

@app.route("/users")
@admin_required
def users_page():

    users = get_all_users()

    return render_template(
        "users.html",
        users=users
    )


@app.route("/users/create", methods=["POST"])
@admin_required
@limiter.limit("10 per minute")
def create_user_route():

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    role = request.form.get("role", "user")

    if len(username) < 3 or len(username) > 30:
        flash("Username must contain 3 to 30 characters.")
        return redirect(url_for("users_page"))

    if not username.replace("_", "").isalnum():
        flash("Use only letters, numbers and underscores in usernames.")
        return redirect(url_for("users_page"))

    if len(password) < 12:
        flash("Password must contain at least 12 characters.")
        return redirect(url_for("users_page"))

    if role not in ("user", "analyst"):
        flash("Invalid role selected.")
        return redirect(url_for("users_page"))

    if get_user_by_username(username):
        flash("This username already exists.")
        return redirect(url_for("users_page"))

    from werkzeug.security import generate_password_hash

    password_hash = generate_password_hash(password)

    try:
        create_user_record(
            username=username,
            password_hash=password_hash,
            role=role
        )

        flash(f"Account created successfully for {username}.")

    except Exception:
        app.logger.exception("User creation failed.")
        flash("Unable to create this account.")

    return redirect(url_for("users_page"))

# --------------------------------------------------
# LIVE SECURITY MONITORING
# --------------------------------------------------

@app.route("/live-monitor")
@admin_required
def live_monitor():

    summary = get_live_login_summary()
    events = get_recent_login_events(100)

    return render_template(
        "live_monitor.html",
        summary=summary,
        events=events
    )

# --------------------------------------------------
# APPLICATION STARTUP
# --------------------------------------------------

if __name__ == "__main__":

    initialize_database()

    # Local development only. Do not expose the debug server publicly.
    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )