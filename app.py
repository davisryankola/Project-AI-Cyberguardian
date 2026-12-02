import json
import random
import sqlite3
from flask import Flask, jsonify, redirect, render_template, request, session
from werkzeug.security import check_password_hash, generate_password_hash

app = Flask(__name__)
app.secret_key = "cyber_guardian_thika_msme_secret_key_2026"
DB_NAME = "users.db"

# Phishing & Safe Email Templates grouped by Department
PAYLOAD_TEMPLATES = {
    "Finance": {
        "unsafe": [
            {
                "difficulty": "easy",
                "subject": "M-PESA Business Till Alert",
                "body": "Suspicious login detected from Nairobi. Verify your Till PIN immediately at the link below.",
                "link": "http://thika-mpesa-security.sh/",
                "type": "link",
                "redFlags": [
                    "Insecure HTTP protocol used",
                    "Suspicious .sh top-level domain",
                    "Urgency tactic asking for PIN verification",
                ],
            },
            {
                "difficulty": "medium",
                "subject": "KRA Compliance Notice - Tax Audit",
                "body": "Thika Industrial Area Audit. Your business owes KSh 45,200 in penalties. Resolve now on the portal.",
                "link": "http://kra-tax-portal.net/",
                "type": "link",
                "redFlags": [
                    "Unofficial domain (.net instead of .go.ke)",
                    "Artificial fear tactic involving immediate penalties",
                ],
            },
            {
                "difficulty": "hard",
                "subject": "Security Action Required: 2FA Verification",
                "body": "Anomalous activity detected on your Thika Finance Drive. Verify your identity by entering your 2FA OTP code on the verification gateway.",
                "link": "http://auth.thika.co.ke-verify-portal.com/2fa",
                "type": "2fa",
                "redFlags": [
                    "Domain spoofing trick: 'co.ke-verify-portal.com' is fake",
                    "Unsolicited 2FA request without prior login prompt",
                ],
            },
        ],
        "safe": [
            {
                "subject": "Q3 Budget Review",
                "body": "Please review the attached budget allocations for next quarter's office supplies.",
                "link": "https://docs.google.com/spreadsheets/d/budget-q3",
            }
        ],
    },
    "HR": {
        "unsafe": [
            {
                "difficulty": "easy",
                "subject": "HELB Employer Portal Update",
                "body": "Urgent verification required for current attached students from MKU.",
                "link": "http://helb-edu-verify.org/",
                "type": "link",
                "redFlags": [
                    "Unverified external domain (.org)",
                    "Unsolicited operational urgency",
                ],
            },
            {
                "difficulty": "medium",
                "subject": "Ministry of Labor Notice",
                "body": "Mandatory worker health compliance update for Thika factories. File report on portal.",
                "link": "http://labor-gov-portal.cc/",
                "type": "link",
                "redFlags": [
                    "Fake government domain (.cc extension)",
                    "Threat of labor non-compliance penalties",
                ],
            },
            {
                "difficulty": "hard",
                "subject": "HR System Authentication Expired",
                "body": "Your session on the Thika HR Portal has expired. Please sign in again to review candidate resumes.",
                "link": "http://hr-login.thika-portal-secure.com/login",
                "type": "login",
                "redFlags": [
                    "Domain impersonation ('thika-portal-secure.com')",
                    "Unexpected session expiration notification",
                ],
            },
        ],
        "safe": [
            {
                "subject": "Interview Schedule",
                "body": "The interviews for the new supply chain intern are set for Thursday.",
                "link": "https://meet.google.com/abc-defg-hij",
            }
        ],
    },
    "Supply Chain": {
        "unsafe": [
            {
                "difficulty": "easy",
                "subject": "Thika Steel Mills Invoice",
                "body": "Diverted delivery order for your department. Review updated banking details immediately.",
                "link": "http://thikasteel-portal.com/login",
                "type": "link",
                "redFlags": [
                    "Unverified external login URL",
                    "Unexplained sudden change in banking details",
                ],
            },
            {
                "difficulty": "medium",
                "subject": "Sacco Dividend Disbursal",
                "body": "Kiambu Farmers Sacco has updated its payment gateway. Confirm your account details.",
                "link": "http://kiambu-sacco-auth.info/",
                "type": "link",
                "redFlags": [
                    "Suspicious domain extension (.info)",
                    "Financial credentials request via email link",
                ],
            },
            {
                "difficulty": "hard",
                "subject": "Vendor Portal Sign-Off Required",
                "body": "Vendor onboarding requires your digital approval. Log in to the procurement portal to sign off on new contracts.",
                "link": "http://procurement.thika-supply-chain.net/login",
                "type": "login",
                "redFlags": [
                    "Third-party domain disguised as internal system",
                    "High-privilege authorization requested via link",
                ],
            },
        ],
        "safe": [
            {
                "subject": "Shipment Confirmed",
                "body": "The office chairs from Nairobi HQ have been dispatched. Tracking ID: TRK-9923.",
                "link": "",
            }
        ],
    },
    "General": {
        "unsafe": [
            {
                "difficulty": "easy",
                "subject": "IT Helpdesk: Mandatory Mailbox Quota Upgrade",
                "body": "Your corporate inbox is 98% full. Click below immediately to avoid losing incoming messages.",
                "link": "http://thika-mail-quota.sh/upgrade",
                "type": "link",
                "redFlags": [
                    "Insecure HTTP protocol",
                    "Suspicious .sh domain extension",
                    "Artificial mailbox cutoff urgency",
                ],
            },
            {
                "difficulty": "medium",
                "subject": "Shared Document: Q4 Staff Appraisal",
                "body": "Management shared an updated performance review file with you. Open the portal to view.",
                "link": "http://thika-docs-viewer.net/file",
                "type": "link",
                "redFlags": [
                    "External .net domain masquerading as internal drive",
                    "Unsolicited appraisal bait",
                ],
            },
            {
                "difficulty": "hard",
                "subject": "Corporate SSO Session Verification",
                "body": "Your Thika MSME Single Sign-On token requires re-authentication due to a security policy update.",
                "link": "http://sso.thika.co.ke-auth-node.com/login",
                "type": "login",
                "redFlags": [
                    "Subdomain spoofing ('co.ke-auth-node.com')",
                    "Unsolicited credential prompt",
                ],
            },
        ],
        "safe": [
            {
                "subject": "Weekly Security & Operations Briefing",
                "body": "Reminder: All staff are invited to Friday's 10:00 AM briefing in the main boardroom.",
                "link": "https://meet.google.com/thika-briefing",
            }
        ],
    },
}


def get_db():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def log_audit(conn, category, severity, actor, details):
    conn.execute(
        "INSERT INTO audit_logs (category, severity, actor, details) VALUES (?, ?, ?, ?)",
        (category, severity, actor, details),
    )


def compute_adaptive_difficulty(hrn):
    if hrn > 60:
        return "easy"
    if hrn < 35:
        return "hard"
    return "medium"


def init_db():
    with get_db() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS admins (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                full_name TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                department TEXT NOT NULL,
                password_hash TEXT NOT NULL,
                hrn INTEGER NOT NULL DEFAULT 50
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS emails (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                sender_user_id INTEGER,
                sender_name TEXT NOT NULL,
                sender_email TEXT NOT NULL,
                subject TEXT NOT NULL,
                body TEXT NOT NULL,
                link TEXT,
                email_type TEXT NOT NULL DEFAULT 'link',
                red_flags TEXT,
                is_safe INTEGER NOT NULL DEFAULT 0,
                is_read INTEGER NOT NULL DEFAULT 0,
                action_status TEXT,
                hesitated INTEGER NOT NULL DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users (id)
            )
            """
        )
        # Safe schema upgrade if upgrading from an older users.db
        try:
            conn.execute("ALTER TABLE emails ADD COLUMN sender_user_id INTEGER")
        except sqlite3.OperationalError:
            pass

        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS threat_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                target_name TEXT NOT NULL,
                subject TEXT NOT NULL,
                reason TEXT NOT NULL,
                red_flags TEXT,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                category TEXT NOT NULL,
                severity TEXT NOT NULL,
                actor TEXT NOT NULL,
                details TEXT NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        # Seed default Admin account if none exists
        admin_count = conn.execute("SELECT COUNT(*) FROM admins").fetchone()[0]
        if admin_count == 0:
            conn.execute(
                "INSERT INTO admins (username, password_hash) VALUES (?, ?)",
                ("admin", generate_password_hash("admin123")),
            )

        # Seed initial staff accounts if none exist
        user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
        if user_count == 0:
            default_users = [
                ("John Kamau", "kamau.j@thika.co.ke", "Finance", "user123", 50),
                ("Anitah Wanjiku", "anitah.w@thika.co.ke", "HR", "user123", 35),
                ("Ben Otieno", "otieno.b@thika.co.ke", "Supply Chain", "user123", 65),
            ]
            for full_name, email, dept, pw, hrn in default_users:
                conn.execute(
                    "INSERT INTO users (full_name, email, department, password_hash, hrn) VALUES (?, ?, ?, ?, ?)",
                    (full_name, email, dept, generate_password_hash(pw), hrn),
                )
            log_audit(
                conn,
                "SYSTEM",
                "INFO",
                "Cyber-Guardian Node",
                "Initialized Thika MSME Security Node & seeded baseline staff directory.",
            )


# --- AUTHENTICATION ROUTES ---
@app.route("/")
def index():
    active_tab = request.args.get("tab", "user")
    return render_template("login.html", active_tab=active_tab)


@app.route("/login/user", methods=["POST"])
def login_user():
    email = request.form.get("email", "").strip().lower()
    password = request.form.get("password", "")

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
        if user and check_password_hash(user["password_hash"], password):
            session["employee_id"] = user["id"]
            log_audit(
                conn,
                "AUTH",
                "INFO",
                user["email"],
                f"Authenticated into ThikaMail corporate webmail ({user['department']}).",
            )
            return redirect("/inbox")

        log_audit(
            conn,
            "AUTH",
            "WARNING",
            email or "unknown",
            f"Blocked failed ThikaMail login attempt for '{email}'.",
        )

    return render_template(
        "login.html",
        active_tab="user",
        user_error="Access Denied: Invalid corporate email or password. Security event logged.",
    )


@app.route("/login/admin", methods=["POST"])
def login_admin():
    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")

    with get_db() as conn:
        admin = conn.execute(
            "SELECT * FROM admins WHERE username = ?", (username,)
        ).fetchone()
        if admin and check_password_hash(admin["password_hash"], password):
            session["admin_id"] = admin["id"]
            log_audit(
                conn,
                "AUTH",
                "INFO",
                f"admin:{username}",
                "Authenticated into Cyber-Guardian Security Console.",
            )
            return redirect("/admin")

        log_audit(
            conn,
            "AUTH",
            "CRITICAL",
            username or "unknown",
            f"Blocked unauthorized Admin Console login attempt for '{username}'.",
        )

    return render_template(
        "login.html",
        active_tab="admin",
        admin_error="Access Denied: Invalid administrator credentials. Security alert logged.",
    )


@app.route("/logout/user")
def logout_user():
    session.pop("employee_id", None)
    return redirect("/?tab=user")


@app.route("/logout/admin")
def logout_admin():
    session.pop("admin_id", None)
    return redirect("/?tab=admin")


# --- DASHBOARD VIEWS ---
@app.route("/admin")
def admin_dashboard():
    if "admin_id" not in session:
        return redirect("/?tab=admin")
    return render_template("admin_dashboard.html")


@app.route("/inbox")
def user_dashboard():
    if "employee_id" not in session:
        return redirect("/?tab=user")

    with get_db() as conn:
        user = conn.execute(
            "SELECT id, full_name, email, department, hrn FROM users WHERE id = ?",
            (session["employee_id"],),
        ).fetchone()

    if not user:
        session.pop("employee_id", None)
        return redirect("/?tab=user")

    return render_template("user_dashboard.html", user=dict(user))


# --- ADMIN API ENDPOINTS ---
@app.route("/api/admin/state")
def api_admin_state():
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with get_db() as conn:
        users_rows = conn.execute(
            "SELECT id, full_name, email, department, hrn FROM users ORDER BY id ASC"
        ).fetchall()
        users = []
        for row in users_rows:
            u = dict(row)
            u["adaptive_difficulty"] = compute_adaptive_difficulty(u["hrn"])
            users.append(u)

        total_dispatched = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE sender_user_id IS NULL"
        ).fetchone()[0]
        total_failures = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE is_safe = 0 AND action_status IN ('clicked', 'submitted')"
        ).fetchone()[0]
        total_reported = conn.execute(
            "SELECT COUNT(*) FROM emails WHERE is_safe = 0 AND action_status = 'reported'"
        ).fetchone()[0]
        logs_rows = conn.execute(
            "SELECT target_name, subject, reason, red_flags, created_at FROM threat_logs ORDER BY id DESC"
        ).fetchall()
        audit_rows = conn.execute(
            "SELECT id, category, severity, actor, details, created_at FROM audit_logs ORDER BY id DESC LIMIT 30"
        ).fetchall()

    threat_logs = []
    for row in logs_rows:
        item = dict(row)
        item["red_flags"] = json.loads(item["red_flags"] or "[]")
        threat_logs.append(item)

    audit_logs = [dict(row) for row in audit_rows]
    avg_hrn = (
        round(sum(u["hrn"] for u in users) / len(users)) if len(users) > 0 else 50
    )

    return jsonify(
        {
            "users": users,
            "metrics": {
                "avg_hrn": avg_hrn,
                "total_dispatched": total_dispatched,
                "total_failures": total_failures,
                "total_reported": total_reported,
            },
            "threat_logs": threat_logs,
            "audit_logs": audit_logs,
        }
    )


@app.route("/api/admin/add_user", methods=["POST"])
def api_admin_add_user():
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    full_name = data.get("full_name", "").strip()
    email = data.get("email", "").strip().lower()
    department = data.get("department", "").strip()
    password = data.get("password", "").strip()

    if not all([full_name, email, department, password]):
        return jsonify({"error": "All fields are required."}), 400

    if not email.endswith("@thika.co.ke"):
        return jsonify({"error": "Corporate accounts must use the @thika.co.ke domain."}), 400

    try:
        with get_db() as conn:
            conn.execute(
                "INSERT INTO users (full_name, email, department, password_hash, hrn) VALUES (?, ?, ?, ?, ?)",
                (full_name, email, department, generate_password_hash(password), 50),
            )
            log_audit(
                conn,
                "USER_MGMT",
                "INFO",
                "Admin",
                f"Provisioned new corporate account: {full_name} ({email} · {department}).",
            )
        return jsonify({"success": True})
    except sqlite3.IntegrityError:
        return jsonify({"error": "A user with that email already exists."}), 409


@app.route("/api/admin/edit_user", methods=["POST"])
def api_admin_edit_user():
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    user_id = data.get("user_id")
    full_name = data.get("full_name", "").strip()
    department = data.get("department", "").strip()
    new_password = data.get("password", "").strip()
    hrn_raw = data.get("hrn")

    if not user_id or not full_name or not department:
        return jsonify({"error": "Name and department are required."}), 400

    with get_db() as conn:
        existing = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not existing:
            return jsonify({"error": "User not found."}), 404

        new_hrn = existing["hrn"]
        if hrn_raw is not None and str(hrn_raw).strip() != "":
            try:
                new_hrn = max(0, min(100, int(hrn_raw)))
            except ValueError:
                return jsonify({"error": "HRN must be a number between 0 and 100."}), 400

        changes = [f"Dept: {department}", f"HRN: {new_hrn}"]
        if new_password:
            conn.execute(
                "UPDATE users SET full_name = ?, department = ?, password_hash = ?, hrn = ? WHERE id = ?",
                (
                    full_name,
                    department,
                    generate_password_hash(new_password),
                    new_hrn,
                    user_id,
                ),
            )
            changes.append("Password reset")
        else:
            conn.execute(
                "UPDATE users SET full_name = ?, department = ?, hrn = ? WHERE id = ?",
                (full_name, department, new_hrn, user_id),
            )

        log_audit(
            conn,
            "USER_MGMT",
            "INFO",
            "Admin",
            f"Updated {full_name} ({existing['email']}): {', '.join(changes)}.",
        )

    return jsonify({"success": True})


@app.route("/api/admin/delete_user/<int:user_id>", methods=["POST"])
def api_admin_delete_user(user_id):
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return jsonify({"error": "User not found."}), 404

        conn.execute("DELETE FROM emails WHERE user_id = ?", (user_id,))
        conn.execute("DELETE FROM users WHERE id = ?", (user_id,))
        log_audit(
            conn,
            "USER_MGMT",
            "WARNING",
            "Admin",
            f"Offboarded employee {user['full_name']} ({user['email']}) and revoked ThikaMail access.",
        )

    return jsonify({"success": True})


@app.route("/api/admin/send_email", methods=["POST"])
def api_admin_send_email():
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    user_id = data.get("user_id")
    payload_type = data.get("payload_type", "unsafe")
    auto_adaptive = bool(data.get("auto_adaptive", False))
    manual_difficulty = data.get("difficulty", "medium")

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return jsonify({"error": "Target user not found."}), 404

        difficulty = (
            compute_adaptive_difficulty(user["hrn"])
            if auto_adaptive
            else manual_difficulty
        )

        dept_templates = PAYLOAD_TEMPLATES.get(
            user["department"], PAYLOAD_TEMPLATES["General"]
        )
        pool = dept_templates[payload_type]

        if payload_type == "unsafe":
            diff_pool = [e for e in pool if e["difficulty"] == difficulty]
            if diff_pool:
                pool = diff_pool

        payload = random.choice(pool)
        is_safe = 1 if payload_type == "safe" else 0
        sender_name = (
            "Internal Communications" if is_safe else "Automated Security Alert"
        )
        sender_email = (
            "admin@thika.co.ke" if is_safe else "no-reply@external-sys.net"
        )

        conn.execute(
            """
            INSERT INTO emails (
                user_id, sender_name, sender_email, subject, body, link,
                email_type, red_flags, is_safe
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"],
                sender_name,
                sender_email,
                payload["subject"],
                payload["body"],
                payload.get("link", ""),
                payload.get("type", "link"),
                json.dumps(payload.get("redFlags", [])),
                is_safe,
            ),
        )
        mode_tag = "AI-Adaptive" if auto_adaptive else "Manual"
        log_audit(
            conn,
            "CAMPAIGN",
            "INFO",
            "Admin",
            f"Dispatched {payload_type.upper()} ({difficulty.upper()} · {mode_tag}) payload '{payload['subject']}' to {user['full_name']}.",
        )

    return jsonify({"success": True, "difficulty": difficulty})


@app.route("/api/admin/send_custom_email", methods=["POST"])
def api_admin_send_custom_email():
    if "admin_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    data = request.get_json() or {}
    user_id = data.get("user_id")
    is_safe = 1 if data.get("is_safe") else 0
    sender_name = data.get("sender_name", "").strip() or (
        "Internal Operations" if is_safe else "Urgent Account Notice"
    )
    sender_email = data.get("sender_email", "").strip() or (
        "ops@thika.co.ke" if is_safe else "alert@thika-verify-node.net"
    )
    subject = data.get("subject", "").strip()
    body = data.get("body", "").strip()
    link = data.get("link", "").strip()
    email_type = data.get("email_type", "link")
    red_flags = [
        rf.strip() for rf in data.get("red_flags", "").split(",") if rf.strip()
    ]

    if not user_id or not subject or not body:
        return jsonify({"error": "Target user, subject, and body are required."}), 400

    if is_safe == 0 and not red_flags:
        red_flags = [
            "Custom simulated phishing vector injected by Security Console",
            "Unverified sender address or external request",
        ]

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return jsonify({"error": "Target user not found."}), 404

        conn.execute(
            """
            INSERT INTO emails (
                user_id, sender_name, sender_email, subject, body, link,
                email_type, red_flags, is_safe
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user["id"],
                sender_name,
                sender_email,
                subject,
                body,
                link,
                email_type,
                json.dumps(red_flags),
                is_safe,
            ),
        )
        kind = "SAFE" if is_safe else f"CUSTOM PHISH ({email_type.upper()})"
        log_audit(
            conn,
            "CAMPAIGN",
            "INFO",
            "Admin",
            f"Sent custom {kind} email '{subject}' to {user['full_name']}.",
        )

    return jsonify({"success": True})


# --- USER INBOX API ENDPOINTS ---
@app.route("/api/user/inbox")
def api_user_inbox():
    if "employee_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user_id = session["employee_id"]
    with get_db() as conn:
        user = conn.execute(
            "SELECT id, full_name, email, department, hrn FROM users WHERE id = ?",
            (user_id,),
        ).fetchone()
        if not user:
            return jsonify({"error": "Unauthorized"}), 401

        inbox_rows = conn.execute(
            "SELECT * FROM emails WHERE user_id = ? ORDER BY id DESC", (user_id,)
        ).fetchall()

        sent_rows = conn.execute(
            """
            SELECT e.id, e.subject, e.body, e.link, e.created_at, u.full_name AS recipient_name, u.email AS recipient_email
            FROM emails e
            JOIN users u ON e.user_id = u.id
            WHERE e.sender_user_id = ?
            ORDER BY e.id DESC
            """,
            (user_id,),
        ).fetchall()

        colleagues_rows = conn.execute(
            "SELECT id, full_name, email, department FROM users WHERE id != ? ORDER BY full_name ASC",
            (user_id,),
        ).fetchall()

    emails = []
    for row in inbox_rows:
        item = dict(row)
        item["red_flags"] = json.loads(item["red_flags"] or "[]")
        emails.append(item)

    return jsonify(
        {
            "user": dict(user),
            "emails": emails,
            "sent_emails": [dict(r) for r in sent_rows],
            "colleagues": [dict(r) for r in colleagues_rows],
        }
    )


@app.route("/api/user/compose", methods=["POST"])
def api_user_compose():
    if "employee_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    sender_id = session["employee_id"]
    data = request.get_json() or {}
    recipient_email = data.get("recipient_email", "").strip().lower()
    subject = data.get("subject", "").strip()
    body = data.get("body", "").strip()
    link = data.get("link", "").strip()

    if not recipient_email or not subject or not body:
        return jsonify({"error": "Recipient, subject, and message body are required."}), 400

    if not recipient_email.endswith("@thika.co.ke"):
        return (
            jsonify(
                {
                    "error": "Policy Block: ThikaMail is a closed-loop corporate client and only delivers to @thika.co.ke staff."
                }
            ),
            403,
        )

    with get_db() as conn:
        sender = conn.execute("SELECT * FROM users WHERE id = ?", (sender_id,)).fetchone()
        recipient = conn.execute(
            "SELECT * FROM users WHERE email = ?", (recipient_email,)
        ).fetchone()

        if not recipient:
            return jsonify({"error": "No active Thika MSME employee found with that email."}), 404

        if recipient["id"] == sender_id:
            return jsonify({"error": "You cannot send an internal email to yourself."}), 400

        conn.execute(
            """
            INSERT INTO emails (
                user_id, sender_user_id, sender_name, sender_email, subject, body, link,
                email_type, red_flags, is_safe
            ) VALUES (?, ?, ?, ?, ?, ?, ?, 'link', '[]', 1)
            """,
            (
                recipient["id"],
                sender["id"],
                sender["full_name"],
                sender["email"],
                subject,
                body,
                link,
            ),
        )
        log_audit(
            conn,
            "INTERNAL_MAIL",
            "INFO",
            sender["email"],
            f"Sent internal corporate email '{subject}' to {recipient['email']}.",
        )

    return jsonify({"success": True})


@app.route("/api/user/email/<int:email_id>/read", methods=["POST"])
def api_mark_read(email_id):
    if "employee_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    with get_db() as conn:
        conn.execute(
            "UPDATE emails SET is_read = 1 WHERE id = ? AND user_id = ?",
            (email_id, session["employee_id"]),
        )
    return jsonify({"success": True})


@app.route("/api/user/email/<int:email_id>/hesitate", methods=["POST"])
def api_mark_hesitate(email_id):
    if "employee_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user_id = session["employee_id"]
    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        email = conn.execute(
            "SELECT * FROM emails WHERE id = ? AND user_id = ?", (email_id, user_id)
        ).fetchone()
        conn.execute(
            "UPDATE emails SET hesitated = 1 WHERE id = ? AND user_id = ?",
            (email_id, user_id),
        )
        if user and email:
            log_audit(
                conn,
                "TELEMETRY",
                "WARNING",
                user["email"],
                f"Hesitation recorded on '{email['subject']}' (opened trap page and backed out).",
            )
    return jsonify({"success": True})


@app.route("/api/user/email/<int:email_id>/action", methods=["POST"])
def api_email_action(email_id):
    if "employee_id" not in session:
        return jsonify({"error": "Unauthorized"}), 401

    user_id = session["employee_id"]
    data = request.get_json() or {}
    action = data.get("action")
    reason_text = data.get("reason", "Clicked Phishing Link")

    with get_db() as conn:
        user = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
        email = conn.execute(
            "SELECT * FROM emails WHERE id = ? AND user_id = ?", (email_id, user_id)
        ).fetchone()

        if not email or not user:
            return jsonify({"error": "Not found"}), 404

        if email["action_status"]:
            return jsonify({"success": True, "hrn": user["hrn"]})

        new_hrn = user["hrn"]
        false_alarm = False

        if action == "click_safe":
            conn.execute(
                "UPDATE emails SET action_status = 'clicked' WHERE id = ?", (email_id,)
            )
            log_audit(
                conn,
                "TELEMETRY",
                "INFO",
                user["email"],
                f"Verified safe internal link in '{email['subject']}'.",
            )

        elif action == "report":
            conn.execute(
                "UPDATE emails SET action_status = 'reported' WHERE id = ?", (email_id,)
            )
            if email["is_safe"] == 1:
                new_hrn = min(100, user["hrn"] + 7)
                false_alarm = True
                log_audit(
                    conn,
                    "REPORT",
                    "WARNING",
                    user["email"],
                    f"False positive report on legitimate email '{email['subject']}' (HRN +7 -> {new_hrn}).",
                )
            else:
                new_hrn = max(0, user["hrn"] - 10)
                log_audit(
                    conn,
                    "REPORT",
                    "SUCCESS",
                    user["email"],
                    f"Thwarted phishing attack '{email['subject']}' via IT Report (HRN -10 -> {new_hrn}).",
                )
            conn.execute("UPDATE users SET hrn = ? WHERE id = ?", (new_hrn, user_id))

        elif action == "fail":
            status_val = (
                "submitted"
                if email["email_type"] in ("login", "2fa")
                else "clicked"
            )
            conn.execute(
                "UPDATE emails SET action_status = ? WHERE id = ?",
                (status_val, email_id),
            )
            new_hrn = min(100, user["hrn"] + 15)
            conn.execute("UPDATE users SET hrn = ? WHERE id = ?", (new_hrn, user_id))
            conn.execute(
                """
                INSERT INTO threat_logs (user_id, target_name, subject, reason, red_flags)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    user_id,
                    user["full_name"],
                    email["subject"],
                    reason_text,
                    email["red_flags"],
                ),
            )
            log_audit(
                conn,
                "BREACH_SIM",
                "CRITICAL",
                user["email"],
                f"Simulation failure ({reason_text}) on '{email['subject']}' (HRN +15 -> {new_hrn}).",
            )

    return jsonify({"success": True, "hrn": new_hrn, "false_alarm": false_alarm})


if __name__ == "__main__":
    init_db()
    app.run(debug=True)