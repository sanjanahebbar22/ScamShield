
import os
import re
from flask import request
from pathlib import Path
import secrets
import smtplib
from email.message import EmailMessage
from datetime import datetime, timedelta

from flask import Flask, jsonify, request, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from mysql.connector import IntegrityError

from backend.config import get_db_connection

import json
from io import BytesIO
from openpyxl import Workbook

from backend.modules.sms_analyzer import analyze_sms
from backend.modules.url_analyzer import analyze_url
from backend.modules.email_analyzer import analyze_email
from backend.modules.payment_analyzer import analyze_payment
from backend.modules.call_analyzer import analyze_call
from backend.modules.qr_analyzer import analyze_qr
from backend.modules.risk_engine import assess_risk


# Vercel serves files in /public through its static CDN. Keep Flask's own
# static route disabled and use this directory only for HTML page responses.
FRONTEND_DIR = Path(__file__).resolve().parent.parent / "frontend"

app = Flask(__name__, static_folder=None)
print("SCAMSHIELD APP FILE:", __file__)
_secret_key = os.getenv("SECRET_KEY")
if os.getenv("VERCEL") and not _secret_key:
    raise RuntimeError("SECRET_KEY must be set in Vercel Environment Variables.")
app.config["SECRET_KEY"] = _secret_key or "development-only-change-this"
if os.getenv("VERCEL"):
    app.config.update(
        SESSION_COOKIE_SECURE=True,
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
    )

OTP_DEV_MODE = os.getenv("OTP_DEV_MODE", "True").lower() == "true"
OTP_EXPIRY_MINUTES = int(os.getenv("OTP_EXPIRY_MINUTES", "5"))


def send_otp_email(to_email, otp, purpose):
    """Send a one-time code through the configured SMTP provider."""
    host = os.getenv("SMTP_HOST")
    username = os.getenv("SMTP_USERNAME")
    password = os.getenv("SMTP_PASSWORD")
    sender = os.getenv("SMTP_FROM", username)
    port = int(os.getenv("SMTP_PORT", "587"))

    if not all([host, username, password, sender]):
        raise RuntimeError("SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD and SMTP_FROM must be configured.")

    message = EmailMessage()
    message["Subject"] = f"ScamShield {purpose} OTP"
    message["From"] = sender
    message["To"] = to_email
    message.set_content(
        f"Your ScamShield one-time password is: {otp}\n\n"
        f"It expires in {OTP_EXPIRY_MINUTES} minutes. Do not share this code."
    )

    with smtplib.SMTP(host, port, timeout=15) as server:
        server.starttls()
        server.login(username, password)
        server.send_message(message)


# ----------------------------------
# HOME ROUTE
# ----------------------------------

from flask import send_from_directory

@app.route("/", methods=["GET"])
def home():

    if "user_id" not in session:
        return send_from_directory(
            str(FRONTEND_DIR / "pages"),
            "login.html"
        )

    return send_from_directory(
        str(FRONTEND_DIR),
        "index.html"
    )


# ----------------------------------
# DATABASE TEST
# ----------------------------------

@app.route("/test-db", methods=["GET"])
def test_db():
    connection = None

    try:
        connection = get_db_connection()

        if connection.is_connected():
            return jsonify({
                "database": "Connected Successfully",
                "name": "scamshield_db"
            })

    except Exception:
        return jsonify({
            "error": "Database connection failed"
        }), 500

    finally:
        if connection and connection.is_connected():
            connection.close()


# ----------------------------------
# USER REGISTRATION
# ----------------------------------

@app.route("/register", methods=["POST"])
def register():

    data = request.get_json(silent=True) or {}

    username = data.get("username", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not username or not email or not password:
        return jsonify({
            "error": "All fields are required"
        }), 400

    if len(username) > 100:
        return jsonify({
            "error": "Username is too long"
        }), 400

    if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
        return jsonify({
            "error": "Enter a valid email address"
        }), 400

    if len(password) < 8:
        return jsonify({
            "error": "Password must contain at least 8 characters"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        # Generate unique account ID
        account_id = "SS" + secrets.token_hex(6).upper()

        # Hash password
        password_hash = generate_password_hash(password)

        # Create user
        cursor.execute("""
            INSERT INTO users
            (account_id, username, email, password_hash,
             role, is_verified, is_active)
            VALUES (%s, %s, %s, %s, 'USER', 0, 1)
        """, (
            account_id,
            username,
            email,
            password_hash
        ))

        user_id = cursor.lastrowid

        # Generate six-digit OTP
        otp = f"{secrets.randbelow(1000000):06d}"

        otp_hash = generate_password_hash(otp)

        expires_at = datetime.now() + timedelta(
            minutes=OTP_EXPIRY_MINUTES
        )

        # Store hashed OTP
        cursor.execute("""
            INSERT INTO otp_verification
            (user_id, otp_hash, expires_at, is_used)
            VALUES (%s, %s, %s, 0)
        """, (
            user_id,
            otp_hash,
            expires_at
        ))

        connection.commit()

        # Local development prints the code; production sends it by email.
        if OTP_DEV_MODE:
            print("\n========== SCAMSHIELD OTP ==========")
            print("Account ID:", account_id)
            print("Email:", email)
            print("OTP:", otp)
            print("Expires in:", OTP_EXPIRY_MINUTES, "minutes")
            print("====================================\n")
        else:
            try:
                send_otp_email(email, otp, "Account verification")
            except Exception:
                app.logger.exception("Registration OTP email delivery failed")
                # Remove the newly created, still-unverified account so the user
                # can retry registration after email settings are corrected.
                cursor.execute("DELETE FROM otp_verification WHERE user_id = %s", (user_id,))
                cursor.execute("DELETE FROM users WHERE user_id = %s", (user_id,))
                connection.commit()
                return jsonify({"error": "Unable to send verification email. Please try again later."}), 503

        return jsonify({
            "message": "Registration successful. Verify your OTP.",
            "account_id": account_id,
            "email": email,
            "otp_delivery": "Development terminal"
            if OTP_DEV_MODE else "Email"
        }), 201

    except IntegrityError:
        if connection:
            connection.rollback()

        return jsonify({
            "error": "Email or account already exists"
        }), 409

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Registration failed")

        return jsonify({
            "error": "Registration failed. Check server logs."
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ----------------------------------
# OTP VERIFICATION
# ----------------------------------

@app.route("/verify-otp", methods=["POST"])
def verify_otp():

    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    otp = data.get("otp", "").strip()

    if not email or not re.fullmatch(r"\d{6}", otp):
        return jsonify({
            "error": "Valid email and six-digit OTP are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, email
            FROM users
            WHERE email = %s
        """, (email,))

        user = cursor.fetchone()

        if not user:
            return jsonify({
                "error": "Account not found"
            }), 404

        cursor.execute("""
            SELECT otp_id, otp_hash, expires_at, is_used
            FROM otp_verification
            WHERE user_id = %s
            ORDER BY created_at DESC, otp_id DESC
            LIMIT 1
        """, (user["user_id"],))

        otp_record = cursor.fetchone()

        if not otp_record:
            return jsonify({
                "error": "OTP not found"
            }), 404

        if otp_record["is_used"]:
            return jsonify({
                "error": "OTP has already been used"
            }), 400

        if datetime.now() > otp_record["expires_at"]:
            return jsonify({
                "error": "OTP expired. Please register again or request a new OTP."
            }), 400

        if not check_password_hash(
            otp_record["otp_hash"], otp
        ):
            return jsonify({
                "error": "Incorrect OTP"
            }), 400

        cursor.execute("""
            UPDATE otp_verification
            SET is_used = 1
            WHERE otp_id = %s
        """, (otp_record["otp_id"],))

        cursor.execute("""
            UPDATE users
            SET is_verified = 1
            WHERE user_id = %s
        """, (user["user_id"],))

        connection.commit()

        return jsonify({
            "message": "Email verified successfully. You can now log in."
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("OTP verification failed")

        return jsonify({
            "error": "OTP verification failed"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# =====================================
# FORGOT PASSWORD - GENERATE OTP
# =====================================



@app.route("/forgot-password", methods=["POST"])
def forgot_password():
    data = request.get_json(silent=True) or {}
    email = data.get("email", "").strip().lower()

    if not email:
        return jsonify({"error": "Please enter your email address"}), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, account_id, email
            FROM users
            WHERE LOWER(email) = %s AND role = 'USER'
        """, (email,))

        user = cursor.fetchone()

        # Avoid revealing whether an account exists
        if not user:
            return jsonify({
                "message": "If the account exists, an OTP has been generated."
            }), 200

        otp = f"{secrets.randbelow(1000000):06d}"
        otp_hash = generate_password_hash(otp)
        expires_at = datetime.now() + timedelta(minutes=5)

        # Invalidate previous unused reset OTPs
        cursor.execute("""
            UPDATE password_reset_otps
            SET is_used = 1
            WHERE user_id = %s AND is_used = 0
        """, (user["user_id"],))

        cursor.execute("""
            INSERT INTO password_reset_otps
            (user_id, otp_hash, expires_at, is_used, attempts)
            VALUES (%s, %s, %s, 0, 0)
        """, (user["user_id"], otp_hash, expires_at))

        connection.commit()

        if OTP_DEV_MODE:
            print("\n========== SCAMSHIELD PASSWORD RESET OTP ==========")
            print("Account ID:", user["account_id"])
            print("Email:", user["email"])
            print("OTP:", otp)
            print("Expires in: 5 minutes")
            print("===================================================\n")
            message = "OTP generated. Check the Flask terminal."
        else:
            try:
                send_otp_email(user["email"], otp, "Password reset")
            except Exception:
                app.logger.exception("Password reset OTP email delivery failed")
                return jsonify({"error": "Unable to send password reset email. Please try again later."}), 503
            message = "OTP sent to your registered email address."

        return jsonify({"message": message}), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Forgot password OTP generation failed")
        return jsonify({"error": "Unable to generate OTP"}), 500

    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

@app.route("/reset-password", methods=["POST"])
def reset_password():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    otp = data.get("otp", "").strip()
    new_password = data.get("new_password", "")
    confirm_password = data.get("confirm_password", "")

    if not all([email, otp, new_password, confirm_password]):
        return jsonify({"error": "Please fill in all fields"}), 400

    if new_password != confirm_password:
        return jsonify({"error": "Passwords do not match"}), 400

    if len(new_password) < 8:
        return jsonify({"error": "Password must contain at least 8 characters"}), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT u.user_id, r.reset_id, r.otp_hash,
                   r.expires_at, r.attempts
            FROM users u
            JOIN password_reset_otps r ON u.user_id = r.user_id
            WHERE LOWER(u.email) = %s
              AND u.role = 'USER'
              AND r.is_used = 0
            ORDER BY r.created_at DESC, r.reset_id DESC
            LIMIT 1
        """, (email,))

        record = cursor.fetchone()

        if not record:
            return jsonify({"error": "Invalid or expired OTP"}), 400

        if datetime.now() > record["expires_at"]:
            cursor.execute("""
                UPDATE password_reset_otps
                SET is_used = 1
                WHERE reset_id = %s
            """, (record["reset_id"],))
            connection.commit()
            return jsonify({"error": "OTP has expired. Request a new OTP."}), 400

        if record["attempts"] >= 5:
            cursor.execute("""
                UPDATE password_reset_otps
                SET is_used = 1
                WHERE reset_id = %s
            """, (record["reset_id"],))
            connection.commit()
            return jsonify({"error": "Too many incorrect attempts. Request a new OTP."}), 400

        if not check_password_hash(record["otp_hash"], otp):
            cursor.execute("""
                UPDATE password_reset_otps
                SET attempts = attempts + 1
                WHERE reset_id = %s
            """, (record["reset_id"],))
            connection.commit()
            return jsonify({"error": "Incorrect OTP"}), 400

        new_password_hash = generate_password_hash(new_password)

        cursor.execute("""
            UPDATE users
            SET password_hash = %s
            WHERE user_id = %s
        """, (new_password_hash, record["user_id"]))

        cursor.execute("""
            UPDATE password_reset_otps
            SET is_used = 1
            WHERE reset_id = %s
        """, (record["reset_id"],))

        connection.commit()

        return jsonify({
            "message": "Password reset successfully. Please log in with your new password."
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Password reset failed")
        return jsonify({"error": "Unable to reset password"}), 500

    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()

# =====================================
# USER SECURITY ALERTS API
# =====================================

@app.route("/alerts-data", methods=["GET"])
def alerts_data_api():

    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT alert_id, scan_id, alert_message,
                   severity, is_read, created_at
            FROM alerts
            WHERE user_id = %s
            ORDER BY created_at DESC
            LIMIT 100
        """, (session["user_id"],))

        alerts = cursor.fetchall()

        for alert in alerts:
            if alert["created_at"]:
                alert["created_at"] = alert["created_at"].strftime(
                    "%Y-%m-%dT%H:%M:%S"
                )

        return jsonify({"alerts": alerts}), 200

    except Exception:
        app.logger.exception("Loading security alerts failed")
        return jsonify({"error": "Unable to load security alerts."}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

@app.route("/mark-alert-read/<int:alert_id>", methods=["POST"])
def mark_alert_read_api(alert_id):

    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE alerts
            SET is_read = 1
            WHERE alert_id = %s AND user_id = %s
        """, (alert_id, session["user_id"]))

        if cursor.rowcount == 0:
            connection.rollback()
            return jsonify({"error": "Alert not found."}), 404

        connection.commit()

        return jsonify({
            "message": "Alert marked as read."
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Marking alert as read failed")
        return jsonify({"error": "Unable to update alert."}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ----------------------------------
# USER LOGIN
# ----------------------------------

@app.route("/login", methods=["POST"])
def login():

    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "error": "Email and password are required"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, account_id, username,
                   email, password_hash, role,
                   is_verified, is_active
            FROM users
            WHERE email = %s
        """, (email,))

        user = cursor.fetchone()

        if not user or not check_password_hash(
            user["password_hash"], password
        ):
            return jsonify({
                "error": "Invalid email or password"
            }), 401

        if not user["is_verified"]:
            return jsonify({
                "error": "Please verify your email first"
            }), 403

        if not user["is_active"]:
            return jsonify({
                "error": "Account is inactive"
            }), 403

        device_info = request.headers.get(
            "User-Agent", "Unknown device"
        )[:255]

        ip_address = request.remote_addr

        cursor.execute("""
            INSERT INTO login_activity
            (user_id, device_info, ip_address)
            VALUES (%s, %s, %s)
        """, (
            user["user_id"],
            device_info,
            ip_address
        ))

        login_id = cursor.lastrowid

        connection.commit()

        session.clear()
        session["user_id"] = user["user_id"]
        session["role"] = user["role"]
        session["login_id"] = login_id

        return jsonify({
            "message": "Login successful",
            "account_id": user["account_id"],
            "username": user["username"],
            "role": user["role"]
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Login failed")

        return jsonify({
            "error": "Login failed"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# ----------------------------------
# ADMIN LOGIN
# ----------------------------------

@app.route("/admin-login", methods=["POST"])
def admin_login():

    data = request.get_json(silent=True) or {}

    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    if not email or not password:
        return jsonify({
            "error": "Email and password are required."
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, account_id, username,
                   email, password_hash, role,
                   is_verified, is_active
            FROM users
            WHERE email = %s
        """, (email,))

        user = cursor.fetchone()

        if not user or not check_password_hash(
            user["password_hash"], password
        ):
            return jsonify({
                "error": "Invalid email or password."
            }), 401

        if user["role"] != "ADMIN":
            return jsonify({
                "error": "Access denied. Admin account required."
            }), 403

        if not user["is_verified"]:
            return jsonify({
                "error": "Admin account is not verified."
            }), 403

        if not user["is_active"]:
            return jsonify({
                "error": "Admin account is inactive."
            }), 403

        device_info = request.headers.get(
            "User-Agent", "Unknown device"
        )[:255]

        ip_address = request.remote_addr

        cursor.execute("""
            INSERT INTO login_activity
            (user_id, device_info, ip_address)
            VALUES (%s, %s, %s)
        """, (
            user["user_id"],
            device_info,
            ip_address
        ))

        login_id = cursor.lastrowid
        connection.commit()

        session.clear()
        session["user_id"] = user["user_id"]
        session["role"] = "ADMIN"
        session["login_id"] = login_id

        return jsonify({
            "message": "Admin login successful.",
            "username": user["username"],
            "role": "ADMIN"
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Admin login failed")

        return jsonify({
            "error": "Admin login failed."
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ----------------------------------
# USER LOGOUT
# ----------------------------------

@app.route("/logout", methods=["POST"])
def logout():

    if "user_id" not in session:
        return jsonify({
            "error": "Please log in first"
        }), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE login_activity
            SET logout_time = NOW()
            WHERE login_id = %s AND user_id = %s
        """, (
            session["login_id"],
            session["user_id"]
        ))

        connection.commit()

        session.clear()

        return jsonify({
            "message": "Logged out successfully"
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Logout failed")

        return jsonify({
            "error": "Logout failed"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# USER SCAN HISTORY API

@app.route("/scan-history-data", methods=["GET"])
def scan_history_data_api():

    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 401

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        user_id = session["user_id"]

        cursor.execute("""
            SELECT
                scan_id,
                module_type,
                scanned_content,
                risk_score,
                classification,
                scanned_at
            FROM scan_history
            WHERE user_id = %s
              AND is_deleted_by_user = 0
            ORDER BY scanned_at DESC
        """, (user_id,))

        scans = cursor.fetchall()

        return jsonify({
            "scans": scans
        })

    except Exception as e:
        print("User scan history error:", e)

        return jsonify({
            "error": "Unable to load scan history"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()

# =====================================
# MY PROFILE - USER PROFILE API
# =====================================

@app.route("/profile-data", methods=["GET"])
def profile_data_api():

    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        user_id = session["user_id"]

        # Fetch logged-in user's profile
        cursor.execute("""
            SELECT user_id, account_id, username, email
            FROM users
            WHERE user_id = %s
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        # Fetch login history for this user only
        cursor.execute("""
            SELECT login_id, device_info, ip_address,
                   login_time, logout_time
            FROM login_activity
            WHERE user_id = %s
            ORDER BY login_time DESC
            LIMIT 20
        """, (user_id,))

        login_history = cursor.fetchall()
        for login in login_history:
            for field in ("login_time", "logout_time"):
                if login[field]:
                    login[field] = login[field].strftime("%Y-%m-%dT%H:%M:%S")

        return jsonify({
            "profile": user,
            "login_history": login_history
        }), 200

    except Exception:
        app.logger.exception("Profile loading failed")
        return jsonify({"error": "Unable to load profile"}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# =====================================
# MY PROFILE - CHANGE PASSWORD API
# =====================================

@app.route("/change-password", methods=["POST"])
def change_password_api():

    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 401

    data = request.get_json(silent=True) or {}

    current_password = data.get("current_password", "")
    new_password = data.get("new_password", "")
    confirm_password = data.get("confirm_password", "")

    if not current_password or not new_password or not confirm_password:
        return jsonify({"error": "All password fields are required"}), 400

    if len(new_password) < 8:
        return jsonify({
            "error": "New password must contain at least 8 characters"
        }), 400

    if new_password != confirm_password:
        return jsonify({"error": "New passwords do not match"}), 400

    if current_password == new_password:
        return jsonify({
            "error": "New password must be different from current password"
        }), 400

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        user_id = session["user_id"]

        cursor.execute("""
            SELECT password_hash
            FROM users
            WHERE user_id = %s
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        # Verify current password
        if not check_password_hash(
            user["password_hash"], current_password
        ):
            return jsonify({
                "error": "Current password is incorrect"
            }), 400

        # Store new password securely as a hash
        new_password_hash = generate_password_hash(new_password)

        cursor.execute("""
            UPDATE users
            SET password_hash = %s
            WHERE user_id = %s
        """, (new_password_hash, user_id))

        connection.commit()

        return jsonify({
            "message": "Password changed successfully"
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Password change failed")
        return jsonify({"error": "Unable to change password"}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ----------------------------------
# RUN APPLICATION
# ----------------------------------
# ----------------------------------
# AUTHENTICATION PAGE ROUTES
# ----------------------------------

@app.route("/login-page", methods=["GET"])
def login_page():
    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "login.html"
    )
@app.route("/admin-login-page", methods=["GET"])
def admin_login_page():
    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "admin_login.html"
    )

@app.route("/register-page", methods=["GET"])
def register_page():
    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "register.html"
    )


@app.route("/verify-page", methods=["GET"])
def verify_page():
    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "verify.html"
    )

# =====================================
# QR CODE IMAGE UPLOAD API
# =====================================

@app.route("/analyze-qr-image", methods=["POST"])
def analyze_qr_image_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    if "qr_image" not in request.files:
        return jsonify({"error": "Please upload a QR image."}), 400

    image = request.files["qr_image"]
    if not image.filename:
        return jsonify({"error": "No image selected."}), 400

    extension = Path(image.filename).suffix.lower()
    if extension not in {".png", ".jpg", ".jpeg"}:
        return jsonify({"error": "Only PNG, JPG and JPEG images are supported."}), 400

    connection = None
    cursor = None

    try:
        import numpy as np
        import cv2

        image_bytes = image.read()
        if not image_bytes or len(image_bytes) > 5 * 1024 * 1024:
            return jsonify({"error": "Image is empty or exceeds the 5 MB limit."}), 400

        image_array = np.frombuffer(image_bytes, np.uint8)
        decoded_image = cv2.imdecode(image_array, cv2.IMREAD_COLOR)
        if decoded_image is None:
            return jsonify({"error": "Invalid image file."}), 400

        height, width = decoded_image.shape[:2]
        if height * width > 12000000:
            return jsonify({"error": "Image dimensions are too large."}), 400

        detector = cv2.QRCodeDetector()
        decoded_text, points, _ = detector.detectAndDecode(decoded_image)
        if not decoded_text:
            return jsonify({"error": "No readable QR code found."}), 400

        analysis_result = analyze_qr(decoded_text)
        risk_result = assess_risk(analysis_result)
        risk_score = int(risk_result["risk_score"])
        classification = risk_result["classification"].upper()
        explanation = risk_result.get("explanation", "")
        indicators = risk_result.get("detected_indicators", [])

        if classification not in ("SAFE", "SUSPICIOUS", "HIGH_RISK"):
            raise ValueError("Invalid risk classification returned.")
        if not 1 <= risk_score <= 100:
            raise ValueError("Risk score must be between 1 and 100.")

        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        user_id = session["user_id"]

        cursor.execute("SELECT username FROM users WHERE user_id = %s", (user_id,))
        user = cursor.fetchone()
        if not user:
            return jsonify({"error": "User account not found."}), 404

        # Keep a user-visible history row and a separate permanent admin audit row.
        cursor.execute("""
            INSERT INTO scan_history
            (user_id, module_type, scanned_content, risk_score,
             classification, is_deleted_by_user)
            VALUES (%s, 'QR_CODE', %s, %s, %s, 0)
        """, (user_id, decoded_text, risk_score, classification))
        scan_id = cursor.lastrowid

        cursor.execute("""
            INSERT INTO risk_assessment
            (scan_id, risk_score, risk_level, explanation, detected_indicators)
            VALUES (%s, %s, %s, %s, %s)
        """, (scan_id, risk_score, classification, explanation, json.dumps(indicators)))

        cursor.execute("""
            INSERT INTO admin_audit_logs
            (scan_id, user_id, username_snapshot, module_type,
             content_snapshot, risk_score, classification, action_type)
            VALUES (%s, %s, %s, 'QR', %s, %s, %s, 'SCAN_CREATED')
        """, (scan_id, user_id, user["username"], decoded_text, risk_score, classification))

        if classification in ("SUSPICIOUS", "HIGH_RISK"):
            severity = "CRITICAL" if classification == "HIGH_RISK" else "MEDIUM"
            alert_message = (
                f"QR scan #{scan_id} detected as {classification}. "
                f"Risk score: {risk_score}/100."
            )
            cursor.execute("""
                INSERT INTO alerts (user_id, scan_id, alert_message, severity)
                VALUES (%s, %s, %s, %s)
            """, (user_id, scan_id, alert_message, severity))

        connection.commit()
        return jsonify({
            "message": "QR code analyzed and saved successfully.",
            "scan_id": scan_id,
            "decoded_information": analysis_result,
            "risk_assessment": risk_result,
            "saved_to_database": True
        }), 200

    except ValueError as e:
        if connection:
            connection.rollback()
        return jsonify({"error": str(e)}), 400
    except Exception:
        if connection:
            connection.rollback()
        app.logger.exception("QR analysis and database saving failed")
        return jsonify({"error": "QR analysis or database saving failed. Check server logs."}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


@app.route("/dashboard-data", methods=["GET"])
def dashboard_data_api():
    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    connection = None
    cursor = None
    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)
        user_id = session["user_id"]

        cursor.execute("""
            SELECT
                COUNT(*) AS total_scans,
                COALESCE(SUM(CASE WHEN UPPER(classification) = 'SAFE' THEN 1 ELSE 0 END), 0) AS safe_scans,
                COALESCE(SUM(CASE WHEN UPPER(classification) = 'SUSPICIOUS' THEN 1 ELSE 0 END), 0) AS suspicious_scans,
                COALESCE(SUM(CASE WHEN UPPER(classification) = 'HIGH_RISK' THEN 1 ELSE 0 END), 0) AS high_risk_scans
            FROM scan_history
            WHERE user_id = %s AND is_deleted_by_user = 0
        """, (user_id,))
        stats = cursor.fetchone() or {}

        cursor.execute("""
            SELECT scan_id, module_type, scanned_content, risk_score, classification
            FROM scan_history
            WHERE user_id = %s AND is_deleted_by_user = 1
            ORDER BY scan_id DESC
            LIMIT 10
        """, (user_id,))
        recent_scans = cursor.fetchall()

        return jsonify({"stats": stats, "recent_scans": recent_scans}), 200
    except Exception:
        app.logger.exception("Dashboard data loading failed")
        return jsonify({"error": "Unable to load dashboard data."}), 500
    finally:
        if cursor:
            cursor.close()
        if connection and connection.is_connected():
            connection.close()


# =====================================
# SMS ANALYZER API
# =====================================


# =====================================
# SMS ANALYZER API WITH MYSQL STORAGE
# =====================================

@app.route("/analyze-sms", methods=["POST"])
def analyze_sms_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    data = request.get_json(silent=True) or {}
    sms_text = data.get("sms_content", "").strip()

    if not sms_text:
        return jsonify({"error": "Please enter an SMS message."}), 400

    if len(sms_text) > 10000:
        return jsonify({"error": "SMS message is too long."}), 400

    connection = None
    cursor = None

    try:
        # Run the existing analyzers
        analysis_result = analyze_sms(sms_text)
        risk_result = assess_risk(analysis_result)

        # Read risk assessment
        risk_score = int(risk_result["risk_score"])
        classification = risk_result["classification"].upper()
        explanation = risk_result.get("explanation", "")
        indicators = risk_result.get("detected_indicators", [])

        if classification not in ("SAFE", "SUSPICIOUS", "HIGH_RISK"):
            raise ValueError("Invalid risk classification returned.")

        if not 1 <= risk_score <= 100:
            raise ValueError("Risk score must be between 1 and 100.")

        # Connect to database
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        user_id = session["user_id"]

        # Get username for the permanent admin record
        cursor.execute("""
            SELECT username
            FROM users
            WHERE user_id = %s
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User account not found."}), 404

        # 1. Save complete scan in user scan history
        cursor.execute("""
            INSERT INTO scan_history
            (user_id, module_type, scanned_content,
             risk_score, classification, is_deleted_by_user)
            VALUES (%s, 'SMS', %s, %s, %s, 0)
        """, (
            user_id,
            sms_text,
            risk_score,
            classification
        ))

        scan_id = cursor.lastrowid

        # 2. Save detailed risk assessment
        cursor.execute("""
            INSERT INTO risk_assessment
            (scan_id, risk_score, risk_level,
             explanation, detected_indicators)
            VALUES (%s, %s, %s, %s, %s)
        """, (
            scan_id,
            risk_score,
            classification,
            explanation,
            json.dumps(indicators)
        ))

        # 3. Save independent admin audit record
        cursor.execute("""
            INSERT INTO admin_audit_logs
            (scan_id, user_id, username_snapshot,
             module_type, content_snapshot, risk_score,
             classification, action_type)
            VALUES (%s, %s, %s, 'SMS', %s, %s, %s, 'SCAN_CREATED')
        """, (
            scan_id,
            user_id,
            user["username"],
            sms_text,
            risk_score,
            classification
        ))

        # 4. Generate alert for suspicious or high-risk scans
        if classification == "HIGH_RISK":
            severity = "CRITICAL"
        elif classification == "SUSPICIOUS":
            severity = "MEDIUM"
        else:
            severity = None

        if severity:
            alert_message = (
                f"SMS scan #{scan_id} detected as "
                f"{classification}. Risk score: {risk_score}/100."
            )

            cursor.execute("""
                INSERT INTO alerts
                (user_id, scan_id, alert_message, severity)
                VALUES (%s, %s, %s, %s)
            """, (
                user_id,
                scan_id,
                alert_message,
                severity
            ))

        # Save all records together
        connection.commit()

        return jsonify({
            "message": "SMS analyzed and saved successfully.",
            "scan_id": scan_id,
            "analysis": analysis_result,
            "risk_assessment": risk_result,
            "saved_to_database": True
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("SMS analysis and database saving failed")

        return jsonify({
            "error": "SMS analysis or database saving failed. Check server logs."
        }), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# =====================================
# COMMON DATABASE SAVE FUNCTION
# =====================================

def save_analyzer_scan(module_type, scanned_content, risk_result):

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor(dictionary=True)

        user_id = session["user_id"]

        cursor.execute("""
            SELECT username
            FROM users
            WHERE user_id = %s
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            raise ValueError("User account not found.")

        risk_score = int(risk_result["risk_score"])
        classification = risk_result["classification"]
        explanation = risk_result.get("explanation", "")
        indicators = risk_result.get("detected_indicators", [])

        # Save scan history
        cursor.execute("""
            INSERT INTO scan_history
            (user_id, module_type, scanned_content,
             risk_score, classification, is_deleted_by_user)
            VALUES (%s, %s, %s, %s, %s, 0)
        """, (
            user_id,
            module_type,
            scanned_content,
            risk_score,
            classification
        ))

        scan_id = cursor.lastrowid

        # Save detailed risk assessment
        cursor.execute("""
            INSERT INTO risk_assessment
            (scan_id, risk_score, risk_level,
             explanation, detected_indicators)
            VALUES (%s, %s, %s, %s, %s)
        """, (
            scan_id,
            risk_score,
            classification,
            explanation,
            json.dumps(indicators)
        ))

        # Save permanent admin audit record
        cursor.execute("""
            INSERT INTO admin_audit_logs
            (scan_id, user_id, username_snapshot,
             module_type, content_snapshot, risk_score,
             classification, action_type)
            VALUES (%s, %s, %s, %s, %s, %s, %s, 'SCAN_CREATED')
        """, (
            scan_id,
            user_id,
            user["username"],
            module_type,
            scanned_content,
            risk_score,
            classification
        ))

        # Generate alert for suspicious scans
        if classification in ("SUSPICIOUS", "HIGH_RISK"):

            severity = (
                "CRITICAL"
                if classification == "HIGH_RISK"
                else "MEDIUM"
            )

            alert_message = (
                f"{module_type} scan #{scan_id} detected as "
                f"{classification}. Risk score: {risk_score}/100."
            )

            cursor.execute("""
                INSERT INTO alerts
                (user_id, scan_id, alert_message, severity)
                VALUES (%s, %s, %s, %s)
            """, (
                user_id,
                scan_id,
                alert_message,
                severity
            ))

        connection.commit()
        return scan_id

    except Exception:
        if connection:
            connection.rollback()
        raise

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()


# =====================================
# URL ANALYZER API
# =====================================

@app.route("/analyze-url", methods=["POST"])
def analyze_url_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    data = request.get_json(silent=True) or {}
    url = data.get("url", "")

    if not isinstance(url, str) or not url.strip():
        return jsonify({"error": "Please enter a URL."}), 400

    if len(url) > 5000:
        return jsonify({"error": "URL is too long."}), 400

    try:
        analysis_result = analyze_url(url)
        risk_result = assess_risk(analysis_result)
        scan_id = save_analyzer_scan("URL", url, risk_result)
        

        return jsonify({
            "message": "URL analyzed successfully.",
            "scan_id": scan_id,
            "analysis": analysis_result,
            "risk_assessment": risk_result,
            "saved_to_database": True
        }), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    except Exception:
        app.logger.exception("URL analysis failed")
        return jsonify({
            "error": "URL analysis failed. Check server logs."
        }), 500


# =====================================
# EMAIL ANALYZER API
# =====================================

@app.route("/analyze-email", methods=["POST"])
def analyze_email_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    data = request.get_json(silent=True) or {}

    sender = data.get("sender", "")
    subject = data.get("subject", "")
    body = data.get("body", "")

    if not all(
        isinstance(value, str) and value.strip()
        for value in [sender, subject, body]
    ):
        return jsonify({
            "error": "Sender, subject and body are required."
        }), 400

    if len(sender) > 500 or len(subject) > 1000 or len(body) > 20000:
        return jsonify({"error": "Email content is too long."}), 400

    email_content = (
        f"Sender: {sender}\n"
        f"Subject: {subject}\n"
        f"Body: {body}"
    )

    try:
        analysis_result = analyze_email(sender, subject, body)
        risk_result = assess_risk(analysis_result)

        scan_id = save_analyzer_scan(
            "EMAIL", email_content, risk_result
        )

        return jsonify({
            "message": "Email analyzed successfully.",
            "scan_id": scan_id,
            "analysis": analysis_result,
            "risk_assessment": risk_result,
            "saved_to_database": True
        }), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    except Exception:
        app.logger.exception("Email analysis failed")
        return jsonify({
            "error": "Email analysis failed. Check server logs."
        }), 500


# =====================================
# PAYMENT ANALYZER API
# =====================================

@app.route("/analyze-payment", methods=["POST"])
def analyze_payment_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    data = request.get_json(silent=True) or {}
    payment_text = data.get("payment_text", "")

    if not isinstance(payment_text, str) or not payment_text.strip():
        return jsonify({
            "error": "Please enter payment information."
        }), 400

    if len(payment_text) > 10000:
        return jsonify({"error": "Payment information is too long."}), 400

    try:
        analysis_result = analyze_payment(payment_text)
        risk_result = assess_risk(analysis_result)

        scan_id = save_analyzer_scan(
            "PAYMENT", payment_text, risk_result
        )

        return jsonify({
            "message": "Payment analyzed successfully.",
            "scan_id": scan_id,
            "analysis": analysis_result,
            "risk_assessment": risk_result,
            "saved_to_database": True
        }), 200

    except ValueError as e:
        return jsonify({"error": str(e)}), 400

    except Exception:
        app.logger.exception("Payment analysis failed")
        return jsonify({
            "error": "Payment analysis failed. Check server logs."
        }), 500


# =====================================
# CALL TRANSCRIPT ANALYZER API
# =====================================


@app.route("/analyze-call", methods=["POST"])
def analyze_call_api():

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    data = request.get_json(silent=True) or {}
    transcript = data.get("transcript", "").strip()

    if not transcript:
        return jsonify({"error": "Call transcript is required."}), 400

    try:
        analysis_result = analyze_call(transcript)
        risk_result = assess_risk(analysis_result)

        # IMPORTANT: Use CALL_TRANSCRIPT to match MySQL ENUM
        save_analyzer_scan(
            "CALL_TRANSCRIPT",
            transcript,
            risk_result
        )

        return jsonify({
            "success": True,
            "risk_assessment": risk_result
        }), 200

    except ValueError as error:
        return jsonify({"error": str(error)}), 400

    except Exception as error:
        print("CALL ANALYSIS ERROR:", error)
        return jsonify({
            "error": "Call transcript analysis failed. Check server logs."
        }), 500


# =====================================
# DELETE USER SCAN HISTORY ENTRY
# =====================================


# =====================================
# DELETE USER SCAN HISTORY ENTRY
# =====================================

@app.route("/delete-scan/<int:scan_id>", methods=["DELETE"])
def delete_scan_api(scan_id):

    if "user_id" not in session:
        return jsonify({"error": "Please login first."}), 401

    connection = None
    cursor = None

    try:
        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            UPDATE scan_history
            SET is_deleted_by_user = 1
            WHERE scan_id = %s
              AND user_id = %s
              AND is_deleted_by_user = 0
        """, (scan_id, session["user_id"]))

        if cursor.rowcount == 0:
            connection.rollback()
            return jsonify({
                "error": "Scan not found or already deleted."
            }), 404

        connection.commit()

        return jsonify({
            "message": "Scan removed from your history."
        }), 200

    except Exception:
        if connection:
            connection.rollback()

        app.logger.exception("Scan deletion failed")
        return jsonify({"error": "Unable to delete scan."}), 500

    finally:
        if cursor:
            cursor.close()

        if connection and connection.is_connected():
            connection.close()

# ADMIN DASHBOARD
@app.route("/admin-dashboard")
def admin_dashboard():

    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "admin_dashboard.html"
    )

@app.route("/admin-scan-history")
def admin_scan_history():

    if "user_id" not in session or session.get("role") != "ADMIN":
        return "Unauthorized Access", 403

    return send_from_directory(
        str(FRONTEND_DIR / "pages"),
        "admin_scan_history.html"
    )

# ADMIN DASHBOARD DATA API
@app.route("/admin-dashboard-data", methods=["GET"])
def admin_dashboard_data():

    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Total registered users
        cursor.execute("""
            SELECT COUNT(*) AS total_users
            FROM users
            WHERE role = 'USER'
        """)
        total_users = cursor.fetchone()["total_users"]

        # Active users
        cursor.execute("""
            SELECT COUNT(*) AS active_users
            FROM users
            WHERE role = 'USER' AND is_active = 1
        """)
        active_users = cursor.fetchone()["active_users"]

        # Total scans
        cursor.execute("""
            SELECT COUNT(*) AS total_scans
            FROM scan_history
        """)
        total_scans = cursor.fetchone()["total_scans"]

        # High-risk scans
        cursor.execute("""
            SELECT COUNT(DISTINCT sh.scan_id) AS high_risk_scans
            FROM scan_history sh
            JOIN risk_assessment ra
                ON sh.scan_id = ra.scan_id
            WHERE UPPER(ra.risk_level) = 'HIGH_RISK'
        """)
        high_risk_scans = cursor.fetchone()["high_risk_scans"]

        # Recent scans
        cursor.execute("""
            SELECT
                sh.scan_id,
                sh.module_type,
                sh.classification,
                sh.risk_score,
                sh.scanned_at
            FROM scan_history sh
            ORDER BY sh.scanned_at DESC
            LIMIT 10
        """)
        recent_scans = cursor.fetchall()

        # Registered users
        cursor.execute("""
    SELECT
        user_id,
        account_id,
        username,
        email,
        is_active
    FROM users
    WHERE role = 'USER'
    ORDER BY created_at DESC
    LIMIT 10
""")
        users = cursor.fetchall()

        # Recent login activity
        cursor.execute("""
            SELECT
                la.login_id,
                u.username,
                u.email,
                la.device_info,
                la.ip_address,
                la.login_time,
                la.logout_time
            FROM login_activity la
            JOIN users u
                ON la.user_id = u.user_id
            ORDER BY la.login_time DESC
            LIMIT 10
        """)
        admin_activity = cursor.fetchall()

        # Return all dashboard information
        return jsonify({
            "stats": {
                "total_users": total_users,
                "active_users": active_users,
                "total_scans": total_scans,
                "high_risk_scans": high_risk_scans
            },
            "recent_scans": recent_scans,
            "users": users,
            "admin_activity": admin_activity
        })

    except Exception as e:
        print("Admin dashboard error:", e)
        return jsonify({
            "error": "Unable to load dashboard data"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()

# ADMIN ACTIVATE / DEACTIVATE USER
@app.route("/admin-toggle-user/<int:user_id>", methods=["POST"])
def admin_toggle_user(user_id):

    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Check whether the user exists
        cursor.execute("""
            SELECT user_id, is_active
            FROM users
            WHERE user_id = %s AND role = 'USER'
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        # Toggle account status
        new_status = 0 if user["is_active"] else 1

        cursor.execute("""
            UPDATE users
            SET is_active = %s
            WHERE user_id = %s AND role = 'USER'
        """, (new_status, user_id))

        conn.commit()

        return jsonify({
            "success": True,
            "is_active": new_status,
            "message": "User activated successfully" if new_status
                       else "User deactivated successfully"
        })

    except Exception as e:
        if conn:
            conn.rollback()

        print("User status update error:", e)

        return jsonify({
            "error": "Unable to update user status"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()

# ----------------------------------
# ADMIN - DOWNLOAD COMPLETE EXCEL REPORT
# ----------------------------------

@app.route("/admin-export-excel", methods=["GET"])
def admin_export_excel():

    # Only authenticated Admin can export
    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        workbook = Workbook()

        # Remove default worksheet
        default_sheet = workbook.active
        workbook.remove(default_sheet)

        # Helper to create formatted worksheets
        def create_sheet(sheet_name, headers, records):

            ws = workbook.create_sheet(title=sheet_name)

            ws.append(headers)

            for record in records:
                row = []

                for header in headers:
                    value = record.get(header)

                    # Keep JSON indicators readable in Excel
                    if isinstance(value, (dict, list)):
                        value = json.dumps(value, ensure_ascii=False)

                    # Prevent scanned text from being treated as formulas
                    if isinstance(value, str) and value.startswith(
                        ("=", "+", "-", "@")
                    ):
                        value = "'" + value

                    row.append(value)

                ws.append(row)

            # Format header
            from openpyxl.styles import Font, PatternFill, Alignment

            for cell in ws[1]:
                cell.font = Font(bold=True, color="FFFFFF")
                cell.fill = PatternFill(
                    start_color="9E1748",
                    end_color="9E1748",
                    fill_type="solid"
                )
                cell.alignment = Alignment(
                    horizontal="center",
                    vertical="center"
                )

            # Filter and freeze header
            ws.auto_filter.ref = ws.dimensions
            ws.freeze_panes = "A2"

            # Adjust column widths
            for column in ws.columns:
                column_letter = column[0].column_letter
                max_length = max(
                    len(str(cell.value or ""))
                    for cell in column
                )

                ws.column_dimensions[column_letter].width = min(
                    max(max_length + 3, 15), 60
                )

            return ws

        # SHEET 1: USER RECORDS

        cursor.execute("""
            SELECT
                user_id AS User_ID,
                account_id AS Account_ID,
                username AS Username,
                email AS Email,
                role AS Role,
                is_verified AS Is_Verified,
                is_active AS Is_Active,
                created_at AS Registration_Date
            FROM users
            ORDER BY created_at DESC
        """)

        users = cursor.fetchall()

        create_sheet(
            "User Records",
            [
                "User_ID", "Account_ID", "Username", "Email",
                "Role", "Is_Verified", "Is_Active",
                "Registration_Date"
            ],
            users
        )

        # SHEET 2: COMPLETE SCAN HISTORY

        cursor.execute("""
            SELECT
                scan_id AS Scan_ID,
                user_id AS User_ID,
                module_type AS Module_Type,
                scanned_content AS Scanned_Content,
                risk_score AS Risk_Score,
                classification AS Classification,
                is_deleted_by_user AS Deleted_By_User,
                scanned_at AS Scanned_At
            FROM scan_history
            ORDER BY scanned_at DESC
        """)

        scans = cursor.fetchall()

        create_sheet(
            "Complete Scan History",
            [
                "Scan_ID", "User_ID", "Module_Type",
                "Scanned_Content", "Risk_Score",
                "Classification", "Deleted_By_User",
                "Scanned_At"
            ],
            scans
        )

        # SHEET 3: RISK ASSESSMENT

        cursor.execute("""
            SELECT
                assessment_id AS Assessment_ID,
                scan_id AS Scan_ID,
                risk_score AS Risk_Score,
                risk_level AS Risk_Level,
                explanation AS Explanation,
                detected_indicators AS Detected_Indicators,
                assessed_at AS Assessed_At
            FROM risk_assessment
            ORDER BY assessed_at DESC
        """)

        assessments = cursor.fetchall()

        create_sheet(
            "Risk Assessment",
            [
                "Assessment_ID", "Scan_ID", "Risk_Score",
                "Risk_Level", "Explanation",
                "Detected_Indicators", "Assessed_At"
            ],
            assessments
        )

        # SHEET 4: LOGIN ACTIVITY

        cursor.execute("""
            SELECT
                la.login_id AS Login_ID,
                la.user_id AS User_ID,
                u.username AS Username,
                u.email AS Email,
                la.device_info AS Device_Info,
                la.ip_address AS IP_Address,
                la.login_time AS Login_Time,
                la.logout_time AS Logout_Time
            FROM login_activity la
            JOIN users u
                ON la.user_id = u.user_id
            ORDER BY la.login_time DESC
        """)

        activities = cursor.fetchall()

        create_sheet(
            "Login Activity",
            [
                "Login_ID", "User_ID", "Username", "Email",
                "Device_Info", "IP_Address",
                "Login_Time", "Logout_Time"
            ],
            activities
        )

        # Prepare Excel file in memory
        output = BytesIO()
        workbook.save(output)
        output.seek(0)

        return send_file(
            output,
            as_attachment=True,
            download_name="ScamShield_Full_Admin_Report.xlsx",
            mimetype=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        )

    except Exception as e:

        print("Excel export error:", e)

        return jsonify({
            "error": "Unable to generate Excel report"
        }), 500

    finally:

        if cursor:
            cursor.close()

        if conn:
            conn.close()


# =====================================
# USER SCAN HISTORY EXCEL EXPORT
# =====================================

@app.route("/user-export-scan-history", methods=["GET"])
def user_export_scan_history():

    # Only logged-in users can export their own scans
    if "user_id" not in session or session.get("role") != "USER":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        cursor.execute("""
            SELECT
                scan_id AS Scan_ID,
                module_type AS Module_Type,
                scanned_content AS Scanned_Content,
                risk_score AS Risk_Score,
                classification AS Classification,
                scanned_at AS Scanned_At
            FROM scan_history
            WHERE user_id = %s
              AND is_deleted_by_user = 0
            ORDER BY scanned_at DESC
        """, (session["user_id"],))

        scans = cursor.fetchall()

        workbook = Workbook()
        ws = workbook.active
        ws.title = "My Scan History"

        headers = [
            "Scan_ID",
            "Module_Type",
            "Scanned_Content",
            "Risk_Score",
            "Classification",
            "Scanned_At"
        ]

        ws.append(headers)

        for scan in scans:
            row = []

            for header in headers:
                value = scan.get(header)

                # Prevent Excel formula injection
                if isinstance(value, str) and value.startswith(
                    ("=", "+", "-", "@")
                ):
                    value = "'" + value

                row.append(value)

            ws.append(row)

        # Format header
        from openpyxl.styles import Font, PatternFill, Alignment

        for cell in ws[1]:
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = PatternFill(
                start_color="2878B5",
                end_color="2878B5",
                fill_type="solid"
            )
            cell.alignment = Alignment(
                horizontal="center",
                vertical="center"
            )

        # Enable Excel filters and freeze header
        ws.auto_filter.ref = ws.dimensions
        ws.freeze_panes = "A2"

        # Adjust column widths
        for column in ws.columns:
            column_letter = column[0].column_letter

            max_length = max(
                len(str(cell.value or ""))
                for cell in column
            )

            ws.column_dimensions[column_letter].width = min(
                max(max_length + 3, 15), 60
            )

        # Prepare downloadable file
        output = BytesIO()
        workbook.save(output)
        output.seek(0)

        return send_file(
            output,
            as_attachment=True,
            download_name="My_ScamShield_Scan_History.xlsx",
            mimetype=(
                "application/vnd.openxmlformats-officedocument."
                "spreadsheetml.sheet"
            )
        )

    except Exception:
        app.logger.exception("User scan history export failed")

        return jsonify({
            "error": "Unable to download scan history."
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn and conn.is_connected():
            conn.close()

# ----------------------------------
# ADMIN - SCAN HISTORY API
# ----------------------------------

@app.route("/admin-scan-history-data", methods=["GET"])
def admin_scan_history_data():

    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        page = max(int(request.args.get("page", 1)), 1)
        per_page = 20
        offset = (page - 1) * per_page

        search = request.args.get("search", "").strip()
        module = request.args.get("module", "").strip()
        risk = request.args.get("risk", "").strip()
        scan_date = request.args.get("date", "").strip()

        conditions = []
        params = []

        if search:
            conditions.append("""
                (
                    CAST(sh.scan_id AS CHAR) LIKE %s
                    OR CAST(sh.user_id AS CHAR) LIKE %s
                    OR sh.scanned_content LIKE %s
                )
            """)
            search_value = f"%{search}%"
            params.extend([search_value, search_value, search_value])

        if module:
            conditions.append("sh.module_type = %s")
            params.append(module)

        if risk:
            conditions.append("""
                UPPER(COALESCE(ra.risk_level, sh.classification)) = %s
            """)
            params.append(risk)

        if scan_date:
            conditions.append("DATE(sh.scanned_at) = %s")
            params.append(scan_date)

        where_clause = ""
        if conditions:
            where_clause = "WHERE " + " AND ".join(conditions)

        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Count matching records
        cursor.execute(f"""
            SELECT COUNT(*) AS total
            FROM scan_history sh
            LEFT JOIN risk_assessment ra
                ON ra.assessment_id = (
                    SELECT MAX(ra2.assessment_id)
                    FROM risk_assessment ra2
                    WHERE ra2.scan_id = sh.scan_id
                )
            {where_clause}
        """, tuple(params))

        total_records = cursor.fetchone()["total"]
        total_pages = (total_records + per_page - 1) // per_page

        # Fetch current page
        cursor.execute(f"""
            SELECT
                sh.scan_id,
                sh.user_id,
                sh.module_type,
                sh.scanned_content,
                sh.risk_score,
                sh.classification,
                sh.is_deleted_by_user,
                sh.scanned_at,
                ra.risk_level,
                ra.explanation,
                ra.detected_indicators,
                ra.assessed_at
            FROM scan_history sh
            LEFT JOIN risk_assessment ra
                ON ra.assessment_id = (
                    SELECT MAX(ra2.assessment_id)
                    FROM risk_assessment ra2
                    WHERE ra2.scan_id = sh.scan_id
                )
            {where_clause}
            ORDER BY sh.scanned_at DESC
            LIMIT %s OFFSET %s
        """, tuple(params + [per_page, offset]))

        records = cursor.fetchall()

        return jsonify({
            "records": records,
            "total_records": total_records,
            "current_page": page,
            "total_pages": total_pages,
            "per_page": per_page
        })

    except ValueError:
        return jsonify({"error": "Invalid page number"}), 400

    except Exception as e:
        print("Admin scan history error:", e)
        return jsonify({
            "error": "Unable to load scan history"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()


# ADMIN INDIVIDUAL USER DETAILS API

@app.route("/admin-user-details/<int:user_id>", methods=["GET"])
def admin_user_details(user_id):

    if "user_id" not in session or session.get("role") != "ADMIN":
        return jsonify({"error": "Unauthorized access"}), 403

    conn = None
    cursor = None

    try:
        conn = get_db_connection()
        cursor = conn.cursor(dictionary=True)

        # Fetch user account details
        cursor.execute("""
            SELECT
                user_id,
                account_id,
                username,
                email,
                is_verified,
                is_active,
                created_at
            FROM users
            WHERE user_id = %s AND role = 'USER'
        """, (user_id,))

        user = cursor.fetchone()

        if not user:
            return jsonify({"error": "User not found"}), 404

        # Fetch user's scan statistics
        cursor.execute("""
    SELECT
        COUNT(*) AS total_scans,
        COALESCE(SUM(UPPER(classification) = 'SAFE'), 0) AS safe_scans,
        COALESCE(SUM(UPPER(classification) = 'SUSPICIOUS'), 0) AS suspicious_scans,
        COALESCE(SUM(UPPER(classification) = 'HIGH_RISK'), 0) AS high_risk_scans
    FROM scan_history
    WHERE user_id = %s
""", (user_id,))

        stats = cursor.fetchone()

        # Fetch individual scan history
        cursor.execute("""
            SELECT
                scan_id,
                module_type,
                classification,
                risk_score,
                scanned_at
            FROM scan_history
            WHERE user_id = %s
            ORDER BY scanned_at DESC
        """, (user_id,))

        scans = cursor.fetchall()

        return jsonify({
            "success": True,
            "user": user,
            "stats": stats,
            "scans": scans
        })

    except Exception as e:
        print("Individual user details error:", e)

        return jsonify({
            "error": "Unable to load user details"
        }), 500

    finally:
        if cursor:
            cursor.close()

        if conn:
            conn.close()


if __name__ == "__main__":
    print("\nREGISTERED FLASK ROUTES:")
    print(app.url_map)
    app.run(debug=True)
