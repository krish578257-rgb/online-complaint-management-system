from datetime import datetime, timedelta
import os
import secrets
import smtplib
from email.message import EmailMessage

import mysql.connector
from dotenv import load_dotenv
from flask import (
    Flask, render_template, request, redirect,
    url_for, flash, session
)
from flask_wtf.csrf import CSRFProtect
from werkzeug.security import check_password_hash, generate_password_hash

load_dotenv()

app = Flask(__name__)
app.secret_key = os.getenv("SECRET_KEY")
csrf = CSRFProtect(app)


def get_db_connection():
    return mysql.connector.connect(
        host=os.getenv("MYSQL_HOST"),
        port=int(os.getenv("MYSQL_PORT", 4000)),
        user=os.getenv("MYSQL_USER"),
        password=os.getenv("MYSQL_PASSWORD"),
        database=os.getenv("MYSQL_DATABASE"),
        ssl_verify_cert=True,
        ssl_verify_identity=True
    )

def send_otp_email(email, otp, purpose="registration"):
    msg = EmailMessage()

    if purpose == "registration":
        subject = "Verify Your Email - OCMS"
        heading = "Complete Your Registration"
        message = (
            "Use the OTP below to verify your email address "
            "and create your OCMS account."
        )
    else:
        subject = "Password Reset OTP - OCMS"
        heading = "Reset Your Password"
        message = (
            "Use the OTP below to verify your identity "
            "and reset your OCMS password."
        )

    msg["Subject"] = subject
    msg["From"] = os.getenv("MAIL_DEFAULT_SENDER")
    msg["To"] = email
    msg.set_content(f"""
{heading}

{message}

Your OTP is: {otp}

This OTP is valid for 5 minutes. Never share this code with anyone.

If you did not request this, please ignore this email.

OCMS - Online Complaint Management System
""")

    with smtplib.SMTP(
        os.getenv("MAIL_SERVER", "smtp.gmail.com"),
        int(os.getenv("MAIL_PORT", 587)),
        timeout=15
    ) as server:
        server.starttls()
        server.login(
            os.getenv("MAIL_USERNAME"),
            os.getenv("MAIL_PASSWORD")
        )
        server.send_message(msg)


@app.before_request
def check_user_account_status():
    if "user_id" not in session or request.endpoint == "static":
        return

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)
        cursor.execute(
            "SELECT account_status FROM users WHERE user_id = %s",
            (session["user_id"],)
        )
        user = cursor.fetchone()

    except mysql.connector.Error:
        session.clear()
        flash(
            "We could not verify your account right now. Please log in again.",
            "error"
        )
        return redirect(url_for("login"))

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()

    if not user or user["account_status"] == "Blocked":
        session.clear()
        flash(
            "Your account has been blocked. Please contact the administrator.",
            "error"
        )
        return redirect(url_for("login"))


@app.route("/")
def home():
    return render_template("index.html")


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        if not name:
            flash("Name is required.", "warning")
            return redirect(url_for("register"))

        if len(name) > 100:
            flash("Name must be 100 characters or fewer.", "warning")
            return redirect(url_for("register"))

        if "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "warning")
            return redirect(url_for("register"))

        if len(email) > 100:
            flash("Email address is too long.", "warning")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "warning")
            return redirect(url_for("register"))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                "SELECT user_id FROM users WHERE email = %s",
                (email,)
            )
            existing_user = cursor.fetchone()

            if existing_user:
                flash("This email is already registered. Please log in.", "warning")
                return redirect(url_for("login"))

            cursor.execute(
                """
                SELECT pending_id, last_sent_at
                FROM pending_registrations
                WHERE email = %s
                """,
                (email,)
            )
            pending = cursor.fetchone()

            now = datetime.now()

            if pending and now - pending["last_sent_at"] < timedelta(seconds=60):
                flash(
                    "An OTP was recently sent. Please check your email or wait before requesting another.",
                    "warning"
                )
                return redirect(url_for("verify_otp", email=email))

            otp = f"{secrets.randbelow(900000) + 100000:06d}"
            otp_hash = generate_password_hash(otp)
            password_hash = generate_password_hash(password)
            expires_at = now + timedelta(minutes=5)

            if pending:
                cursor.execute(
                    """
                    UPDATE pending_registrations
                    SET name = %s,
                        password_hash = %s,
                        otp_hash = %s,
                        expires_at = %s,
                        attempts = 0,
                        last_sent_at = %s
                    WHERE email = %s
                    """,
                    (name, password_hash, otp_hash, expires_at, now, email)
                )
            else:
                cursor.execute(
                    """
                    INSERT INTO pending_registrations
                    (name, email, password_hash, otp_hash, expires_at,
                     attempts, last_sent_at)
                    VALUES (%s, %s, %s, %s, %s, 0, %s)
                    """,
                    (name, email, password_hash, otp_hash, expires_at, now)
                )

            db.commit()

            try:
                send_otp_email(email, otp, "registration")
            except Exception as error:
                print("OTP EMAIL ERROR:", repr(error))
                cursor.execute(
                    "DELETE FROM pending_registrations WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash(
                    "We could not send the verification email. Please check your email address and try again.",
                    "error"
                )
                return redirect(url_for("register"))

            flash("A 6-digit verification code has been sent to your email.", "success")
            return redirect(url_for("verify_otp", email=email))

        except mysql.connector.IntegrityError:
            if db and db.is_connected():
                db.rollback()
            flash("This email may already be registered. Please try logging in.", "warning")

        except mysql.connector.Error:
            if db and db.is_connected():
                db.rollback()
            flash("Database connection error. Please try again.", "error")

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

        return redirect(url_for("register"))

    return render_template("register.html")


@app.route("/verify_otp", methods=["GET", "POST"])
def verify_otp():
    email = (
        request.form.get("email", "").strip().lower()
        if request.method == "POST"
        else request.args.get("email", "").strip().lower()
    )

    if not email:
        flash("Please start registration first.", "warning")
        return redirect(url_for("register"))

    if request.method == "POST":
        otp = request.form.get("otp", "").strip()

        if len(otp) != 6 or not otp.isdigit():
            flash("Please enter the 6-digit OTP.", "warning")
            return redirect(url_for("verify_otp", email=email))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                """
                SELECT *
                FROM pending_registrations
                WHERE email = %s
                """,
                (email,)
            )
            pending = cursor.fetchone()

            if not pending:
                flash("Your verification request was not found. Please register again.", "error")
                return redirect(url_for("register"))

            if pending["expires_at"] <= datetime.now():
                cursor.execute(
                    "DELETE FROM pending_registrations WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash("Your OTP has expired. Please register again.", "warning")
                return redirect(url_for("register"))

            if pending["attempts"] >= 5:
                cursor.execute(
                    "DELETE FROM pending_registrations WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash("Too many incorrect attempts. Please register again.", "error")
                return redirect(url_for("register"))

            if not check_password_hash(pending["otp_hash"], otp):
                new_attempts = pending["attempts"] + 1

                if new_attempts >= 5:
                    cursor.execute(
                        "DELETE FROM pending_registrations WHERE email = %s",
                        (email,)
                    )
                    db.commit()
                    flash("Too many incorrect attempts. Please register again.", "error")
                    return redirect(url_for("register"))

                cursor.execute(
                    """
                    UPDATE pending_registrations
                    SET attempts = %s
                    WHERE email = %s
                    """,
                    (new_attempts, email)
                )
                db.commit()
                flash(
                    f"Incorrect OTP. You have {5 - new_attempts} attempts remaining.",
                    "error"
                )
                return redirect(url_for("verify_otp", email=email))

            cursor.execute(
                "SELECT user_id FROM users WHERE email = %s",
                (email,)
            )
            existing_user = cursor.fetchone()

            if existing_user:
                cursor.execute(
                    "DELETE FROM pending_registrations WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash("This email is already registered. Please log in.", "warning")
                return redirect(url_for("login"))

            cursor.execute(
                """
                INSERT INTO users (name, email, password, account_status)
                VALUES (%s, %s, %s, 'Active')
                """,
                (pending["name"], pending["email"], pending["password_hash"])
            )

            cursor.execute(
                "DELETE FROM pending_registrations WHERE email = %s",
                (email,)
            )
            db.commit()

            flash("Email verified and registration completed. You can now log in.", "success")
            return redirect(url_for("login"))

        except mysql.connector.Error:
            if db and db.is_connected():
                db.rollback()
            flash("Something went wrong while verifying your email. Please try again.", "error")
            return redirect(url_for("verify_otp", email=email))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("verify_otp.html", email=email)


@app.route("/resend_otp", methods=["POST"])
def resend_otp():
    email = request.form.get("email", "").strip().lower()

    if not email:
        flash("Please start registration again.", "warning")
        return redirect(url_for("register"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT pending_id, last_sent_at
            FROM pending_registrations
            WHERE email = %s
            """,
            (email,)
        )
        pending = cursor.fetchone()

        if not pending:
            flash("Your verification request was not found. Please register again.", "warning")
            return redirect(url_for("register"))

        now = datetime.now()

        if now - pending["last_sent_at"] < timedelta(seconds=60):
            flash("Please wait 60 seconds between OTP requests.", "warning")
            return redirect(url_for("verify_otp", email=email))

        otp = f"{secrets.randbelow(900000) + 100000:06d}"
        otp_hash = generate_password_hash(otp)
        expires_at = now + timedelta(minutes=5)

        cursor.execute(
            """
            UPDATE pending_registrations
            SET otp_hash = %s,
                expires_at = %s,
                attempts = 0,
                last_sent_at = %s
            WHERE email = %s
            """,
            (otp_hash, expires_at, now, email)
        )
        db.commit()

        try:
            send_otp_email(email, otp, "registration")
        except Exception:
            cursor.execute(
                "DELETE FROM pending_registrations WHERE email = %s",
                (email,)
            )
            db.commit()
            flash("We could not send a new OTP. Please register again.", "error")
            return redirect(url_for("register"))

        flash("A new OTP has been sent to your email.", "success")
        return redirect(url_for("verify_otp", email=email))

    except mysql.connector.Error:
        if db and db.is_connected():
            db.rollback()
        flash("Database connection error. Please try again.", "error")
        return redirect(url_for("register"))

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


@app.route("/forgot_password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()

        if not email or "@" not in email or "." not in email.split("@")[-1]:
            flash("Please enter a valid email address.", "warning")
            return redirect(url_for("forgot_password"))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)

            cursor.execute(
                "SELECT user_id FROM users WHERE email = %s",
                (email,)
            )
            user = cursor.fetchone()

            # Keep the response the same whether the email exists or not.
            if user:
                cursor.execute(
                    """
                    SELECT last_sent_at
                    FROM password_reset_otps
                    WHERE email = %s
                    """,
                    (email,)
                )
                existing = cursor.fetchone()
                now = datetime.now()

                if existing and now - existing["last_sent_at"] < timedelta(seconds=60):
                    flash(
                        "If this email is registered, a reset code was recently sent. Please wait before requesting another.",
                        "success"
                    )
                    return redirect(url_for("verify_reset_otp", email=email))

                otp = f"{secrets.randbelow(900000) + 100000:06d}"
                otp_hash = generate_password_hash(otp)
                expires_at = now + timedelta(minutes=5)

                if existing:
                    cursor.execute(
                        """
                        UPDATE password_reset_otps
                        SET otp_hash = %s,
                            expires_at = %s,
                            attempts = 0,
                            last_sent_at = %s
                        WHERE email = %s
                        """,
                        (otp_hash, expires_at, now, email)
                    )
                else:
                    cursor.execute(
                        """
                        INSERT INTO password_reset_otps
                        (email, otp_hash, expires_at, attempts, last_sent_at)
                        VALUES (%s, %s, %s, 0, %s)
                        """,
                        (email, otp_hash, expires_at, now)
                    )

                db.commit()

                try:
                    send_otp_email(email, otp, "password_reset")
                except Exception:
                    cursor.execute(
                        "DELETE FROM password_reset_otps WHERE email = %s",
                        (email,)
                    )
                    db.commit()
                    flash(
                        "We could not send the reset email. Please try again later.",
                        "error"
                    )
                    return redirect(url_for("forgot_password"))

            flash(
                "If an account exists with that email, a password reset code has been sent.",
                "success"
            )
            return redirect(url_for("verify_reset_otp", email=email))

        except mysql.connector.Error:
            if db and db.is_connected():
                db.rollback()
            flash("Something went wrong. Please try again.", "error")
            return redirect(url_for("forgot_password"))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("forgot_password.html")


@app.route("/verify_reset_otp", methods=["GET", "POST"])
def verify_reset_otp():
    email = (
        request.form.get("email", "").strip().lower()
        if request.method == "POST"
        else request.args.get("email", "").strip().lower()
    )

    if not email:
        flash("Please start the password reset process again.", "warning")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        otp = request.form.get("otp", "").strip()

        if len(otp) != 6 or not otp.isdigit():
            flash("Please enter the 6-digit OTP.", "warning")
            return redirect(url_for("verify_reset_otp", email=email))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                """
                SELECT *
                FROM password_reset_otps
                WHERE email = %s
                """,
                (email,)
            )
            reset_record = cursor.fetchone()

            if not reset_record:
                flash("Reset request not found. Please request a new code.", "warning")
                return redirect(url_for("forgot_password"))

            if reset_record["expires_at"] <= datetime.now():
                cursor.execute(
                    "DELETE FROM password_reset_otps WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash("Your OTP has expired. Please request a new one.", "warning")
                return redirect(url_for("forgot_password"))

            if reset_record["attempts"] >= 5:
                cursor.execute(
                    "DELETE FROM password_reset_otps WHERE email = %s",
                    (email,)
                )
                db.commit()
                flash("Too many incorrect attempts. Please request a new OTP.", "error")
                return redirect(url_for("forgot_password"))

            if not check_password_hash(reset_record["otp_hash"], otp):
                attempts = reset_record["attempts"] + 1

                if attempts >= 5:
                    cursor.execute(
                        "DELETE FROM password_reset_otps WHERE email = %s",
                        (email,)
                    )
                    db.commit()
                    flash("Too many incorrect attempts. Please request a new OTP.", "error")
                    return redirect(url_for("forgot_password"))

                cursor.execute(
                    """
                    UPDATE password_reset_otps
                    SET attempts = %s
                    WHERE email = %s
                    """,
                    (attempts, email)
                )
                db.commit()
                flash(
                    f"Incorrect OTP. You have {5 - attempts} attempts remaining.",
                    "error"
                )
                return redirect(url_for("verify_reset_otp", email=email))

            cursor.execute(
                "DELETE FROM password_reset_otps WHERE email = %s",
                (email,)
            )
            db.commit()

            session.pop("password_reset_email", None)
            session["password_reset_email"] = email
            session["password_reset_verified_at"] = datetime.now().timestamp()

            flash("Email verified. You can now create a new password.", "success")
            return redirect(url_for("reset_password"))

        except mysql.connector.Error:
            if db and db.is_connected():
                db.rollback()
            flash("Something went wrong. Please try again.", "error")
            return redirect(url_for("verify_reset_otp", email=email))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("verify_reset_otp.html", email=email)


@app.route("/resend_reset_otp", methods=["POST"])
def resend_reset_otp():
    email = request.form.get("email", "").strip().lower()

    if not email:
        flash("Please start the password reset process again.", "warning")
        return redirect(url_for("forgot_password"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute(
            """
            SELECT last_sent_at
            FROM password_reset_otps
            WHERE email = %s
            """,
            (email,)
        )
        reset_record = cursor.fetchone()

        cursor.execute(
            "SELECT user_id FROM users WHERE email = %s",
            (email,)
        )
        user = cursor.fetchone()

        if not reset_record or not user:
            flash(
                "If a reset request is available, you can request a new code. Please start again if needed.",
                "warning"
            )
            return redirect(url_for("forgot_password"))

        now = datetime.now()
        if now - reset_record["last_sent_at"] < timedelta(seconds=60):
            flash("Please wait 60 seconds between OTP requests.", "warning")
            return redirect(url_for("verify_reset_otp", email=email))

        otp = f"{secrets.randbelow(900000) + 100000:06d}"
        otp_hash = generate_password_hash(otp)
        expires_at = now + timedelta(minutes=5)

        cursor.execute(
            """
            UPDATE password_reset_otps
            SET otp_hash = %s,
                expires_at = %s,
                attempts = 0,
                last_sent_at = %s
            WHERE email = %s
            """,
            (otp_hash, expires_at, now, email)
        )
        db.commit()

        try:
            send_otp_email(email, otp, "password_reset")
        except Exception:
            cursor.execute(
                "DELETE FROM password_reset_otps WHERE email = %s",
                (email,)
            )
            db.commit()
            flash("We could not send a new OTP. Please start again.", "error")
            return redirect(url_for("forgot_password"))

        flash("A new password reset OTP has been sent.", "success")
        return redirect(url_for("verify_reset_otp", email=email))

    except mysql.connector.Error:
        if db and db.is_connected():
            db.rollback()
        flash("Database connection error. Please try again.", "error")
        return redirect(url_for("forgot_password"))

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


@app.route("/reset_password", methods=["GET", "POST"])
def reset_password():
    email = session.get("password_reset_email")
    verified_at = session.get("password_reset_verified_at")

    if not email or not verified_at:
        flash("Please verify your reset OTP first.", "warning")
        return redirect(url_for("forgot_password"))

    if datetime.now().timestamp() - float(verified_at) > 600:
        session.pop("password_reset_email", None)
        session.pop("password_reset_verified_at", None)
        flash("Password reset verification expired. Please request a new OTP.", "warning")
        return redirect(url_for("forgot_password"))

    if request.method == "POST":
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if len(password) < 8:
            flash("Password must contain at least 8 characters.", "warning")
            return redirect(url_for("reset_password"))

        if password != confirm_password:
            flash("Passwords do not match. Please try again.", "warning")
            return redirect(url_for("reset_password"))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor()
            password_hash = generate_password_hash(password)

            cursor.execute(
                "UPDATE users SET password = %s WHERE email = %s",
                (password_hash, email)
            )

            if cursor.rowcount != 1:
                db.rollback()
                session.pop("password_reset_email", None)
                session.pop("password_reset_verified_at", None)
                flash("We could not update that account. Please try again.", "error")
                return redirect(url_for("forgot_password"))

            db.commit()
            session.pop("password_reset_email", None)
            session.pop("password_reset_verified_at", None)
            session.clear()

            flash("Your password has been reset successfully. Please sign in.", "success")
            return redirect(url_for("login"))

        except mysql.connector.Error:
            if db and db.is_connected():
                db.rollback()
            flash("Unable to reset your password right now. Please try again.", "error")
            return redirect(url_for("reset_password"))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

    return render_template("reset_password.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = None
        cursor = None
        user = None

        try:
            db = get_db_connection()
            cursor = db.cursor(dictionary=True)
            cursor.execute(
                "SELECT * FROM users WHERE email = %s",
                (email,)
            )
            user = cursor.fetchone()

        except mysql.connector.Error:
            flash("Unable to connect to the database. Please try again.", "error")
            return redirect(url_for("login"))

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

        if user and check_password_hash(user["password"], password):
            if user["account_status"] == "Blocked":
                flash(
                    "Your account has been blocked. Please contact the administrator.",
                    "error"
                )
                return redirect(url_for("login"))

            session.clear()
            session["user_id"] = user["user_id"]
            session["name"] = user["name"]
            return redirect(url_for("dashboard"))

        flash("Invalid email or password.", "error")

    return render_template("login.html")


@app.route("/dashboard")
def dashboard():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(status = 'Pending') AS pending,
            SUM(status = 'In Progress') AS in_progress,
            SUM(status = 'Resolved') AS resolved
        FROM complaints
        WHERE user_id = %s
    """, (session["user_id"],))

    stats = cursor.fetchone()
    cursor.close()
    db.close()

    return render_template("dashboard.html", stats=stats)


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("home"))


@app.route("/submit_complaint", methods=["GET", "POST"])
def submit_complaint():
    if "user_id" not in session:
        return redirect(url_for("login"))

    if request.method == "POST":
        title = request.form.get("title", "").strip()
        category = request.form.get("category", "")
        description = request.form.get("description", "").strip()

        if not title or not category or not description:
            flash("All fields are required.", "warning")
            return redirect(url_for("submit_complaint"))

        if len(title) > 150:
            flash("Complaint title is too long.", "warning")
            return redirect(url_for("submit_complaint"))

        if len(description) < 10:
            flash("Description must contain at least 10 characters.", "warning")
            return redirect(url_for("submit_complaint"))

        allowed_categories = ["Technical", "Infrastructure", "Service", "Other"]
        if category not in allowed_categories:
            flash("Please select a valid complaint category.", "warning")
            return redirect(url_for("submit_complaint"))

        db = None
        cursor = None

        try:
            db = get_db_connection()
            cursor = db.cursor()

            cursor.execute(
                """
                INSERT INTO complaints
                (user_id, title, category, description)
                VALUES (%s, %s, %s, %s)
                """,
                (session["user_id"], title, category, description)
            )

            complaint_id = cursor.lastrowid
            reference_number = f"OCMS-{datetime.now().year}-{complaint_id:04d}"

            cursor.execute(
                """
                UPDATE complaints
                SET reference_number = %s
                WHERE complaint_id = %s
                """,
                (reference_number, complaint_id)
            )

            cursor.execute(
                """
                INSERT INTO complaint_status_history
                (complaint_id, status)
                VALUES (%s, %s)
                """,
                (complaint_id, "Pending")
            )

            db.commit()
            flash("Complaint submitted successfully!", "success")
            return redirect(url_for("dashboard"))

        except Exception:
            if db and db.is_connected():
                db.rollback()
            flash("Something went wrong. Please try again.", "error")

        finally:
            if cursor:
                cursor.close()
            if db and db.is_connected():
                db.close()

        return redirect(url_for("submit_complaint"))

    return render_template("submit_complaint.html")


@app.route("/my_complaints")
def my_complaints():
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)
    cursor.execute(
        "SELECT * FROM complaints WHERE user_id = %s ORDER BY created_at DESC",
        (session["user_id"],)
    )
    complaints = cursor.fetchall()
    cursor.close()
    db.close()

    return render_template("my_complaints.html", complaints=complaints)


@app.route("/complaint_details/<int:complaint_id>")
def complaint_details(complaint_id):
    if "user_id" not in session:
        return redirect(url_for("login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    try:
        cursor.execute(
            """
            SELECT *
            FROM complaints
            WHERE complaint_id = %s AND user_id = %s
            """,
            (complaint_id, session["user_id"])
        )
        complaint = cursor.fetchone()

        if not complaint:
            flash("Complaint not found.", "warning")
            return redirect(url_for("my_complaints"))

        cursor.execute(
            """
            SELECT status, changed_at
            FROM complaint_status_history
            WHERE complaint_id = %s
            ORDER BY changed_at ASC, history_id ASC
            """,
            (complaint_id,)
        )
        history = cursor.fetchall()

        return render_template(
            "complaint_details.html",
            complaint=complaint,
            history=history
        )

    finally:
        cursor.close()
        db.close()


@app.route("/admin_login", methods=["GET", "POST"])
def admin_login():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")

        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        try:
            cursor.execute(
                "SELECT * FROM admins WHERE email = %s",
                (email,)
            )
            admin = cursor.fetchone()
        finally:
            cursor.close()
            db.close()

        if admin and check_password_hash(admin["password"], password):
            session.clear()
            session["admin_id"] = admin["admin_id"]
            session["admin_name"] = admin["name"]
            return redirect(url_for("admin_dashboard"))

        flash("Invalid admin email or password.", "error")

    return render_template("admin_login.html")


@app.route("/admin_dashboard")
def admin_dashboard():
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(status = 'Pending') AS pending,
            SUM(status = 'In Progress') AS in_progress,
            SUM(status = 'Resolved') AS resolved
        FROM complaints
    """)
    stats = cursor.fetchone()

    cursor.execute("SELECT COUNT(*) AS total_users FROM users")
    users = cursor.fetchone()

    cursor.close()
    db.close()

    return render_template(
        "admin_dashboard.html",
        stats=stats,
        users=users
    )


@app.route("/admin_logout")
def admin_logout():
    session.pop("admin_id", None)
    session.pop("admin_name", None)
    return redirect(url_for("admin_login"))


@app.route("/all_complaints")
def all_complaints():
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    search = request.args.get("search", "").strip()
    status = request.args.get("status", "").strip()
    category = request.args.get("category", "").strip()
    page = request.args.get("page", 1, type=int)

    if page < 1:
        page = 1

    per_page = 5
    offset = (page - 1) * per_page

    allowed_statuses = ["Pending", "In Progress", "Resolved"]
    allowed_categories = ["Technical", "Infrastructure", "Service", "Other"]

    if status not in allowed_statuses:
        status = ""
    if category not in allowed_categories:
        category = ""

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    search_value = f"%{search}%"
    query = """
        SELECT
            complaints.*,
            users.name,
            users.email
        FROM complaints
        JOIN users ON complaints.user_id = users.user_id
        WHERE (
            CAST(complaints.complaint_id AS CHAR) LIKE %s
            OR complaints.title LIKE %s
        )
    """
    values = [search_value, search_value]

    if status:
        query += " AND complaints.status = %s"
        values.append(status)

    if category:
        query += " AND complaints.category = %s"
        values.append(category)

    count_query = """
        SELECT COUNT(*) AS total
        FROM complaints
        JOIN users ON complaints.user_id = users.user_id
        WHERE (
            CAST(complaints.complaint_id AS CHAR) LIKE %s
            OR complaints.title LIKE %s
        )
    """
    count_values = [search_value, search_value]

    if status:
        count_query += " AND complaints.status = %s"
        count_values.append(status)

    if category:
        count_query += " AND complaints.category = %s"
        count_values.append(category)

    cursor.execute(count_query, tuple(count_values))
    total_complaints = cursor.fetchone()["total"]
    total_pages = (total_complaints + per_page - 1) // per_page

    if total_pages > 0 and page > total_pages:
        page = total_pages
        offset = (page - 1) * per_page

    query += " ORDER BY complaints.created_at DESC LIMIT %s OFFSET %s"
    values.extend([per_page, offset])

    cursor.execute(query, tuple(values))
    complaints = cursor.fetchall()

    cursor.close()
    db.close()

    return render_template(
        "all_complaints.html",
        complaints=complaints,
        search=search,
        status=status,
        category=category,
        page=page,
        total_pages=total_pages
    )


@app.route("/update_status/<int:complaint_id>", methods=["POST"])
def update_status(complaint_id):
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    status = request.form.get("status", "")
    allowed_statuses = ["Pending", "In Progress", "Resolved"]

    if status not in allowed_statuses:
        flash("Invalid complaint status.", "warning")
        return redirect(url_for("all_complaints"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor()

        cursor.execute(
            "SELECT status FROM complaints WHERE complaint_id = %s",
            (complaint_id,)
        )
        complaint = cursor.fetchone()

        if not complaint:
            flash("Complaint not found.", "warning")
            return redirect(url_for("all_complaints"))

        old_status = complaint[0]

        if old_status == status:
            flash("Complaint status is already the same.", "warning")
        else:
            cursor.execute(
                "UPDATE complaints SET status = %s WHERE complaint_id = %s",
                (status, complaint_id)
            )
            cursor.execute(
                """
                INSERT INTO complaint_status_history
                (complaint_id, status)
                VALUES (%s, %s)
                """,
                (complaint_id, status)
            )
            db.commit()
            flash("Complaint status updated successfully!", "success")

    except mysql.connector.Error:
        if db and db.is_connected():
            db.rollback()
        flash("Database error. Please try again.", "error")

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()

    return redirect(url_for("all_complaints"))


@app.route("/manage_users")
def manage_users():
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    search = request.args.get("search", "").strip()
    sort = request.args.get("sort", "newest")

    sort_options = {
        "newest": "created_at DESC",
        "oldest": "created_at ASC",
        "name_asc": "name ASC",
        "name_desc": "name DESC"
    }
    order_by = sort_options.get(sort, "created_at DESC")

    db = get_db_connection()
    cursor = db.cursor(dictionary=True)

    query = """
        SELECT user_id, name, email, created_at, account_status
        FROM users
    """
    params = []

    if search:
        query += """
            WHERE CAST(user_id AS CHAR) LIKE %s
            OR name LIKE %s
            OR email LIKE %s
        """
        search_value = f"%{search}%"
        params = [search_value, search_value, search_value]

    query += f" ORDER BY {order_by}"
    cursor.execute(query, params)
    users = cursor.fetchall()

    cursor.close()
    db.close()

    return render_template(
        "manage_users.html",
        users=users,
        search=search,
        sort=sort
    )


@app.route("/user_details/<int:user_id>")
def user_details(user_id):
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute("""
            SELECT user_id, name, email, created_at, account_status
            FROM users
            WHERE user_id = %s
        """, (user_id,))
        user = cursor.fetchone()

        if not user:
            flash("User not found.", "error")
            return redirect(url_for("manage_users"))

        cursor.execute("""
            SELECT complaint_id, reference_number, title,
                   category, status, created_at
            FROM complaints
            WHERE user_id = %s
            ORDER BY created_at DESC
        """, (user_id,))
        complaints = cursor.fetchall()

        return render_template(
            "user_details.html",
            user=user,
            complaints=complaints
        )

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()


@app.route("/toggle_user_status/<int:user_id>", methods=["POST"])
def toggle_user_status(user_id):
    if "admin_id" not in session:
        return redirect(url_for("admin_login"))

    db = None
    cursor = None

    try:
        db = get_db_connection()
        cursor = db.cursor(dictionary=True)

        cursor.execute("""
            SELECT account_status
            FROM users
            WHERE user_id = %s
        """, (user_id,))
        user = cursor.fetchone()

        if not user:
            flash("User not found.", "error")
            return redirect(url_for("manage_users"))

        new_status = (
            "Blocked"
            if user["account_status"] == "Active"
            else "Active"
        )

        cursor.execute("""
            UPDATE users
            SET account_status = %s
            WHERE user_id = %s
        """, (new_status, user_id))
        db.commit()

        if new_status == "Blocked":
            flash("User account blocked successfully.", "success")
        else:
            flash("User account unblocked successfully.", "success")

    except mysql.connector.Error:
        if db and db.is_connected():
            db.rollback()
        flash("Database error. Please try again.", "error")

    finally:
        if cursor:
            cursor.close()
        if db and db.is_connected():
            db.close()

    return redirect(url_for("manage_users"))


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
