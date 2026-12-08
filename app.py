
import os
import re
import csv
import sqlite3
import pickle

from io import BytesIO, StringIO
from datetime import datetime
from functools import wraps
from html import escape

from flask import (
    Flask, render_template, request, send_file,
    redirect, url_for, session, flash
)

from werkzeug.security import (
    generate_password_hash, check_password_hash
)

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.enums import TA_CENTER
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
)


# =====================================================
# 1. FLASK CONFIGURATION
# =====================================================

app = Flask(__name__)

app.config["SECRET_KEY"] = os.environ.get(
    "SECRET_KEY",
    "local-development-only-change-this-key"
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DATABASE = os.environ.get(
    "DATABASE_PATH",
    os.path.join(BASE_DIR, "phishguard.db")
)

MODEL_PATH = os.path.join(
    BASE_DIR, "model", "validated_best_phishing_model.pkl"
)

VECTORIZER_PATH = os.path.join(
    BASE_DIR, "model", "validated_best_tfidf_vectorizer.pkl"
)


# =====================================================
# 2. LOAD AI MODEL
# =====================================================

try:
    with open(MODEL_PATH, "rb") as file:
        model = pickle.load(file)

    with open(VECTORIZER_PATH, "rb") as file:
        vectorizer = pickle.load(file)

except FileNotFoundError as error:
    raise RuntimeError(
        "Model files are missing. Check the model folder and filenames."
    ) from error

except Exception as error:
    raise RuntimeError(
        "Unable to load the AI model. Check your pickle files."
    ) from error


# =====================================================
# 3. DATABASE CONNECTION
# =====================================================

def get_db_connection():
    folder = os.path.dirname(DATABASE)

    if folder:
        os.makedirs(folder, exist_ok=True)

    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row
    return connection


# =====================================================
# 4. DATABASE INITIALIZATION AND MIGRATION
# =====================================================

def initialize_database():

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            full_name TEXT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TEXT
        )
    """)

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS analysis_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            email_text TEXT,
            prediction TEXT,
            risk TEXT,
            patterns TEXT,
            urls TEXT,
            recommendations TEXT,
            created_at TEXT,
            analyzed_at TEXT NOT NULL DEFAULT ''
        )
    """)

    # Existing users table migration
    cursor.execute("PRAGMA table_info(users)")
    user_columns = {
        column["name"] for column in cursor.fetchall()
    }

    user_migrations = {
        "full_name": "ALTER TABLE users ADD COLUMN full_name TEXT",
        "email": "ALTER TABLE users ADD COLUMN email TEXT",
        "created_at": "ALTER TABLE users ADD COLUMN created_at TEXT"
    }

    for column, sql in user_migrations.items():
        if column not in user_columns:
            cursor.execute(sql)

    # Existing analysis_history table migration
    cursor.execute("PRAGMA table_info(analysis_history)")
    history_columns = {
        column["name"] for column in cursor.fetchall()
    }

    history_migrations = {
        "user_id": "ALTER TABLE analysis_history ADD COLUMN user_id INTEGER",
        "email_text": "ALTER TABLE analysis_history ADD COLUMN email_text TEXT",
        "prediction": "ALTER TABLE analysis_history ADD COLUMN prediction TEXT",
        "risk": "ALTER TABLE analysis_history ADD COLUMN risk TEXT",
        "patterns": "ALTER TABLE analysis_history ADD COLUMN patterns TEXT",
        "urls": "ALTER TABLE analysis_history ADD COLUMN urls TEXT",
        "recommendations": "ALTER TABLE analysis_history ADD COLUMN recommendations TEXT",
        "created_at": "ALTER TABLE analysis_history ADD COLUMN created_at TEXT",
        "analyzed_at": "ALTER TABLE analysis_history ADD COLUMN analyzed_at TEXT"
    }

    for column, sql in history_migrations.items():
        if column not in history_columns:
            cursor.execute(sql)

    connection.commit()
    connection.close()


initialize_database()


# =====================================================
# 5. LOGIN REQUIRED
# =====================================================

def login_required(function):

    @wraps(function)
    def decorated_function(*args, **kwargs):

        if "user_id" not in session:
            flash("Please login to access your dashboard.", "warning")
            return redirect(url_for("login"))

        return function(*args, **kwargs)

    return decorated_function


# =====================================================
# 6. SUSPICIOUS PATTERNS
# =====================================================

SUSPICIOUS_PATTERNS = {
    "Urgency": [
        r"urgent", r"immediately", r"act now",
        r"as soon as possible", r"within 24 hours",
        r"account will be suspended", r"final warning"
    ],

    "Prize / Reward": [
        r"you have won", r"winner", r"prize",
        r"free gift", r"lottery", r"claim your reward"
    ],

    "Financial Threat": [
        r"bank account", r"credit card",
        r"payment suspended", r"verify your account",
        r"account blocked", r"transaction failed"
    ],

    "Credential Request": [
        r"password", r"login details", r"otp",
        r"one time password", r"confirm your identity",
        r"verify your identity"
    ],

    "Suspicious Link": [
        r"click here", r"login here",
        r"verify now", r"update your details"
    ]
}


def detect_patterns(email_text):

    detected = []
    text = email_text.lower()

    for category, patterns in SUSPICIOUS_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text):
                detected.append(category)
                break

    return detected


# =====================================================
# 7. URL DETECTION
# =====================================================

def detect_urls(email_text):

    url_pattern = r"https?://[^\s<>\"']+|www\.[^\s<>\"']+"

    urls = re.findall(
        url_pattern,
        email_text,
        flags=re.IGNORECASE
    )

    return list(dict.fromkeys(urls))


# =====================================================
# 8. RISK CALCULATION
# =====================================================

def calculate_risk(prediction, patterns, urls):

    if prediction == "SAFE":
        return "LOW"

    risk_score = len(patterns)

    if urls:
        risk_score += 2

    if risk_score >= 3:
        return "HIGH"

    if risk_score >= 1:
        return "MEDIUM"

    return "LOW"


# =====================================================
# 9. SAFETY RECOMMENDATIONS
# =====================================================

def generate_recommendations(prediction, risk, urls):

    if prediction == "SAFE":
        return [
            "The email appears safe based on the AI model.",
            "Continue checking the sender's email address.",
            "Avoid opening unexpected attachments."
        ]

    recommendations = [
        "Do not click suspicious links.",
        "Do not share passwords or OTPs.",
        "Verify the sender through an official channel.",
        "Do not provide banking or personal information."
    ]

    if urls:
        recommendations.append(
            "Check website addresses carefully before visiting."
        )

    if risk == "HIGH":
        recommendations.append(
            "Report the email as phishing and delete it."
        )

    return recommendations


# =====================================================
# 10. AI EMAIL ANALYSIS
# =====================================================

def analyze_email(email_text):

    email_text = (email_text or "").strip()

    if not email_text:
        raise ValueError("Please enter an email message.")

    if len(email_text) > 50000:
        raise ValueError(
            "Email text is too long. Maximum allowed is 50,000 characters."
        )

    transformed_text = vectorizer.transform([email_text])
    prediction_value = model.predict(transformed_text)[0]

    prediction_label = str(prediction_value).strip().lower()

    if (
        prediction_label in ["1", "1.0"]
        or "phishing" in prediction_label
        or "phish" in prediction_label
    ):
        prediction = "PHISHING"
    else:
        prediction = "SAFE"

    patterns = detect_patterns(email_text)
    urls = detect_urls(email_text)

    risk = calculate_risk(
        prediction,
        patterns,
        urls
    )

    recommendations = generate_recommendations(
        prediction,
        risk,
        urls
    )

    return {
        "prediction": prediction,
        "risk": risk,
        "patterns": patterns,
        "urls": urls,
        "recommendations": recommendations
    }


# =====================================================
# 11. SAVE ANALYSIS HISTORY
# FIX: SAVES BOTH created_at AND analyzed_at
# =====================================================

def save_analysis(user_id, email_text, result):

    connection = get_db_connection()
    cursor = connection.cursor()

    current_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    cursor.execute("PRAGMA table_info(analysis_history)")
    columns = {
        column["name"] for column in cursor.fetchall()
    }

    values = {
        "user_id": user_id,
        "email_text": email_text,
        "prediction": result["prediction"],
        "risk": result["risk"],
        "patterns": ", ".join(result["patterns"]),
        "urls": ", ".join(result["urls"]),
        "recommendations": " | ".join(result["recommendations"]),
        "created_at": current_time,
        "analyzed_at": current_time
    }

    insert_columns = [
        column for column in values if column in columns
    ]

    placeholders = ", ".join(["?"] * len(insert_columns))
    column_names = ", ".join(insert_columns)
    insert_values = [values[column] for column in insert_columns]

    try:
        cursor.execute(
            f"""
            INSERT INTO analysis_history ({column_names})
            VALUES ({placeholders})
            """,
            insert_values
        )

        connection.commit()

    finally:
        connection.close()


# =====================================================
# 12. DASHBOARD STATISTICS
# =====================================================

def get_dashboard_stats(user_id):

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            COUNT(*) AS total,
            SUM(CASE WHEN prediction IN ('SAFE', 'SAFE EMAIL')
                THEN 1 ELSE 0 END) AS safe,
            SUM(CASE WHEN prediction IN ('PHISHING', 'PHISHING EMAIL')
                THEN 1 ELSE 0 END) AS phishing,
            SUM(CASE WHEN risk = 'HIGH' THEN 1 ELSE 0 END) AS high,
            SUM(CASE WHEN risk = 'MEDIUM' THEN 1 ELSE 0 END) AS medium,
            SUM(CASE WHEN risk = 'LOW' THEN 1 ELSE 0 END) AS low
        FROM analysis_history
        WHERE user_id = ?
    """, (user_id,))

    row = cursor.fetchone()
    connection.close()

    return {
        "total": row["total"] or 0,
        "safe": row["safe"] or 0,
        "phishing": row["phishing"] or 0,
        "high": row["high"] or 0,
        "medium": row["medium"] or 0,
        "low": row["low"] or 0
    }


# =====================================================
# 13. ANALYSIS HISTORY
# =====================================================

def get_analysis_history(
    user_id,
    search_date=None,
    selected_prediction=None,
    selected_risk=None
):

    connection = get_db_connection()
    cursor = connection.cursor()

    query = """
        SELECT
            COALESCE(NULLIF(created_at, ''), analyzed_at) AS display_date,
            prediction,
            risk,
            email_text
        FROM analysis_history
        WHERE user_id = ?
    """

    parameters = [user_id]

    if search_date:
        try:
            parsed_date = datetime.strptime(
                search_date, "%d-%m-%Y"
            ).strftime("%Y-%m-%d")
        except ValueError:
            parsed_date = search_date

        query += """
            AND DATE(COALESCE(NULLIF(created_at, ''), analyzed_at)) = ?
        """
        parameters.append(parsed_date)

    if selected_prediction:
        query += " AND prediction = ?"
        parameters.append(selected_prediction)

    if selected_risk:
        query += " AND risk = ?"
        parameters.append(selected_risk)

    query += """
        ORDER BY COALESCE(NULLIF(created_at, ''), analyzed_at) DESC
        LIMIT 100
    """

    cursor.execute(query, parameters)
    history = cursor.fetchall()

    connection.close()

    # Template expects item[0]=date, item[1]=prediction, item[2]=risk
    return [
        (
            row["display_date"],
            row["prediction"],
            row["risk"],
            row["email_text"]
        )
        for row in history
    ]


# =====================================================
# 14. HOME PAGE
# =====================================================

@app.route("/")
def landing():
    return render_template("home.html")


# =====================================================
# 15. REGISTER
# =====================================================

@app.route("/register", methods=["GET", "POST"])
def register():

    if request.method == "POST":

        full_name = request.form.get("full_name", "").strip()
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip().lower()
        password = request.form.get("password", "")
        confirm_password = request.form.get("confirm_password", "")

        if not all([
            full_name, username, email,
            password, confirm_password
        ]):
            flash("Please fill in all fields.", "danger")
            return redirect(url_for("register"))

        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email):
            flash("Please enter a valid email address.", "danger")
            return redirect(url_for("register"))

        if len(password) < 8:
            flash(
                "Password must contain at least 8 characters.",
                "danger"
            )
            return redirect(url_for("register"))

        if password != confirm_password:
            flash("Passwords do not match.", "danger")
            return redirect(url_for("register"))

        connection = get_db_connection()
        cursor = connection.cursor()

        try:
            cursor.execute("""
                INSERT INTO users (
                    full_name, username, email,
                    password_hash, created_at
                )
                VALUES (?, ?, ?, ?, ?)
            """, (
                full_name,
                username,
                email,
                generate_password_hash(password),
                datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            ))

            connection.commit()
            flash("Account created successfully. Please login.", "success")
            return redirect(url_for("login"))

        except sqlite3.IntegrityError:
            flash("Username or email already exists.", "danger")

        finally:
            connection.close()

    return render_template("register.html")


# =====================================================
# 16. LOGIN
# =====================================================

@app.route("/login", methods=["GET", "POST"])
def login():

    if request.method == "POST":

        username = request.form.get("username", "").strip()
        password = request.form.get("password", "")

        if not username or not password:
            flash(
                "Please enter your username and password.",
                "danger"
            )
            return redirect(url_for("login"))

        connection = get_db_connection()
        cursor = connection.cursor()

        cursor.execute("""
            SELECT *
            FROM users
            WHERE username = ? OR email = ?
        """, (username, username.lower()))

        user = cursor.fetchone()
        connection.close()

        if user and check_password_hash(
            user["password_hash"], password
        ):
            session.clear()
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["full_name"] = (
                user["full_name"] or user["username"]
            )

            flash("Login successful.", "success")
            return redirect(url_for("home"))

        flash(
            "Invalid username/email or password.",
            "danger"
        )
        return redirect(url_for("login"))

    return render_template("login.html")


# =====================================================
# 17. LOGOUT
# =====================================================

@app.route("/logout")
def logout():

    session.clear()
    flash("You have been logged out successfully.", "success")

    return redirect(url_for("login"))


# =====================================================
# 18. DASHBOARD AND EMAIL SCANNER
# FIX: ACCEPTS BOTH email AND email_text FORM NAMES
# =====================================================

@app.route("/dashboard", methods=["GET", "POST"])
@login_required
def home():

    user_id = session["user_id"]

    result = None
    error = None
    email_text = ""

    search_date = request.values.get(
        "search", request.values.get("search_date", "")
    ).strip()

    selected_prediction = request.values.get(
        "prediction",
        request.values.get("prediction_filter", "")
    )

    selected_risk = request.values.get(
        "risk",
        request.values.get("risk_filter", "")
    )

    if request.method == "POST":

        email_text = request.form.get(
            "email_text",
            request.form.get("email", "")
        ).strip()

        if not email_text:
            error = "Please enter an email message."

        else:
            try:
                result = analyze_email(email_text)

                try:
                    save_analysis(user_id, email_text, result)

                except Exception as database_error:
                    app.logger.exception(
                        "Could not save analysis history: %s",
                        database_error
                    )
                    error = (
                        "Email analyzed successfully, but history "
                        "could not be saved. Please check the database."
                    )

            except ValueError as exception:
                error = str(exception)

            except Exception as exception:
                app.logger.exception(
                    "Email analysis failed: %s", exception
                )
                error = (
                    "Unable to analyze this email. "
                    "Please try again."
                )

    stats = get_dashboard_stats(user_id)

    history = get_analysis_history(
        user_id,
        search_date,
        selected_prediction,
        selected_risk
    )

    return render_template(
        "index.html",
        stats=stats,
        history=history,
        result=result,
        email_text=email_text,
        error=error,
        search_date=search_date,
        selected_prediction=selected_prediction,
        selected_risk=selected_risk,
        full_name=session.get("full_name"),
        username=session.get("username")
    )


# =====================================================
# 19. REPORT DATA HELPER
# =====================================================

def get_report_data():

    email_text = request.form.get(
        "email_text",
        request.form.get("email", "")
    ).strip()

    if not email_text:
        return None

    try:
        result = analyze_email(email_text)
    except Exception:
        result = {
            "prediction": request.form.get("prediction", "Not available"),
            "risk": request.form.get("risk", "Not available"),
            "patterns": [],
            "urls": [],
            "recommendations": []
        }

    return email_text, result


# =====================================================
# 20. DOWNLOAD PDF
# =====================================================

@app.route("/download-pdf", methods=["POST"])
@login_required
def download_pdf():

    report_data = get_report_data()

    if not report_data:
        flash("Email content is missing. Please analyze an email first.", "danger")
        return redirect(url_for("home"))

    email_text, result = report_data

    buffer = BytesIO()

    document = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        rightMargin=40,
        leftMargin=40,
        topMargin=40,
        bottomMargin=40
    )

    styles = getSampleStyleSheet()

    title_style = ParagraphStyle(
        "CustomTitle",
        parent=styles["Title"],
        alignment=TA_CENTER,
        textColor=colors.HexColor("#0877E8"),
        fontSize=22,
        spaceAfter=20
    )

    story = [
        Paragraph("PhishGuard AI", title_style),
        Paragraph(
            "AI-Powered Phishing Email Detection Report",
            styles["Heading2"]
        ),
        Spacer(1, 15)
    ]

    report_data_table = [
        ["Report Information", "Details"],
        ["Prediction", result["prediction"]],
        ["Risk Level", result["risk"]],
        [
            "Generated At",
            datetime.now().strftime("%d-%m-%Y %H:%M:%S")
        ]
    ]

    table = Table(report_data_table, colWidths=[150, 330])

    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#10243E")),
        ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
        ("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
        ("PADDING", (0, 0), (-1, -1), 8),
        ("VALIGN", (0, 0), (-1, -1), "TOP")
    ]))

    story.append(table)
    story.append(Spacer(1, 20))

    sections = [
        ("Analyzed Email", email_text),
        ("Suspicious Patterns", ", ".join(result["patterns"]) or "None detected"),
        ("Detected URLs", ", ".join(result["urls"]) or "None detected"),
        ("Recommendations", " | ".join(result["recommendations"]) or "None")
    ]

    for heading, content in sections:
        story.append(Paragraph(heading, styles["Heading2"]))
        safe_content = escape(str(content)).replace("\n", "<br/>")
        story.append(Paragraph(safe_content, styles["BodyText"]))
        story.append(Spacer(1, 12))

    document.build(story)
    buffer.seek(0)

    return send_file(
        buffer,
        as_attachment=True,
        download_name="PhishGuard_AI_Report.pdf",
        mimetype="application/pdf"
    )


# =====================================================
# 21. DOWNLOAD TXT
# =====================================================

@app.route("/download-report", methods=["POST"])
@login_required
def download_report():

    report_data = get_report_data()

    if not report_data:
        flash("Email content is missing. Please analyze an email first.", "danger")
        return redirect(url_for("home"))

    email_text, result = report_data

    report = f"""
========================================
             PHISHGUARD AI
     PHISHING DETECTION REPORT
========================================

Generated At:
{datetime.now().strftime("%d-%m-%Y %H:%M:%S")}

PREDICTION:
{result["prediction"]}

RISK LEVEL:
{result["risk"]}

ANALYZED EMAIL:
{email_text}

SUSPICIOUS PATTERNS:
{", ".join(result["patterns"]) or "None detected"}

DETECTED URLS:
{", ".join(result["urls"]) or "None detected"}

RECOMMENDATIONS:
{" | ".join(result["recommendations"])}

========================================
       Generated by PhishGuard AI
========================================
"""

    buffer = BytesIO(report.encode("utf-8"))

    return send_file(
        buffer,
        as_attachment=True,
        download_name="PhishGuard_AI_Report.txt",
        mimetype="text/plain"
    )


# =====================================================
# 22. EXPORT CSV
# =====================================================

@app.route("/export-csv")
@login_required
def export_csv():

    user_id = session["user_id"]

    connection = get_db_connection()
    cursor = connection.cursor()

    cursor.execute("""
        SELECT
            id,
            email_text,
            prediction,
            risk,
            patterns,
            urls,
            recommendations,
            COALESCE(NULLIF(created_at, ''), analyzed_at) AS display_date
        FROM analysis_history
        WHERE user_id = ?
        ORDER BY id DESC
    """, (user_id,))

    records = cursor.fetchall()
    connection.close()

    output = StringIO()
    writer = csv.writer(output)

    writer.writerow([
        "ID", "Email Text", "Prediction", "Risk",
        "Suspicious Patterns", "URLs",
        "Recommendations", "Created At"
    ])

    for record in records:
        writer.writerow([
            record["id"],
            record["email_text"],
            record["prediction"],
            record["risk"],
            record["patterns"],
            record["urls"],
            record["recommendations"],
            record["display_date"]
        ])

    buffer = BytesIO(output.getvalue().encode("utf-8-sig"))

    return send_file(
        buffer,
        as_attachment=True,
        download_name="PhishGuard_AI_History.csv",
        mimetype="text/csv"
    )


# =====================================================
# 23. ERROR HANDLERS
# =====================================================

@app.errorhandler(404)
def page_not_found(error):
    return "Page not found.", 404


@app.errorhandler(500)
def internal_server_error(error):
    return "Internal server error. Please try again later.", 500


# =====================================================
# 24. APPLICATION START
# =====================================================

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=int(os.environ.get("PORT", 5000)),
        debug=False
    )
