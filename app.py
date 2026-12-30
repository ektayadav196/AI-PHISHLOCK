import os, re, sqlite3, hashlib, json, csv, io
from datetime import datetime, timezone
from email import policy
from email.parser import BytesParser
from urllib.parse import urlsplit
from flask import Flask, render_template, request, redirect, url_for, send_file, abort, flash
from werkzeug.utils import secure_filename

APP_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.path.join(APP_DIR, "phishlock.db")
MAX_UPLOAD = 2 * 1024 * 1024
ALLOWED = {".txt", ".eml"}
app = Flask(__name__)
app.secret_key = os.environ.get("PHISHLOCK_SECRET", "replace-this-secret-before-deployment")
app.config["MAX_CONTENT_LENGTH"] = MAX_UPLOAD

URL_RE = re.compile(r"""(?i)\b(?:https?://|www\.)[^\s<>"']+""")
URGENT = ["urgent", "immediately", "act now", "final warning", "within 24 hours",
          "account suspended", "account will be closed", "verify now", "limited time"]
CREDENTIALS = ["password", "otp", "one-time password", "security code",
               "login details", "bank details", "card number", "pin number"]
REWARDS = ["you have won", "claim your prize", "free gift", "lottery winner",
           "exclusive reward", "congratulations winner"]
PAYMENT = ["wire transfer", "gift card", "payment overdue", "update billing", "invoice attached"]

def db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as c:
        c.execute("""CREATE TABLE IF NOT EXISTS scans(
          id INTEGER PRIMARY KEY AUTOINCREMENT, created_at TEXT, sender TEXT,
          subject TEXT, category TEXT, score INTEGER, report_json TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS feedback(
          id INTEGER PRIMARY KEY AUTOINCREMENT, scan_id INTEGER, feedback TEXT,
          note TEXT, created_at TEXT)""")

def extract_eml(raw):
    msg = BytesParser(policy=policy.default).parsebytes(raw)
    bodies, attachments = [], []
    for part in msg.walk():
        filename = part.get_filename()
        if filename:
            payload = part.get_payload(decode=True) or b""
            attachments.append({
                "filename": secure_filename(filename) or "unnamed_attachment",
                "content_type": part.get_content_type(),
                "size": len(payload),
                "sha256": hashlib.sha256(payload).hexdigest(),
                "extension": os.path.splitext(filename)[1].lower()
            })
        elif part.get_content_type() == "text/plain":
            try: bodies.append(part.get_content())
            except Exception: pass
    headers = {k.lower(): str(v) for k, v in msg.items()}
    return {
      "sender": str(msg.get("from", "")), "subject": str(msg.get("subject", "")),
      "body": "\n".join(x for x in bodies if isinstance(x, str)),
      "reply_to": str(msg.get("reply-to", "")),
      "return_path": str(msg.get("return-path", "")),
      "auth_results": headers.get("authentication-results", ""),
      "attachments": attachments
    }

def extract_urls(text):
    out = []
    for x in URL_RE.findall(text or ""):
        x = x.rstrip(".,;:!?)\"]}")
        if x.lower().startswith("www."): x = "http://" + x
        if x not in out: out.append(x)
    return out

def inspect_url(url):
    p = urlsplit(url)
    host = (p.hostname or "").lower()
    reasons = []
    if not host: reasons.append("The hostname could not be parsed.")
    if p.scheme != "https": reasons.append("The link does not use HTTPS.")
    if host and re.fullmatch(r"\d{1,3}(?:\.\d{1,3}){3}", host):
        reasons.append("The link uses a raw IP address.")
    if host.startswith("xn--") or ".xn--" in host:
        reasons.append("The hostname uses punycode, which can disguise lookalike characters.")
    if "@" in p.netloc: reasons.append("The URL contains an @ symbol in its authority section.")
    if len(url) > 120: reasons.append("The URL is unusually long.")
    if host.count(".") >= 4: reasons.append("The hostname has many subdomain levels.")
    if re.search(r"(login|verify|secure|account|update|password)", p.path, re.I):
        reasons.append("The URL path contains account/login-related wording.")
    return {"url": url, "host": host, "warnings": reasons,
            "status": "Review" if reasons else "No basic warning found"}

def sender_checks(sender, reply_to, return_path):
    def domain(value):
        m = re.search(r"@([A-Za-z0-9.-]+)", value or "")
        return m.group(1).lower().strip(".") if m else ""
    sd, rd, pd = domain(sender), domain(reply_to), domain(return_path)
    warnings = []
    if not sd: warnings.append("Sender domain could not be extracted.")
    if rd and sd and rd != sd: warnings.append("Reply-To domain differs from the From domain.")
    if pd and sd and pd != sd: warnings.append("Return-Path domain differs from the From domain.")
    if sd in {"gmail.com", "outlook.com", "yahoo.com", "hotmail.com"}:
        warnings.append("A consumer mailbox is used; this is not proof of phishing.")
    return {"from_domain": sd or "Unknown", "reply_to_domain": rd or "Not provided",
            "return_path_domain": pd or "Not provided", "warnings": warnings}

def analyse(subject, sender, body, reply_to="", return_path="", auth_results="", attachments=None):
    attachments = attachments or []
    combined = f"{subject}\n{sender}\n{body}".lower()
    indicators, score = [], 0
    def add(title, detail, points):
        nonlocal score
        indicators.append({"title": title, "detail": detail, "points": points})
        score += points

    hits = [x for x in URGENT if x in combined]
    if hits: add("Urgency or pressure language", "Matched: " + ", ".join(hits[:5]), 18)
    hits = [x for x in CREDENTIALS if x in combined]
    if hits: add("Credential or sensitive-data language", "Matched: " + ", ".join(hits[:5]), 25)
    hits = [x for x in REWARDS if x in combined]
    if hits: add("Prize or reward language", "Matched: " + ", ".join(hits[:5]), 15)
    hits = [x for x in PAYMENT if x in combined]
    if hits: add("Payment or invoice pressure", "Matched: " + ", ".join(hits[:5]), 15)

    urls = [inspect_url(u) for u in extract_urls(subject + "\n" + body)]
    bad_url_reasons = [f"{u['host'] or u['url']}: {w}" for u in urls for w in u["warnings"]]
    if bad_url_reasons: add("URL warning signs", " | ".join(bad_url_reasons[:6]), min(30, 10 * len(bad_url_reasons)))

    sender_report = sender_checks(sender, reply_to, return_path)
    if sender_report["warnings"]:
        add("Sender identity inconsistencies", " | ".join(sender_report["warnings"]), min(20, 10 * len(sender_report["warnings"])))

    auth_text = (auth_results or "").lower()
    auth_flags = []
    for mechanism in ("spf", "dkim", "dmarc"):
        if mechanism in auth_text and re.search(rf"{mechanism}\s*=\s*fail", auth_text):
            auth_flags.append(mechanism.upper() + " authentication failed")
    if auth_flags: add("Email authentication header", "; ".join(auth_flags), 20)

    risky_ext = {".exe", ".scr", ".js", ".vbs", ".bat", ".cmd", ".ps1", ".jar", ".hta", ".iso", ".img", ".lnk"}
    risky = [a["filename"] for a in attachments if a["extension"] in risky_ext]
    if risky: add("Potentially risky attachment type", "Review these files: " + ", ".join(risky), 25)
    if attachments and not risky:
        indicators.append({"title":"Attachments present","detail":"Attachment names, types, sizes and hashes were listed. File contents were not executed or malware-scanned.","points":0})

    score = min(100, score)
    category = "High Risk" if score >= 60 else ("Suspicious" if score >= 30 else "Low Risk")
    if category == "High Risk": advice = "Do not click links or open attachments. Verify through a known official channel and report the message."
    elif category == "Suspicious": advice = "Treat cautiously. Verify the sender and destination independently before responding."
    else: advice = "No strong indicators were found by these checks. This does not prove the email is safe."
    if not indicators:
        indicators.append({"title":"No obvious indicators found","detail":"This prototype did not find its configured warning patterns. Targeted phishing may still evade detection.","points":0})
    return {"score":score,"category":category,"indicators":indicators,"urls":urls,
            "sender":sender_report,"attachments":attachments,"advice":advice,
            "auth_results":auth_results or "Not available in supplied message",
            "disclaimer":"Prototype analysis, not a guarantee or a calibrated probability."}

@app.route("/")
def home():
    with db() as c:
        recent = c.execute("SELECT id,created_at,sender,subject,category,score FROM scans ORDER BY id DESC LIMIT 5").fetchall()
        total = c.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
        high = c.execute("SELECT COUNT(*) n FROM scans WHERE category='High Risk'").fetchone()["n"]
    return render_template("index.html", result=None, error=None, recent=recent, total=total, high=high)

@app.route("/scan", methods=["POST"])
def scan():
    subject = request.form.get("subject","").strip()
    sender = request.form.get("sender","").strip()
    body = request.form.get("email_text","").strip()
    reply_to = return_path = auth_results = ""
    attachments = []
    upload = request.files.get("email_file")
    if upload and upload.filename:
        ext = os.path.splitext(upload.filename)[1].lower()
        if ext not in ALLOWED:
            flash("Only .txt and .eml files are accepted in this version.", "error")
            return redirect(url_for("home"))
        raw = upload.read()
        if ext == ".eml":
            parsed = extract_eml(raw)
            sender, subject, body = parsed["sender"], parsed["subject"], parsed["body"]
            reply_to, return_path = parsed["reply_to"], parsed["return_path"]
            auth_results, attachments = parsed["auth_results"], parsed["attachments"]
        else:
            body = raw.decode("utf-8", errors="replace")
    if not any([subject,sender,body]):
        flash("Paste email text or upload an email file first.", "error")
        return redirect(url_for("home"))
    result = analyse(subject,sender,body,reply_to,return_path,auth_results,attachments)
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    with db() as c:
        cur = c.execute("INSERT INTO scans(created_at,sender,subject,category,score,report_json) VALUES(?,?,?,?,?,?)",
                        (created,sender,subject,result["category"],result["score"],json.dumps(result)))
        scan_id = cur.lastrowid
    return render_template("result.html", result=result, scan_id=scan_id)

@app.route("/history")
def history():
    with db() as c:
        rows = c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 100").fetchall()
    return render_template("history.html", rows=rows)

@app.route("/report/<int:scan_id>")
def report(scan_id):
    with db() as c:
        row = c.execute("SELECT * FROM scans WHERE id=?", (scan_id,)).fetchone()
    if not row: abort(404)
    data = json.loads(row["report_json"])
    try:
        from reportlab.lib.pagesizes import A4
        from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
        from reportlab.lib.styles import getSampleStyleSheet
        from reportlab.lib.units import mm
        buf = io.BytesIO()
        doc = SimpleDocTemplate(buf, pagesize=A4, rightMargin=18*mm,leftMargin=18*mm,topMargin=18*mm,bottomMargin=18*mm)
        styles = getSampleStyleSheet()
        story = [Paragraph("PHISHLOCK Email Security Report", styles["Title"]),
                 Paragraph(f"Scan ID: {scan_id} | {row['created_at']}", styles["Normal"]),
                 Spacer(1,10), Paragraph(f"Classification: {data['category']} | Risk score: {data['score']}/100", styles["Heading2"]),
                 Paragraph(f"Sender: {row['sender'] or 'Not provided'}", styles["Normal"]),
                 Paragraph(f"Subject: {row['subject'] or 'Not provided'}", styles["Normal"]),
                 Spacer(1,10), Paragraph("Findings", styles["Heading2"])]
        for item in data["indicators"]:
            story.append(Paragraph(f"<b>{item['title']}</b>: {item['detail']}", styles["BodyText"]))
            story.append(Spacer(1,5))
        story += [Spacer(1,8), Paragraph(f"Recommendation: {data['advice']}", styles["BodyText"]),
                  Spacer(1,8), Paragraph(data["disclaimer"], styles["Italic"])]
        doc.build(story); buf.seek(0)
        return send_file(buf, mimetype="application/pdf", as_attachment=True, download_name=f"phishlock-report-{scan_id}.pdf")
    except ImportError:
        return "Install reportlab with: pip install reportlab", 501

@app.route("/feedback/<int:scan_id>", methods=["POST"])
def feedback(scan_id):
    choice = request.form.get("feedback","")
    note = request.form.get("note","")[:500]
    if choice not in {"Correct","False positive","Missed threat"}: abort(400)
    with db() as c:
        exists = c.execute("SELECT id FROM scans WHERE id=?", (scan_id,)).fetchone()
        if not exists: abort(404)
        c.execute("INSERT INTO feedback(scan_id,feedback,note,created_at) VALUES(?,?,?,?)",
                  (scan_id,choice,note,datetime.now(timezone.utc).isoformat(timespec="seconds")))
    flash("Thank you. Your feedback was saved locally.", "success")
    return redirect(url_for("history"))

@app.route("/admin")
def admin():
    with db() as c:
        rows = c.execute("SELECT category,COUNT(*) n FROM scans GROUP BY category").fetchall()
        feedback_rows = c.execute("""SELECT f.*,s.subject FROM feedback f
                                  LEFT JOIN scans s ON s.id=f.scan_id ORDER BY f.id DESC LIMIT 30""").fetchall()
        total = c.execute("SELECT COUNT(*) n FROM scans").fetchone()["n"]
    counts = {r["category"]:r["n"] for r in rows}
    return render_template("admin.html", counts=counts, total=total, feedback_rows=feedback_rows)

@app.errorhandler(413)
def too_large(_e):
    return render_template("error.html", message="Upload exceeds the 2 MB limit."), 413

if __name__ == "__main__":
    init_db()
    app.run(host="127.0.0.1", port=5000, debug=True)
