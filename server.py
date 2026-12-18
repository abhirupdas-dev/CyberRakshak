import os
import json
import base64
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import phonenumbers
from phonenumbers import carrier, geocoder
import requests

app = Flask(__name__, static_folder=".", static_url_path="")

# 1. Locked-down CORS (replace <your-github-username> with your actual username)
ALLOWED_ORIGINS = [
    "https://cyberrakshak-2a4k.onrender.com",
    "https://<abhirupdas-dev>.github.io",
]
CORS(app, resources={r"/api/*": {"origins": ALLOWED_ORIGINS}})

# 2. Rate limiting to stop Telegram / VirusTotal spam
limiter = Limiter(
    key_func=get_remote_address,
    app=app,
    default_limits=["60 per hour"],
    storage_uri="memory://",
)

VT_API_KEY = os.environ.get("VT_API_KEY", "")
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
ADMIN_API_KEY = os.environ.get("ADMIN_API_KEY", "")
REPORTS_FILE = "reports.json"


# 3. Security headers on every response
@app.after_request
def add_security_headers(resp):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Frame-Options"] = "DENY"
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return resp


def load_reports():
    if not os.path.exists(REPORTS_FILE):
        return []
    with open(REPORTS_FILE, "r", encoding="utf-8") as f:
        return json.load(f)


def save_reports(data):
    with open(REPORTS_FILE, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def send_telegram(text):
    if not (TELEGRAM_TOKEN and TELEGRAM_CHAT_ID):
        print("Telegram skipped: TELEGRAM_TOKEN or TELEGRAM_CHAT_ID is missing.")
        return
    try:
        r = requests.post(
            f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
            json={"chat_id": TELEGRAM_CHAT_ID, "text": text},
            timeout=5,
        )
        print("Telegram status:", r.status_code)
    except Exception as e:
        print("Telegram error:", e)


@app.route("/")
def home():
    return send_from_directory(".", "index.html")


@app.route("/api/scan-url", methods=["POST"])
@limiter.limit("10 per minute")
def scan_url():
    body = request.get_json() or {}
    url = body.get("url", "").strip()
    if not url:
        return jsonify({"error": "No URL provided"}), 400

    vt_result = {
        "used": False,
        "malicious": 0,
        "suspicious": 0,
        "harmless": 0,
        "note": "Local scan only (add VT_API_KEY for live VirusTotal check).",
    }

    if VT_API_KEY:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10,
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            vt_result = {
                "used": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "note": "Verified via VirusTotal v3 API.",
            }
        elif resp.status_code == 404:
            requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=10,
            )
            vt_result["note"] = "Submitted to VirusTotal for first-time scan. Check again in 15 seconds."

    send_telegram(f"URL Scanned\nURL: {url}\nVT Malicious: {vt_result.get('malicious', 0)}")
    return jsonify({"url": url, "virustotal": vt_result})


@app.route("/api/scan-message", methods=["POST"])
@limiter.limit("15 per minute")
def scan_message():
    body = request.get_json() or {}
    msg = body.get("message", "").strip()
    score = body.get("score", 0)
    verdict = body.get("verdict", "UNKNOWN")
    if msg:
        send_telegram(f"Message Scanned\nVerdict: {verdict} ({score}/100)\nText: {msg[:300]}")
    return jsonify({"status": "logged"})


@app.route("/api/report", methods=["POST"])
@limiter.limit("5 per minute")
def submit_report():
    body = request.get_json() or {}
    ticket_id = "CR-2026-" + datetime.now().strftime("%H%M%S")
    entry = {
        "ticket_id": ticket_id,
        "scam_type": body.get("scam_type", "General"),
        "target": body.get("suspicious_target", "").strip(),
        "notes": body.get("description", "").strip(),
        "created_at": datetime.now().isoformat(),
    }
    reports = load_reports()
    reports.append(entry)
    save_reports(reports)

    send_telegram(
        f"New Scam Report\nTicket: {ticket_id}\nType: {entry['scam_type']}\nTarget: {entry['target']}\nNotes: {entry['notes']}"
    )
    return jsonify({"status": "saved", "ticket_id": ticket_id, "total_reports": len(reports)})


# 4. Safe Module 04: Phone Number Format & CyberRakshak Scam-Report Checker
@app.route("/api/check-phone", methods=["POST"])
@limiter.limit("10 per minute")
def check_phone():
    body = request.get_json() or {}
    raw_phone = body.get("phone", "").strip()
    if not raw_phone:
        return jsonify({"error": "Enter a phone number"}), 400

    # Parse number (defaults to India +91 if no country code is typed)
    try:
        parsed = phonenumbers.parse(raw_phone, "IN")
        is_valid = phonenumbers.is_valid_number(parsed)
        formatted = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        region = geocoder.description_for_number(parsed, "en") or "Unknown"
        op_name = carrier.name_for_number(parsed, "en") or "Unknown"
    except phonenumbers.NumberParseException:
        return jsonify({"error": "Invalid phone number format"}), 400

    # Match against numbers previously reported in CyberRakshak
    digits_only = "".join(ch for ch in raw_phone if ch.isdigit())[-10:]
    reports = load_reports()
    matches = [
        r for r in reports
        if digits_only and digits_only in "".join(ch for ch in r.get("target", "") if ch.isdigit())
    ]
    
  scam_types = sorted(list({m.get("scam_type", "General") for m in matches}))
    send_telegram(
        f"Phone Checked\n"
        f"Number: {formatted}\n"
        f"Valid: {is_valid}\n"
        f"Region: {region} ({op_name})\n"
        f"Reported: {len(matches)}x"
        + (f"\nTypes: {', '.join(scam_types)}" if scam_types else "")
    )

    return jsonify({
        "formatted": formatted,
        "valid": is_valid,
        "region": region,
        "carrier": op_name,
        "reported_count": len(matches),
        "scam_types": scam_types,
    })
# 5. Protected admin endpoint (requires X-Admin-Key header)
@app.route("/api/reports", methods=["GET"])
def list_reports():
    key = request.headers.get("X-Admin-Key", "")
    if not ADMIN_API_KEY or key != ADMIN_API_KEY:
        return jsonify({"error": "Unauthorized"}), 401
    return jsonify(load_reports())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))
