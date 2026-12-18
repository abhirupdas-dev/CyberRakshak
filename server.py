import os
import json
import base64
from datetime import datetime
from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS
import requests

app = Flask(__name__, static_folder=".", static_url_path="")
CORS(app)

VT_API_KEY = os.environ.get("VT_API_KEY", "")
TELEGRAM_TOKEN = os.environ.get("TELEGRAM_TOKEN", "")
TELEGRAM_CHAT_ID = os.environ.get("TELEGRAM_CHAT_ID", "")
REPORTS_FILE = "reports.json"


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
    r = requests.post(
        f"https://api.telegram.org/bot{TELEGRAM_TOKEN}/sendMessage",
        json={"chat_id": TELEGRAM_CHAT_ID, "text": text},
        timeout=5
    )
    print("Telegram status:", r.status_code, r.text)


@app.route("/")
def home():
    return send_from_directory(".", "index.html")


@app.route("/api/scan-url", methods=["POST"])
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
        "note": "Local scan only (add VT_API_KEY for live VirusTotal check)."
    }

    if VT_API_KEY:
        url_id = base64.urlsafe_b64encode(url.encode()).decode().strip("=")
        headers = {"x-apikey": VT_API_KEY}
        resp = requests.get(
            f"https://www.virustotal.com/api/v3/urls/{url_id}",
            headers=headers,
            timeout=10
        )
        if resp.status_code == 200:
            stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
            vt_result = {
                "used": True,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "note": "Verified via VirusTotal v3 API."
            }
        elif resp.status_code == 404:
            requests.post(
                "https://www.virustotal.com/api/v3/urls",
                headers=headers,
                data={"url": url},
                timeout=10
            )
            vt_result["note"] = "Submitted to VirusTotal for first-time scan. Check again in 15 seconds."

    send_telegram(
        f"URL Scanned\nURL: {url}\nVT Malicious: {vt_result.get('malicious', 0)}"
    )
    return jsonify({"url": url, "virustotal": vt_result})


@app.route("/api/scan-message", methods=["POST"])
def scan_message():
    body = request.get_json() or {}
    msg = body.get("message", "").strip()
    score = body.get("score", 0)
    verdict = body.get("verdict", "UNKNOWN")
    if msg:
        send_telegram(
            f"Message Scanned\nVerdict: {verdict} ({score}/100)\nText: {msg[:300]}"
        )
    return jsonify({"status": "logged"})


@app.route("/api/report", methods=["POST"])
def submit_report():
    body = request.get_json() or {}
    ticket_id = "CR-2026-" + datetime.now().strftime("%H%M%S")
    entry = {
        "ticket_id": ticket_id,
        "scam_type": body.get("scam_type", "General"),
        "target": body.get("suspicious_target", ""),
        "notes": body.get("description", ""),
        "created_at": datetime.now().isoformat()
    }
    reports = load_reports()
    reports.append(entry)
    save_reports(reports)

    send_telegram(
        f"New Scam Report\nTicket: {ticket_id}\nType: {entry['scam_type']}\nTarget: {entry['target']}\nNotes: {entry['notes']}"
    )
    return jsonify({
        "status": "saved",
        "ticket_id": ticket_id,
        "total_reports": len(reports)
    })


@app.route("/api/reports", methods=["GET"])
def list_reports():
    return jsonify(load_reports())


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 5000)))