import os
from flask import Flask, request, jsonify, render_template, send_file
from database import init_db, create_scan, save_vuln, update_scan_status, get_all_scans, get_scan_by_id, get_vulns_by_scan
from scanner.crawler import crawl
from scanner.vuln_scanner import scan_all
from scanner.ai_analyzer import analyze_vulnerability, calculate_risk_score
from scanner.report_gen import generate_report
from config import SECRET_KEY
import threading

app = Flask(__name__)
app.secret_key = SECRET_KEY

# ── Pages ──────────────────────────────────────────────────────────────────────
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/history")
def history():
    scans = get_all_scans()
    return render_template("history.html", scans=scans)

@app.route("/results/<int:scan_id>")
def results(scan_id):
    scan  = get_scan_by_id(scan_id)
    vulns = get_vulns_by_scan(scan_id)
    return render_template("results.html", scan=scan, vulns=vulns)

# ── API ────────────────────────────────────────────────────────────────────────
@app.route("/api/scan", methods=["POST"])
def start_scan():
    data = request.get_json()
    if not data or not data.get("url"):
        return jsonify({"error": "URL is required"}), 400

    target_url = data["url"].strip()
    if not target_url.startswith(("http://", "https://")):
        target_url = "http://" + target_url

    scan_id = create_scan(target_url)
    thread  = threading.Thread(target=run_scan, args=(scan_id, target_url))
    thread.daemon = True
    thread.start()

    return jsonify({"scan_id": scan_id, "status": "started", "url": target_url})


@app.route("/api/scan/<int:scan_id>/status")
def scan_status(scan_id):
    scan = get_scan_by_id(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    return jsonify(scan)


@app.route("/api/scan/<int:scan_id>/report")
def download_report(scan_id):
    scan  = get_scan_by_id(scan_id)
    vulns = get_vulns_by_scan(scan_id)
    if not scan:
        return jsonify({"error": "Scan not found"}), 404
    os.makedirs("reports", exist_ok=True)
    path = "reports/scan_" + str(scan_id) + ".pdf"
    generate_report(scan, vulns, path)
    return send_file(path, as_attachment=True, download_name="security_report_" + str(scan_id) + ".pdf")


@app.route("/api/scans")
def list_scans():
    return jsonify(get_all_scans())

# ── Background scan worker ─────────────────────────────────────────────────────
def run_scan(scan_id, target_url):
    try:
        print("[SCAN " + str(scan_id) + "] Starting on " + target_url)
        urls = crawl(target_url, max_pages=15)
        if not urls:
            urls = [target_url]

        raw_vulns = scan_all(urls)
        print("[SCAN " + str(scan_id) + "] Found " + str(len(raw_vulns)) + " raw findings")

        seen = set()
        unique_vulns = []
        for v in raw_vulns:
            key = (v["vuln_type"], v["url"])
            if key not in seen:
                seen.add(key)
                unique_vulns.append(v)

        for vuln in unique_vulns:
            print("[SCAN " + str(scan_id) + "] AI analyzing: " + vuln["vuln_type"])
            explanation, fix = analyze_vulnerability(
                vuln["vuln_type"], vuln["description"], vuln["url"]
            )
            vuln["ai_explanation"] = explanation
            vuln["ai_fix"]         = fix
            save_vuln(scan_id, vuln["vuln_type"], vuln["severity"],
                      vuln["url"], vuln["description"], explanation, fix)

        risk = calculate_risk_score(unique_vulns)
        update_scan_status(scan_id, "completed", len(unique_vulns), risk)
        print("[SCAN " + str(scan_id) + "] Completed. Risk: " + risk)

    except Exception as e:
        print("[SCAN " + str(scan_id) + "] ERROR: " + str(e))
        update_scan_status(scan_id, "error")


if __name__ == "__main__":
    init_db()
    port = int(os.environ.get("PORT", 5000))
    print("AI Vulnerability Scanner running on http://127.0.0.1:" + str(port))
    app.run(host="0.0.0.0", port=port, debug=False)
