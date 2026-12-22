
from flask import Flask, render_template, request, jsonify

from modules.security_headers import scan_security_headers
from modules.ssl_scanner import scan_ssl_tls
from modules.technology_detector import detect_technology
from modules.risk_engine import process_findings
from modules.nmap_scanner import scan_nmap
from modules.target_validator import validate_target
from modules.dns_recon import scan_dns
from modules.web_security_checks import scan_web_security
from modules.exposure_scanner import scan_exposure
from modules.vulnerability_scanner import scan_vulnerabilities
from reports.report_generator import (
    generate_html_report,
    generate_pdf_report
)

from database.db import (
    init_db,
    save_scan,
    get_scan_history
)


# ============================================================
# FLASK APPLICATION
# ============================================================

app = Flask(__name__)


# ============================================================
# DATABASE INITIALIZATION
# ============================================================

init_db()


# ============================================================
# DASHBOARD
# ============================================================

@app.route("/")
def dashboard():

    return render_template(
        "dashboard.html"
    )


# ============================================================
# SECURITY SCAN
# ============================================================

@app.route("/scan", methods=["POST"])
def scan():

    # --------------------------------------------------------
    # GET REQUEST DATA
    # --------------------------------------------------------

    data = request.get_json()

    if not data or not data.get("url"):

        return jsonify({
            "status": "error",
            "message": "Target URL is required"
        }), 400


    url = data["url"].strip()


    # ========================================================
    # 1. TARGET VALIDATION
    # ========================================================

    validation_result = validate_target(
        url
    )


    if not validation_result["valid"]:

        return jsonify({
            "status": "error",
            "message": validation_result["message"],
            "validation": validation_result
        }), 400


    # ========================================================
    # 2. DNS RECONNAISSANCE
    # ========================================================

    dns_result = scan_dns(
        url
    )

    dns_findings = (
        dns_result.get("findings", [])
    )


    # ========================================================
    # 3. SECURITY HEADERS
    # ========================================================

    header_result = scan_security_headers(
        url
    )

    header_findings = []


    if header_result.get("status") == "completed":

        header_findings = (
            header_result.get("findings", [])
        )


    # ========================================================
    # 4. SSL / TLS SCAN
    # ========================================================

    ssl_result = scan_ssl_tls(
        url
    )

    ssl_findings = (
        ssl_result.get("findings", [])
    )


    # ========================================================
    # 5. TECHNOLOGY DETECTION
    # ========================================================

    technology_result = detect_technology(
        url
    )


    # ========================================================
    # 6. NMAP NETWORK RECONNAISSANCE
    # ========================================================
    # ========================================================
    # 6. NMAP NETWORK RECONNAISSANCE
    # ========================================================

    web_security_result = scan_web_security(url)
    web_security_findings = web_security_result.get(
        "findings", []
    )

    nmap_result = scan_nmap(
        url
    )

    nmap_findings = (
        nmap_result.get("findings", [])
    )

    exposure_result = scan_exposure(url)
    exposure_findings = exposure_result.get(
        "findings", []
    )

    vulnerability_result = scan_vulnerabilities(url)
    vulnerability_findings = vulnerability_result.get(
        "findings", []
    )

    # ========================================================
    # 7. COMBINE FINDINGS
    # ========================================================

    findings = (
        dns_findings
        +
        header_findings
        +
        ssl_findings
        +
        nmap_findings
        +
        web_security_findings
        +
        exposure_findings
        +
        vulnerability_findings
    )

    # ========================================================
    # 8. RISK PROCESSING
    # ========================================================

    findings = process_findings(
        findings
    )
    scan_data = {
        "url": url,
        "dns": dns_result,
        "ssl": ssl_result,
        "technology": technology_result,
        "nmap": nmap_result,
        "web_security": web_security_result,
        "exposure": exposure_result,
        "vulnerability": vulnerability_result,
        "findings": findings
    }

    report_path = generate_html_report(
        scan_data
    )

    pdf_path = generate_pdf_report(
        report_path
    )

    # ========================================================
    # 9. FINDING COUNTS
    # ========================================================

    critical_count = sum(

        1

        for finding in findings

        if finding.get("severity") == "Critical"

    )


    high_count = sum(

        1

        for finding in findings

        if finding.get("severity") == "High"

    )


    medium_count = sum(

        1

        for finding in findings

        if finding.get("severity") == "Medium"

    )


    low_count = sum(

        1

        for finding in findings

        if finding.get("severity") == "Low"

    )


    # ========================================================
    # 10. OVERALL SCAN STATUS
    # ========================================================

    # Scanner module errors such as TLS handshake failures
    # or connection resets do not change the overall scan
    # status.
    #
    # The scan itself is considered completed after the
    # assessment workflow finishes.

    scan_status = "completed"


    # ========================================================
    # 11. SAVE SCAN HISTORY
    # ========================================================

    save_scan(

        target_url=url,

        status=scan_status,

        total_findings=len(findings),

        critical_count=critical_count,

        high_count=high_count,

        medium_count=medium_count,

        low_count=low_count

    )


    # ========================================================
    # 12. RETURN SCAN RESULTS
    # ========================================================

    return jsonify({

        "status": scan_status,

        "url": url,

        "validation": validation_result,

        "dns": dns_result,

        "headers": header_result,

        "ssl": ssl_result,

        "technology": technology_result,

        "nmap": nmap_result,
	  
	"web_security": web_security_result,

	 "exposure": exposure_result,

	"vulnerability": vulnerability_result,

        "findings": findings

    })


# ============================================================
# SCAN HISTORY
# ============================================================

@app.route("/history", methods=["GET"])
def history():

    scans = get_scan_history()


    history_data = []


    for scan in scans:

        history_data.append(
            dict(scan)
        )


    return jsonify(
        history_data
    )


# ============================================================
# APPLICATION START
# ============================================================

if __name__ == "__main__":

    app.run(

        host="127.0.0.1",

        port=5000,

        debug=True

    )
