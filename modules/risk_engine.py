SEVERITY_BASE_SCORE = {
    "Critical": 9.0,
    "High": 7.0,
    "Medium": 5.0,
    "Low": 2.5,
    "Informational": 0.0
}


# ============================================================
# OWASP / CWE MAPPING
# ============================================================

SECURITY_MAPPING = {

    "Missing Content-Security-Policy": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693 - Protection Mechanism Failure"
    },

    "Weak Content-Security-Policy": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693 - Protection Mechanism Failure"
    },

    "Missing X-Frame-Options": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-1021 - Improper Restriction of Rendered UI Layers"
    },

    "Missing X-Content-Type-Options": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693 - Protection Mechanism Failure"
    },

    "Missing Strict-Transport-Security": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-319 - Cleartext Transmission of Sensitive Information"
    },

    "Missing Referrer-Policy": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693 - Protection Mechanism Failure"
    },

    "Missing Permissions-Policy": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-693 - Protection Mechanism Failure"
    },

    "HTTPS Not Enabled": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-319 - Cleartext Transmission of Sensitive Information"
    },

    "SSL Certificate Expired": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-298 - Improper Validation of Certificate Expiration"
    },

    "SSL Certificate Expiring Soon": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-298 - Improper Validation of Certificate Expiration"
    },

    "SSL Certificate Verification Failed": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-295 - Improper Certificate Validation"
    },

    "Weak TLS Version: TLSv1": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-326 - Inadequate Encryption Strength"
    },

    "Weak TLS Version: TLSv1.1": {
        "owasp": "A02:2021 - Cryptographic Failures",
        "cwe": "CWE-326 - Inadequate Encryption Strength"
    },

    "Server Information Disclosure": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-200 - Exposure of Sensitive Information"
    },

    "X-Powered-By Information Disclosure": {
        "owasp": "A05:2021 - Security Misconfiguration",
        "cwe": "CWE-200 - Exposure of Sensitive Information"
    }
}


# ============================================================
# RISK SCORE
# ============================================================

def calculate_risk_score(
    severity,
    likelihood=1.0,
    impact=1.0
):

    base_score = SEVERITY_BASE_SCORE.get(
        severity,
        0.0
    )

    score = (
        base_score
        * likelihood
        * impact
    )

    return round(
        min(score, 10.0),
        1
    )


# ============================================================
# RISK LEVEL
# ============================================================

def get_risk_level(score):

    if score >= 9.0:
        return "Critical"

    elif score >= 7.0:
        return "High"

    elif score >= 4.0:
        return "Medium"

    elif score > 0:
        return "Low"

    return "Informational"


# ============================================================
# IMPACT
# ============================================================

def get_impact(severity):

    impact_map = {

        "Critical": 1.5,
        "High": 1.3,
        "Medium": 1.0,
        "Low": 0.8,
        "Informational": 0.5

    }

    return impact_map.get(
        severity,
        1.0
    )


# ============================================================
# LIKELIHOOD
# ============================================================

def get_likelihood(severity):

    likelihood_map = {

        "Critical": 1.0,
        "High": 1.0,
        "Medium": 0.9,
        "Low": 0.8,
        "Informational": 0.5

    }

    return likelihood_map.get(
        severity,
        1.0
    )


# ============================================================
# REMEDIATION
# ============================================================

def get_remediation(finding_name):

    remediation_map = {

        "Missing Content-Security-Policy":
            "Implement a suitable Content-Security-Policy header to restrict untrusted content and reduce XSS-related risks.",

        "Weak Content-Security-Policy":
            "Review and strengthen the Content-Security-Policy by removing unsafe directives where possible.",

        "Missing X-Frame-Options":
            "Add X-Frame-Options or CSP frame-ancestors to reduce clickjacking risks.",

        "Missing X-Content-Type-Options":
            "Add X-Content-Type-Options: nosniff to prevent MIME-type sniffing.",

        "Missing Strict-Transport-Security":
            "Enable HTTPS and configure Strict-Transport-Security to enforce secure connections.",

        "Missing Referrer-Policy":
            "Configure an appropriate Referrer-Policy to control referrer information.",

        "Missing Permissions-Policy":
            "Configure Permissions-Policy to restrict unnecessary browser features.",

        "HTTPS Not Enabled":
            "Enable HTTPS using a valid TLS certificate and redirect HTTP traffic to HTTPS.",

        "SSL Certificate Expired":
            "Renew the expired SSL/TLS certificate and install a valid certificate.",

        "SSL Certificate Expiring Soon":
            "Renew the SSL/TLS certificate before its expiration date.",

        "SSL Certificate Verification Failed":
            "Install a certificate issued by a trusted Certificate Authority and configure the certificate chain correctly.",

        "Weak TLS Version: TLSv1":
            "Disable TLS 1.0 and configure the server to use modern TLS versions.",

        "Weak TLS Version: TLSv1.1":
            "Disable TLS 1.1 and configure the server to use modern TLS versions.",

        "Server Information Disclosure":
            "Minimize unnecessary server information exposed through HTTP response headers.",

        "X-Powered-By Information Disclosure":
            "Remove or suppress the X-Powered-By header to reduce technology information disclosure."

    }

    return remediation_map.get(
        finding_name,
        "Review the finding and apply appropriate security controls."
    )


# ============================================================
# ENRICH FINDING
# ============================================================

def enrich_finding(finding):

    severity = finding.get(
        "severity",
        "Informational"
    )

    likelihood = get_likelihood(
        severity
    )

    impact = get_impact(
        severity
    )

    score = calculate_risk_score(
        severity,
        likelihood,
        impact
    )

    risk_level = get_risk_level(
        score
    )

    finding_name = finding.get(
        "name",
        ""
    )

    mapping = SECURITY_MAPPING.get(
        finding_name,
        {
            "owasp": "Not Mapped",
            "cwe": "Not Mapped"
        }
    )

    enriched_finding = dict(
        finding
    )

    enriched_finding["score"] = score

    enriched_finding["risk_level"] = (
        risk_level
    )

    enriched_finding["likelihood"] = (
        likelihood
    )

    enriched_finding["impact"] = (
        impact
    )

    enriched_finding["owasp"] = (
        mapping["owasp"]
    )

    enriched_finding["cwe"] = (
        mapping["cwe"]
    )

    enriched_finding["remediation"] = (
        get_remediation(
            finding_name
        )
    )

    return enriched_finding


# ============================================================
# PROCESS FINDINGS
# ============================================================

def process_findings(findings):

    processed_findings = []
    seen_findings = set()

    for finding in findings:

        # Create a stable key using finding title/name + evidence
        finding_name = finding.get("name") or finding.get("title") or ""
        evidence = finding.get("evidence") or ""

        finding_key = (
            finding_name.strip().lower(),
            evidence.strip().lower()
        )

        # Skip duplicate findings
        if finding_key in seen_findings:
            continue

        seen_findings.add(finding_key)

        processed_findings.append(
            enrich_finding(
                finding
            )
        )

    return processed_findings
