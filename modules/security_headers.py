import requests
from urllib.parse import urlparse


def add_finding(
    findings,
    name,
    severity,
    description,
    evidence=""
):
    findings.append({
        "name": name,
        "severity": severity,
        "description": description,
        "evidence": evidence
    })


def scan_security_headers(url):

    findings = []

    result = {
        "status": "completed",
        "url": url,
        "final_url": url,
        "http_status": None,
        "headers": {},
        "cookies": [],
        "findings": [],
        "error": None,
        "response_received": False
    }

    try:

        response = requests.get(
            url,
            timeout=10,
            allow_redirects=True,
            verify=False
        )

        result["response_received"] = True
        result["final_url"] = response.url
        result["http_status"] = response.status_code

        headers = response.headers
        result["headers"] = dict(headers)

        parsed_url = urlparse(response.url)
        is_https = parsed_url.scheme.lower() == "https"

        # ==================================================
        # 1. Content-Security-Policy
        # ==================================================

        csp = headers.get("Content-Security-Policy")

        if not csp:

            add_finding(
                findings,
                "Missing Content-Security-Policy",
                "Medium",
                "The Content-Security-Policy header is not present.",
                "Content-Security-Policy header was not present in the HTTP response."
            )

        else:

            dangerous_csp = []

            if "'unsafe-inline'" in csp:
                dangerous_csp.append("'unsafe-inline'")

            if "'unsafe-eval'" in csp:
                dangerous_csp.append("'unsafe-eval'")

            if "*" in csp:
                dangerous_csp.append("*")

            if dangerous_csp:

                add_finding(
                    findings,
                    "Weak Content-Security-Policy",
                    "Medium",
                    "The Content-Security-Policy contains potentially "
                    "unsafe directives: "
                    + ", ".join(dangerous_csp)
                    + ".",
                    "Content-Security-Policy: " + csp
                )

        # ==================================================
        # 2. X-Frame-Options
        # ==================================================

        x_frame = headers.get("X-Frame-Options")

        if not x_frame:

            add_finding(
                findings,
                "Missing X-Frame-Options",
                "Medium",
                "The X-Frame-Options header is not present, "
                "which may increase clickjacking risk.",
                "X-Frame-Options header was not present in the HTTP response."
            )

        else:

            x_frame_value = x_frame.strip().upper()

            if x_frame_value not in [
                "DENY",
                "SAMEORIGIN"
            ]:

                add_finding(
                    findings,
                    "Weak X-Frame-Options",
                    "Low",
                    "X-Frame-Options is present but uses an "
                    "unrecognized or weak value.",
                    "X-Frame-Options: " + x_frame
                )

        # ==================================================
        # 3. X-Content-Type-Options
        # ==================================================

        x_content_type = headers.get(
            "X-Content-Type-Options"
        )

        if not x_content_type:

            add_finding(
                findings,
                "Missing X-Content-Type-Options",
                "Low",
                "The X-Content-Type-Options header is not present.",
                "X-Content-Type-Options header was not present in the HTTP response."
            )

        elif x_content_type.strip().lower() != "nosniff":

            add_finding(
                findings,
                "Weak X-Content-Type-Options",
                "Low",
                "X-Content-Type-Options should normally be "
                "set to 'nosniff'.",
                "X-Content-Type-Options: " + x_content_type
            )

        # ==================================================
        # 4. Strict-Transport-Security
        # ==================================================

        if is_https:

            hsts = headers.get(
                "Strict-Transport-Security"
            )

            if not hsts:

                add_finding(
                    findings,
                    "Missing Strict-Transport-Security",
                    "Medium",
                    "The Strict-Transport-Security header is "
                    "not present on the HTTPS response.",
                    "Strict-Transport-Security header was not present on the HTTPS response."
                )

            else:

                hsts_lower = hsts.lower()

                if "max-age=" not in hsts_lower:

                    add_finding(
                        findings,
                        "Weak Strict-Transport-Security",
                        "Medium",
                        "HSTS is present but does not specify "
                        "max-age.",
                        "Strict-Transport-Security: " + hsts
                    )

        # ==================================================
        # 5. Referrer-Policy
        # ==================================================

        referrer_policy = headers.get(
            "Referrer-Policy"
        )

        if not referrer_policy:

            add_finding(
                findings,
                "Missing Referrer-Policy",
                "Low",
                "The Referrer-Policy header is not present.",
                "Referrer-Policy header was not present in the HTTP response."
            )

        else:

            allowed_policies = [
                "no-referrer",
                "no-referrer-when-downgrade",
                "origin",
                "origin-when-cross-origin",
                "same-origin",
                "strict-origin",
                "strict-origin-when-cross-origin",
                "unsafe-url"
            ]

            policy_value = (
                referrer_policy
                .strip()
                .lower()
            )

            if policy_value not in allowed_policies:

                add_finding(
                    findings,
                    "Invalid Referrer-Policy",
                    "Low",
                    "The Referrer-Policy value is not recognized.",
                    "Referrer-Policy: " + referrer_policy
                )

        # ==================================================
        # 6. Permissions-Policy
        # ==================================================

        permissions_policy = headers.get(
            "Permissions-Policy"
        )

        if not permissions_policy:

            add_finding(
                findings,
                "Missing Permissions-Policy",
                "Low",
                "The Permissions-Policy header is not present.",
                "Permissions-Policy header was not present in the HTTP response."
            )

        # ==================================================
        # 7. Server Information Disclosure
        # ==================================================

        server_header = headers.get("Server")

        if server_header:

            result["headers"]["Server"] = server_header

            add_finding(
                findings,
                "Server Information Disclosure",
                "Low",
                "The Server header reveals server information: "
                + server_header,
                "Server: " + server_header
            )

        # ==================================================
        # 8. X-Powered-By Information Disclosure
        # ==================================================

        powered_by = headers.get(
            "X-Powered-By"
        )

        if powered_by:

            result["headers"]["X-Powered-By"] = powered_by

            add_finding(
                findings,
                "X-Powered-By Information Disclosure",
                "Low",
                "The X-Powered-By header reveals technology "
                "information: "
                + powered_by,
                "X-Powered-By: " + powered_by
            )

        # ==================================================
        # 9. Cookie Security Flags
        # ==================================================

        try:

            set_cookie_headers = (
                response.raw.headers.get_all("Set-Cookie")
            )

        except Exception:

            set_cookie_headers = []

        if set_cookie_headers:

            for cookie in set_cookie_headers:

                cookie_lower = cookie.lower()

                cookie_name = (
                    cookie.split("=", 1)[0].strip()
                )

                cookie_info = {
                    "name": cookie_name,
                    "secure": "secure" in cookie_lower,
                    "httponly": "httponly" in cookie_lower,
                    "samesite": None
                }

                # SameSite detection
                if "samesite=strict" in cookie_lower:

                    cookie_info["samesite"] = "Strict"

                elif "samesite=lax" in cookie_lower:

                    cookie_info["samesite"] = "Lax"

                elif "samesite=none" in cookie_lower:

                    cookie_info["samesite"] = "None"

                result["cookies"].append(
                    cookie_info
                )

                # --------------------------------------------------
                # Secure Flag
                # --------------------------------------------------

                if is_https and not cookie_info["secure"]:

                    add_finding(
                        findings,
                        f"Cookie Missing Secure Flag: {cookie_name}",
                        "Medium",
                        f"The cookie '{cookie_name}' does not use "
                        "the Secure flag.",
                        f"Cookie: {cookie_name}; Secure flag: Missing"
                    )

                # --------------------------------------------------
                # HttpOnly Flag
                # --------------------------------------------------

                if not cookie_info["httponly"]:

                    add_finding(
                        findings,
                        f"Cookie Missing HttpOnly Flag: {cookie_name}",
                        "Medium",
                        f"The cookie '{cookie_name}' does not use "
                        "the HttpOnly flag.",
                        f"Cookie: {cookie_name}; HttpOnly flag: Missing"
                    )

                # --------------------------------------------------
                # SameSite Attribute
                # --------------------------------------------------

                if cookie_info["samesite"] is None:

                    add_finding(
                        findings,
                        f"Cookie Missing SameSite Attribute: {cookie_name}",
                        "Low",
                        f"The cookie '{cookie_name}' does not define "
                        "a SameSite attribute.",
                        f"Cookie: {cookie_name}; SameSite attribute: Missing"
                    )

        # ==================================================
        # Final Result
        # ==================================================

        result["findings"] = findings

        return result

    except requests.RequestException as error:

        result["status"] = "error"

        error_text = str(error).lower()

        if "unexpected eof" in error_text or "sslerror" in error_text:

            result["error"] = (
                "TLS/SSL connection failed "
                "before an HTTP response was received."
            )

        else:

            result["error"] = str(error)

        result["findings"] = []

        return result

    except Exception as error:

        result["status"] = "error"
        result["error"] = str(error)
        result["findings"] = []

        return result
