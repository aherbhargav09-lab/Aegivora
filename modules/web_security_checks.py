import requests


USER_AGENT = "BHAR-GV/1.0 Authorized-Security-Scanner"


def scan_web_security(url):

    result = {
        "status": "completed",
        "url": url,
        "final_url": None,
        "http_status": None,
        "response_received": False,
        "headers": {},
        "cookies": [],
        "allowed_methods": [],
        "findings": [],
        "errors": []
    }

    try:

        response = requests.get(
            url,
            timeout=15,
            allow_redirects=True,
            verify=True,
            headers={
                "User-Agent": USER_AGENT
            }
        )

        result["response_received"] = True
        result["final_url"] = response.url
        result["http_status"] = response.status_code

        # --------------------------------------------------
        # Store Response Headers
        # --------------------------------------------------

        result["headers"] = dict(response.headers)

        # --------------------------------------------------
        # CORS
        # --------------------------------------------------

        allow_origin = response.headers.get(
            "Access-Control-Allow-Origin"
        )

        allow_methods = response.headers.get(
            "Access-Control-Allow-Methods"
        )

        if allow_origin:

            if allow_origin.strip() == "*":

                result["findings"].append({
                    "title": "Permissive CORS Policy",
                    "severity": "Medium",
                    "description": (
                        "The server allows cross-origin requests "
                        "from any origin."
                    ),
                    "evidence": (
                        "Access-Control-Allow-Origin: *"
                    ),
                    "recommendation": (
                        "Restrict CORS to trusted origins "
                        "when cross-origin access is required."
                    ),
                    "owasp": (
                        "A05:2021 Security Misconfiguration"
                    ),
                    "cwe": "CWE-942"
                })

        if allow_methods:

            result["allowed_methods"] = [
                method.strip().upper()
                for method in allow_methods.split(",")
                if method.strip()
            ]

        # --------------------------------------------------
        # HTTP METHODS
        # --------------------------------------------------

        options_response = requests.options(
            response.url,
            timeout=10,
            allow_redirects=True,
            verify=True,
            headers={
                "User-Agent": USER_AGENT
            }
        )

        options_allow = options_response.headers.get(
            "Allow",
            ""
        )

        if options_allow:

            methods = [
                method.strip().upper()
                for method in options_allow.split(",")
                if method.strip()
            ]

            result["allowed_methods"] = sorted(
                set(
                    result["allowed_methods"] + methods
                )
            )

            unnecessary_methods = [
                method
                for method in methods
                if method in ["TRACE", "TRACK"]
            ]

            if unnecessary_methods:

                result["findings"].append({
                    "title": "Potentially Unsafe HTTP Method Enabled",
                    "severity": "Medium",
                    "description": (
                        "The server advertises potentially unsafe "
                        "HTTP methods."
                    ),
                    "evidence": (
                        "Allow: " + ", ".join(methods)
                    ),
                    "recommendation": (
                        "Disable HTTP methods that are not required "
                        "by the application."
                    ),
                    "owasp": (
                        "A05:2021 Security Misconfiguration"
                    ),
                    "cwe": "CWE-749"
                })

    except requests.RequestException as error:

        result["status"] = "error"
        result["response_received"] = False
        result["errors"].append(str(error))

    except Exception as error:

        result["status"] = "error"
        result["response_received"] = False
        result["errors"].append(str(error))

    return result
