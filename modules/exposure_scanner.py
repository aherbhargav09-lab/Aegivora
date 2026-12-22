import requests
from urllib.parse import urljoin


USER_AGENT = "BHAR-GV/1.0 Authorized-Security-Scanner"

SAFE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.git/HEAD",
    "/.env",
    "/backup.zip",
    "/backup.sql",
    "/phpinfo.php"
]


def scan_exposure(url):

    result = {
        "status": "completed",
        "url": url,
        "response_received": False,
        "checked_paths": [],
        "findings": [],
        "errors": []
    }

    try:
        base_url = url.rstrip("/") + "/"

        for path in SAFE_PATHS:

            target = urljoin(base_url, path)

            try:
                response = requests.get(
                    target,
                    timeout=8,
                    allow_redirects=False,
                    verify=True,
                    headers={
                        "User-Agent": USER_AGENT
                    }
                )

                status = response.status_code

                result["checked_paths"].append({
                    "path": path,
                    "status": status
                })

                result["response_received"] = True

                if status == 200:

                    if path in [
                        "/robots.txt",
                        "/sitemap.xml",
                        "/.well-known/security.txt"
                    ]:
                        continue

                    result["findings"].append({
                        "title": "Potentially Exposed Sensitive File",
                        "severity": "High",
                        "description": (
                            f"The resource {path} is publicly accessible."
                        ),
                        "evidence": (
                            f"HTTP {status}: {target}"
                        ),
                        "recommendation": (
                            "Remove sensitive files from the public web "
                            "root or restrict access."
                        ),
                        "owasp": "A05:2021 Security Misconfiguration",
                        "cwe": "CWE-200"
                    })

            except requests.RequestException as error:

                result["checked_paths"].append({
                    "path": path,
                    "status": "Unable to Test"
                })

    except Exception as error:

        result["status"] = "error"
        result["errors"].append(str(error))

    return result
