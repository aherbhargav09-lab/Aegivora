import socket
import ssl
import subprocess
import re
from datetime import datetime, timezone
from urllib.parse import urlparse


def parse_target(url):
    parsed = urlparse(url)

    hostname = parsed.hostname
    scheme = parsed.scheme.lower()

    if not hostname:
        raise ValueError("Unable to extract hostname from URL.")

    if parsed.port:
        port = parsed.port
    elif scheme == "https":
        port = 443
    elif scheme == "http":
        port = 80
    else:
        port = None

    return hostname, scheme, port


def empty_certificate():
    return {
        "subject": None,
        "issuer": None,
        "expires": None,
        "days_remaining": None,
        "valid": False,
        "trusted": False
    }


def parse_name(name):
    if not name:
        return None

    values = []

    try:
        for section in name:
            for key, value in section:
                values.append(f"{key}={value}")
    except Exception:
        return None

    return ", ".join(values) if values else None


def get_days_remaining(not_after):
    if not not_after:
        return None

    formats = [
        "%b %d %H:%M:%S %Y %Z",
        "%b %d %H:%M:%S %Y GMT"
    ]

    for date_format in formats:
        try:
            expiry = datetime.strptime(
                not_after,
                date_format
            )

            expiry = expiry.replace(
                tzinfo=timezone.utc
            )

            now = datetime.now(timezone.utc)

            return (expiry - now).days

        except Exception:
            continue

    return None


def parse_openssl_date(not_after):
    if not_after is None:
        return None

    not_after = not_after.strip()

    formats = [
        "%b %d %H:%M:%S %Y %Z",
        "%b %e %H:%M:%S %Y %Z"
    ]

    for date_format in formats:
        try:
            expiry = datetime.strptime(
                not_after,
                date_format
            )

            expiry = expiry.replace(
                tzinfo=timezone.utc
            )

            return expiry

        except Exception:
            continue

    return None


def extract_openssl_certificate(output):
    match = re.search(
        r"-----BEGIN CERTIFICATE-----.*?"
        r"-----END CERTIFICATE-----",
        output,
        re.DOTALL
    )

    if match:
        return match.group(0)

    return None


def parse_openssl_certificate(pem_certificate):
    certificate = empty_certificate()

    if not pem_certificate:
        return certificate

    try:
        process = subprocess.run(
            [
                "openssl",
                "x509",
                "-noout",
                "-subject",
                "-issuer",
                "-dates"
            ],
            input=pem_certificate,
            capture_output=True,
            text=True,
            timeout=10
        )

    except Exception:
        return certificate

    output = (
        process.stdout or ""
    ) + "\n" + (
        process.stderr or ""
    )

    subject_match = re.search(
        r"subject\s*=\s*(.+)",
        output,
        re.IGNORECASE
    )

    issuer_match = re.search(
        r"issuer\s*=\s*(.+)",
        output,
        re.IGNORECASE
    )

    expiry_match = re.search(
        r"notAfter\s*=\s*(.+)",
        output,
        re.IGNORECASE
    )

    if subject_match:
        certificate["subject"] = (
            subject_match.group(1).strip()
        )

    if issuer_match:
        certificate["issuer"] = (
            issuer_match.group(1).strip()
        )

    if expiry_match:
        expiry = (
            expiry_match.group(1).strip()
        )

        certificate["expires"] = expiry

        parsed_expiry = parse_openssl_date(
            expiry
        )

        if parsed_expiry:

            now = datetime.now(
                timezone.utc
            )

            certificate["days_remaining"] = (
                parsed_expiry - now
            ).days

            certificate["valid"] = (
                certificate["days_remaining"] >= 0
            )

    return certificate


def retrieve_certificate_python(
    hostname,
    port
):
    result = {
        "success": False,
        "certificate": empty_certificate(),
        "tls_version": None,
        "cipher": None,
        "trusted": False,
        "error": None
    }

    context = ssl.create_default_context()

    try:

        with socket.create_connection(
            (hostname, port),
            timeout=10
        ) as sock:

            with context.wrap_socket(
                sock,
                server_hostname=hostname
            ) as tls_socket:

                result["tls_version"] = (
                    tls_socket.version()
                )

                cipher_info = (
                    tls_socket.cipher()
                )

                if cipher_info:
                    result["cipher"] = (
                        cipher_info[0]
                    )

                certificate = (
                    tls_socket.getpeercert()
                )

                if not certificate:
                    result["error"] = (
                        "TLS server did not provide "
                        "certificate information."
                    )
                    return result

                subject = parse_name(
                    certificate.get("subject")
                )

                issuer = parse_name(
                    certificate.get("issuer")
                )

                not_after = certificate.get(
                    "notAfter"
                )

                days_remaining = (
                    get_days_remaining(
                        not_after
                    )
                )

                result["certificate"] = {
                    "subject": subject,
                    "issuer": issuer,
                    "expires": not_after,
                    "days_remaining":
                        days_remaining,
                    "valid":
                        days_remaining is not None
                        and days_remaining >= 0,
                    "trusted": True
                }

                result["trusted"] = True
                result["success"] = True

    except Exception as error:

        result["error"] = str(error)

    return result


def retrieve_certificate_openssl(
    hostname,
    port
):
    result = {
        "success": False,
        "certificate": empty_certificate(),
        "tls_version": None,
        "cipher": None,
        "trusted": False,
        "error": None
    }

    command = [
        "openssl",
        "s_client",
        "-connect",
        f"{hostname}:{port}",
        "-servername",
        hostname,
        "-showcerts",
        "-verify_return_error"
    ]

    try:

        process = subprocess.run(
            command,
            input="",
            capture_output=True,
            text=True,
            timeout=20
        )

    except subprocess.TimeoutExpired:

        result["error"] = (
            "OpenSSL TLS probe timed out."
        )

        return result

    except FileNotFoundError:

        result["error"] = (
            "OpenSSL is not installed "
            "or unavailable."
        )

        return result

    except Exception as error:

        result["error"] = str(error)

        return result

    stdout = process.stdout or ""
    stderr = process.stderr or ""

    output = (
        stdout + "\n" + stderr
    )

    tls_patterns = [
        r"Protocol\s*:\s*(TLSv[\d.]+)",
        r"Protocol version:\s*(TLSv[\d.]+)",
        r"New,\s*(TLSv[\d.]+)"
    ]

    for pattern in tls_patterns:

        match = re.search(
            pattern,
            output,
            re.IGNORECASE
        )

        if match:

            result["tls_version"] = (
                match.group(1)
            )

            break

    cipher_patterns = [
        r"Cipher\s*:\s*(\S+)",
        r"Ciphersuite:\s*(\S+)",
        r"Cipher is\s*(\S+)"
    ]

    for pattern in cipher_patterns:

        match = re.search(
            pattern,
            output,
            re.IGNORECASE
        )

        if match:

            cipher = (
                match.group(1).strip()
            )

            if cipher.upper() not in [
                "(NONE)",
                "NONE",
                "NULL"
            ]:

                result["cipher"] = cipher

            break

    pem_certificate = (
        extract_openssl_certificate(
            output
        )
    )

    if pem_certificate:

        result["certificate"] = (
            parse_openssl_certificate(
                pem_certificate
            )
        )

    verify_match = re.search(
        r"Verify return code:\s*(\d+)",
        output,
        re.IGNORECASE
    )

    if verify_match:

        verify_code = int(
            verify_match.group(1)
        )

        result["trusted"] = (
            verify_code == 0
        )

    if pem_certificate:

        result["certificate"]["trusted"] = (
            result["trusted"]
        )

        result["success"] = True

    elif result["tls_version"]:

        result["success"] = True

    if not result["success"]:

        output_lower = output.lower()

        if "connection refused" in output_lower:

            result["error"] = (
                "The target refused "
                "the TLS connection."
            )

        elif "timed out" in output_lower:

            result["error"] = (
                "The TLS server did not respond "
                "within the allowed time."
            )

        elif "no peer certificate available" in output_lower:

            result["error"] = (
                "The TLS server did not provide "
                "a certificate."
            )

        else:

            result["error"] = (
                "Unable to retrieve TLS "
                "certificate information."
            )

    return result


def create_finding(
    name,
    severity,
    description
):
    return {
        "name": name,
        "severity": severity,
        "description": description
    }


def scan_ssl_tls(url):

    result = {
        "status": "completed",
        "target": url,
        "host": None,
        "port": None,
        "https": False,
        "tls_version": None,
        "cipher": None,
        "certificate":
            empty_certificate(),
        "certificate_retrieved": False,
        "findings": [],
        "errors": []
    }

    try:

        hostname, scheme, port = (
            parse_target(url)
        )

        result["host"] = hostname
        result["port"] = port
        result["https"] = (
            scheme == "https"
        )

    except Exception as error:

        result["status"] = "error"

        result["errors"].append(
            str(error)
        )

        return result

    if not result["https"]:

        result["findings"].append(
            create_finding(
                "HTTPS Not Enabled",
                "Medium",
                "The target is using HTTP "
                "instead of HTTPS."
            )
        )

        return result

    # --------------------------------------------------
    # METHOD 1: Python SSL
    # --------------------------------------------------

    probe = retrieve_certificate_python(
        hostname,
        port
    )

    # --------------------------------------------------
    # METHOD 2: OpenSSL fallback
    # --------------------------------------------------

    if not probe["success"]:

        openssl_probe = (
            retrieve_certificate_openssl(
                hostname,
                port
            )
        )

        if openssl_probe["success"]:

            probe = openssl_probe

        else:

            if openssl_probe["error"]:

                result["errors"].append(
                    openssl_probe["error"]
                )

    result["tls_version"] = (
        probe["tls_version"]
    )

    result["cipher"] = (
        probe["cipher"]
    )

    if probe["success"]:

        certificate = (
            probe["certificate"]
        )

        result["certificate"] = (
            certificate
        )

        if (
            certificate["subject"]
            or certificate["issuer"]
            or certificate["expires"]
        ):

            result[
                "certificate_retrieved"
            ] = True

        # Expired certificate

        if (
            certificate["days_remaining"]
            is not None
            and
            certificate["days_remaining"] < 0
        ):

            result["findings"].append(
                create_finding(
                    "SSL Certificate Expired",
                    "High",
                    "The SSL/TLS certificate "
                    "has expired."
                )
            )

        # Expiring soon

        elif (
            certificate["days_remaining"]
            is not None
            and
            certificate["days_remaining"] <= 30
        ):

            result["findings"].append(
                create_finding(
                    "SSL Certificate Expiring Soon",
                    "Medium",
                    "The SSL/TLS certificate "
                    "will expire within 30 days."
                )
            )

        # Trust failure

        if (
            result["certificate_retrieved"]
            and
            not certificate["trusted"]
        ):

            result["findings"].append(
                create_finding(
                    "SSL Certificate Verification Failed",
                    "High",
                    "The TLS certificate could not "
                    "be verified against a trusted "
                    "Certificate Authority."
                )
            )

    # --------------------------------------------------
    # Weak TLS version detection
    # --------------------------------------------------

    tls_version = (
        result["tls_version"] or ""
    ).lower()

    if tls_version in [
        "tlsv1",
        "tlsv1.0"
    ]:

        result["findings"].append(
            create_finding(
                "Weak TLS Version: TLSv1",
                "High",
                "The server is using TLS 1.0, "
                "which is considered obsolete."
            )
        )

    elif tls_version == "tlsv1.1":

        result["findings"].append(
            create_finding(
                "Weak TLS Version: TLSv1.1",
                "High",
                "The server is using TLS 1.1, "
                "which is considered obsolete."
            )
        )

    result["status"] = "completed"

    return result
