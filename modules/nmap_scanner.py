import subprocess
import re
from urllib.parse import urlparse


def extract_target(url):
    """
    Extract hostname, scheme and port from target URL.
    """

    parsed = urlparse(url)

    hostname = parsed.hostname
    scheme = parsed.scheme.lower()

    if not hostname:
        return None, None, None

    if parsed.port:
        port = parsed.port

    elif scheme == "https":
        port = 443

    elif scheme == "http":
        port = 80

    else:
        port = None

    return hostname, scheme, port


def parse_nmap_output(output):
    """
    Parse the explicit port table returned by Nmap.

    Example Nmap lines:

    25/tcp  closed smtp
    80/tcp  open   http
    443/tcp open   https
    """

    ports = []

    port_pattern = re.compile(
        r"^(\d+)/(tcp|udp)\s+"
        r"(open|closed|filtered|open\|filtered)\s+"
        r"(\S+)"
        r"(?:\s+(.*))?$"
    )

    for line in output.splitlines():

        line = line.strip()

        match = port_pattern.match(line)

        if not match:
            continue

        port = int(match.group(1))
        protocol = match.group(2)
        state = match.group(3)
        service = match.group(4)
        version = match.group(5) or ""

        ports.append({
            "port": port,
            "protocol": protocol,
            "state": state,
            "service": service,
            "version": version.strip()
        })

    return ports


def scan_nmap(url):
    """
    Run Nmap against the hostname extracted from the target URL.

    BHAR-GV intentionally uses:

        nmap <hostname>

    so that Nmap itself decides which ports to report.
    """

    result = {
        "status": "completed",
        "target": url,
        "host": None,
        "scheme": None,
        "port": None,

        "ports": [],
        "open_ports": [],
        "closed_ports": [],
        "filtered_ports": [],

        "findings": [],
        "errors": [],

        "command": None,
        "raw_output": ""
    }

    # ==========================================================
    # TARGET EXTRACTION
    # ==========================================================

    try:

        hostname, scheme, port = extract_target(url)

        if not hostname:

            result["status"] = "error"

            result["errors"].append(
                "Unable to extract a valid hostname from target URL."
            )

            return result

        result["host"] = hostname
        result["scheme"] = scheme
        result["port"] = port

    except Exception as error:

        result["status"] = "error"

        result["errors"].append(
            f"Target parsing error: {error}"
        )

        return result


    # ==========================================================
    # NMAP COMMAND
    # ==========================================================

    # IMPORTANT:
    #
    # No hardcoded:
    # - -sV
    # - -Pn
    # - -T3
    # - --host-timeout
    # - -p 443
    #
    # Nmap itself decides which ports to scan/report.

    command = [
        "nmap",
        hostname
    ]

    result["command"] = " ".join(command)


    # ==========================================================
    # RUN NMAP
    # ==========================================================

    try:

        process = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=180
        )

    except subprocess.TimeoutExpired:

        result["status"] = "error"

        result["errors"].append(
            "Nmap scan exceeded the maximum allowed time."
        )

        return result

    except FileNotFoundError:

        result["status"] = "error"

        result["errors"].append(
            "Nmap is not installed or is not available in PATH."
        )

        return result

    except Exception as error:

        result["status"] = "error"

        result["errors"].append(
            f"Nmap execution error: {error}"
        )

        return result


    # ==========================================================
    # CAPTURE OUTPUT
    # ==========================================================

    stdout = process.stdout or ""
    stderr = process.stderr or ""

    result["raw_output"] = stdout


    # ==========================================================
    # NMAP ERROR
    # ==========================================================

    if process.returncode != 0:

        result["status"] = "error"

        result["errors"].append(
            stderr.strip()
            or "Nmap returned a non-zero exit code."
        )

        return result


    # ==========================================================
    # PARSE PORTS
    # ==========================================================

    result["ports"] = parse_nmap_output(
        stdout
    )


    # ==========================================================
    # CLASSIFY PORTS
    # ==========================================================

    for port_info in result["ports"]:

        state = port_info["state"]

        if state == "open":

            result["open_ports"].append(
                port_info
            )

        elif state == "closed":

            result["closed_ports"].append(
                port_info
            )

        elif state in [
            "filtered",
            "open|filtered"
        ]:

            result["filtered_ports"].append(
                port_info
            )


    # ==========================================================
    # COMPLETE
    # ==========================================================

    result["status"] = "completed"

    return result
