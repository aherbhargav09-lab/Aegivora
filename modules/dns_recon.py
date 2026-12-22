import socket
import ipaddress
from urllib.parse import urlparse


def scan_dns(url):
    """
    Perform basic DNS reconnaissance for a target URL.

    This module performs passive DNS resolution and
    does not attempt exploitation.
    """

    result = {
        "status": "completed",
        "target": url,
        "hostname": None,
        "ipv4": [],
        "ipv6": [],
        "resolved": False,
        "findings": []
    }

    try:
        # ----------------------------------------------------
        # Extract hostname
        # ----------------------------------------------------

        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            result["status"] = "error"

            result["findings"].append({
                "name": "DNS Hostname Not Found",
                "severity": "Medium",
                "description":
                    "Unable to extract a hostname from the target URL."
            })

            return result

        result["hostname"] = hostname

        # ----------------------------------------------------
        # Check if target is already an IP address
        # ----------------------------------------------------

        try:
            ip_address = ipaddress.ip_address(hostname)

            result["resolved"] = True

            if ip_address.version == 4:
                result["ipv4"].append(str(ip_address))
            else:
                result["ipv6"].append(str(ip_address))

            return result

        except ValueError:
            pass

        # ----------------------------------------------------
        # DNS Resolution
        # ----------------------------------------------------

        addresses = socket.getaddrinfo(
            hostname,
            None,
            socket.AF_UNSPEC,
            socket.SOCK_STREAM
        )

        for address in addresses:

            family = address[0]
            ip = address[4][0]

            if family == socket.AF_INET:

                if ip not in result["ipv4"]:
                    result["ipv4"].append(ip)

            elif family == socket.AF_INET6:

                if ip not in result["ipv6"]:
                    result["ipv6"].append(ip)

        # ----------------------------------------------------
        # Resolution status
        # ----------------------------------------------------

        if result["ipv4"] or result["ipv6"]:

            result["resolved"] = True

        else:

            result["status"] = "error"

            result["findings"].append({
                "name": "DNS Resolution Failed",
                "severity": "Medium",
                "description":
                    "No IPv4 or IPv6 address was returned for the target."
            })

        return result

    except socket.gaierror as error:

        result["status"] = "error"

        result["findings"].append({
            "name": "DNS Resolution Failed",
            "severity": "Medium",
            "description": str(error)
        })

        return result

    except Exception as error:

        result["status"] = "error"

        result["findings"].append({
            "name": "DNS Reconnaissance Error",
            "severity": "Medium",
            "description": str(error)
        })

        return result
