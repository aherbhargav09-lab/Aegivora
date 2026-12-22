from urllib.parse import urlparse
import ipaddress
import socket


ALLOWED_SCHEMES = {"http", "https"}


def validate_target(url):
    """
    Validate a BHAR-GV target URL.

    Supports:
    - Localhost targets
    - Private/lab IP addresses
    - Public IPv4 addresses
    - Public IPv6 addresses
    - Public domain names
    - HTTP and HTTPS

    The validator only checks whether the target is a
    technically valid HTTP/HTTPS target. Authorization for
    security testing must be confirmed by the operator.
    """

    result = {
        "valid": False,
        "url": url,
        "scheme": None,
        "hostname": None,
        "port": None,
        "is_ip": False,
        "is_local": False,
        "is_public": False,
        "resolved_ip": None,
        "message": ""
    }

    # ========================================================
    # 1. BASIC URL VALIDATION
    # ========================================================

    if not url or not isinstance(url, str):

        result["message"] = (
            "Target URL is required."
        )

        return result


    url = url.strip()


    if not url:

        result["message"] = (
            "Target URL cannot be empty."
        )

        return result


    # ========================================================
    # 2. PARSE URL
    # ========================================================

    try:

        parsed = urlparse(url)

    except Exception:

        result["message"] = (
            "Invalid URL format."
        )

        return result


    # ========================================================
    # 3. SCHEME VALIDATION
    # ========================================================

    scheme = parsed.scheme.lower()

    if scheme not in ALLOWED_SCHEMES:

        result["message"] = (
            "Only HTTP and HTTPS targets are supported."
        )

        return result


    result["scheme"] = scheme


    # ========================================================
    # 4. HOSTNAME VALIDATION
    # ========================================================

    hostname = parsed.hostname

    if not hostname:

        result["message"] = (
            "Target URL must contain a valid hostname."
        )

        return result


    result["hostname"] = hostname


    # ========================================================
    # 5. PORT VALIDATION
    # ========================================================

    try:

        port = parsed.port

    except ValueError:

        result["message"] = (
            "Invalid port number."
        )

        return result


    if port is not None:

        if port < 1 or port > 65535:

            result["message"] = (
                "Port must be between 1 and 65535."
            )

            return result


    result["port"] = port


    # ========================================================
    # 6. CHECK IP ADDRESS
    # ========================================================

    try:

        ip_address = ipaddress.ip_address(hostname)

        result["is_ip"] = True

        result["resolved_ip"] = str(
            ip_address
        )

        if (
            ip_address.is_loopback
            or ip_address.is_private
            or ip_address.is_link_local
        ):

            result["is_local"] = True

        else:

            result["is_public"] = True


    except ValueError:

        # Hostname is a domain name.
        pass


    # ========================================================
    # 7. DOMAIN DNS RESOLUTION
    # ========================================================

    if not result["is_ip"]:

        try:

            addresses = socket.getaddrinfo(
                hostname,
                port or (
                    443
                    if scheme == "https"
                    else 80
                ),
                socket.AF_UNSPEC,
                socket.SOCK_STREAM
            )

            resolved_addresses = []


            for address in addresses:

                ip = address[4][0]

                if ip not in resolved_addresses:

                    resolved_addresses.append(ip)


            if not resolved_addresses:

                result["message"] = (
                    "Hostname could not be resolved."
                )

                return result


            result["resolved_ip"] = (
                resolved_addresses[0]
            )


            # Determine whether resolved IP is local/private
            try:

                resolved_ip_object = ipaddress.ip_address(
                    resolved_addresses[0]
                )


                if (
                    resolved_ip_object.is_loopback
                    or resolved_ip_object.is_private
                    or resolved_ip_object.is_link_local
                ):

                    result["is_local"] = True

                else:

                    result["is_public"] = True


            except ValueError:

                pass


        except socket.gaierror as error:

            result["message"] = (
                "Hostname could not be resolved: "
                + str(error)
            )

            return result


    # ========================================================
    # 8. TARGET ACCEPTED
    # ========================================================

    result["valid"] = True


    if result["is_public"]:

        result["message"] = (
            "Public HTTP/HTTPS target validated. "
            "Authorized security assessment may proceed."
        )

    elif result["is_local"]:

        result["message"] = (
            "Local/lab HTTP/HTTPS target validated."
        )

    else:

        result["message"] = (
            "HTTP/HTTPS target validated successfully."
        )


    return result
