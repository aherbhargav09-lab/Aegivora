import re
import requests
from urllib.parse import urljoin


REQUEST_TIMEOUT = 10

USER_AGENT = (
    "BHAR-GV Security Scanner/1.0"
)


def add_technology(
    result,
    name,
    source,
    confidence
):
    """
    Add a detected technology only once.
    """

    for technology in result["technologies"]:

        if (
            technology["name"].lower()
            == name.lower()
        ):
            return

    result["technologies"].append({
        "name": name,
        "source": source,
        "confidence": confidence
    })


def detect_from_headers(
    response,
    result
):
    """
    Detect technologies from HTTP headers.
    """

    headers = response.headers

    server = headers.get(
        "Server",
        ""
    )

    powered_by = headers.get(
        "X-Powered-By",
        ""
    )

    server_lower = server.lower()
    powered_lower = powered_by.lower()

    # --------------------------------------------------
    # Web Servers
    # --------------------------------------------------

    if "nginx" in server_lower:

        add_technology(
            result,
            "Nginx",
            "Server header",
            "High"
        )

    if "apache" in server_lower:

        add_technology(
            result,
            "Apache",
            "Server header",
            "High"
        )

    if (
        "microsoft-iis"
        in server_lower
        or "iis" in server_lower
    ):

        add_technology(
            result,
            "Microsoft IIS",
            "Server header",
            "High"
        )

    if "litespeed" in server_lower:

        add_technology(
            result,
            "LiteSpeed",
            "Server header",
            "High"
        )

    if "cloudflare" in server_lower:

        add_technology(
            result,
            "Cloudflare",
            "Server header",
            "High"
        )

    if "caddy" in server_lower:

        add_technology(
            result,
            "Caddy",
            "Server header",
            "High"
        )

    # --------------------------------------------------
    # PHP
    # --------------------------------------------------

    if "php" in powered_lower:

        add_technology(
            result,
            "PHP",
            "X-Powered-By header",
            "High"
        )

    # --------------------------------------------------
    # ASP.NET
    # --------------------------------------------------

    if "asp.net" in powered_lower:

        add_technology(
            result,
            "ASP.NET",
            "X-Powered-By header",
            "High"
        )

    if "aspnet" in powered_lower:

        add_technology(
            result,
            "ASP.NET",
            "X-Powered-By header",
            "High"
        )

    # --------------------------------------------------
    # Node.js / Express
    # --------------------------------------------------

    if "express" in powered_lower:

        add_technology(
            result,
            "Node.js / Express",
            "X-Powered-By header",
            "High"
        )


def detect_from_html(
    response,
    result
):
    """
    Detect technologies from HTML.
    """

    html = response.text

    if not html:
        return

    html_lower = html.lower()

    # --------------------------------------------------
    # WordPress
    # --------------------------------------------------

    wordpress_patterns = [
        "wp-content",
        "wp-includes",
        "wp-json",
        "wordpress"
    ]

    if any(
        pattern in html_lower
        for pattern in wordpress_patterns
    ):

        add_technology(
            result,
            "WordPress",
            "HTML content",
            "High"
        )

    # --------------------------------------------------
    # Drupal
    # --------------------------------------------------

    drupal_patterns = [
        "drupalsettings",
        "/sites/default/files/",
        "drupal.js"
    ]

    if any(
        pattern in html_lower
        for pattern in drupal_patterns
    ):

        add_technology(
            result,
            "Drupal",
            "HTML content",
            "High"
        )

    # --------------------------------------------------
    # Joomla
    # --------------------------------------------------

    joomla_patterns = [
        "/media/system/js/",
        "joomla",
        "com_content"
    ]

    if any(
        pattern in html_lower
        for pattern in joomla_patterns
    ):

        add_technology(
            result,
            "Joomla",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # React
    # --------------------------------------------------

    react_patterns = [
        "__react",
        "data-reactroot",
        "react-dom",
        "react.production",
        "react.development"
    ]

    if any(
        pattern in html_lower
        for pattern in react_patterns
    ):

        add_technology(
            result,
            "React",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Vue.js
    # --------------------------------------------------

    vue_patterns = [
        "__vue__",
        "vue.js",
        "vue.min.js",
        "data-v-"
    ]

    if any(
        pattern in html_lower
        for pattern in vue_patterns
    ):

        add_technology(
            result,
            "Vue.js",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Angular
    # --------------------------------------------------

    angular_patterns = [
        "ng-version",
        "ng-app",
        "angular.js",
        "angular.min.js"
    ]

    if any(
        pattern in html_lower
        for pattern in angular_patterns
    ):

        add_technology(
            result,
            "Angular",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # jQuery
    # --------------------------------------------------

    jquery_patterns = [
        "jquery.js",
        "jquery.min.js",
        "jquery-"
    ]

    if any(
        pattern in html_lower
        for pattern in jquery_patterns
    ):

        add_technology(
            result,
            "jQuery",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Bootstrap
    # --------------------------------------------------

    bootstrap_patterns = [
        "bootstrap.css",
        "bootstrap.min.css",
        "bootstrap.js",
        "bootstrap.min.js",
        "bootstrapcdn"
    ]

    if any(
        pattern in html_lower
        for pattern in bootstrap_patterns
    ):

        add_technology(
            result,
            "Bootstrap",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Next.js
    # --------------------------------------------------

    nextjs_patterns = [
        "__next_data__",
        "/_next/",
        "next/static"
    ]

    if any(
        pattern in html_lower
        for pattern in nextjs_patterns
    ):

        add_technology(
            result,
            "Next.js",
            "HTML content",
            "High"
        )

    # --------------------------------------------------
    # Laravel
    # --------------------------------------------------

    laravel_patterns = [
        "laravel",
        "csrf-token",
        "laravel_session"
    ]

    if any(
        pattern in html_lower
        for pattern in laravel_patterns
    ):

        add_technology(
            result,
            "Laravel",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Django
    # --------------------------------------------------

    django_patterns = [
        "csrfmiddlewaretoken",
        "django",
        "csrftoken"
    ]

    if any(
        pattern in html_lower
        for pattern in django_patterns
    ):

        add_technology(
            result,
            "Django",
            "HTML content",
            "Medium"
        )

    # --------------------------------------------------
    # Shopify
    # --------------------------------------------------

    shopify_patterns = [
        "cdn.shopify.com",
        "shopify",
        "myshopify.com"
    ]

    if any(
        pattern in html_lower
        for pattern in shopify_patterns
    ):

        add_technology(
            result,
            "Shopify",
            "HTML content",
            "High"
        )


def detect_from_meta(
    response,
    result
):
    """
    Detect technologies from meta tags.
    """

    html = response.text

    if not html:
        return

    generator_pattern = re.compile(
        r'<meta[^>]+name=["\']generator["\'][^>]+'
        r'content=["\']([^"\']+)["\']',
        re.IGNORECASE
    )

    matches = generator_pattern.findall(
        html
    )

    for value in matches:

        generator = value.strip()

        if generator:

            add_technology(
                result,
                generator,
                "Generator meta tag",
                "High"
            )


def detect_from_links(
    response,
    result
):
    """
    Detect technologies from linked
    CSS and JavaScript resources.
    """

    html = response.text

    if not html:
        return

    html_lower = html.lower()

    # Bootstrap CDN

    if (
        "cdn.jsdelivr.net/npm/bootstrap"
        in html_lower
    ):

        add_technology(
            result,
            "Bootstrap",
            "Linked resource",
            "High"
        )

    # Font Awesome

    if (
        "font-awesome" in html_lower
        or "fontawesome" in html_lower
    ):

        add_technology(
            result,
            "Font Awesome",
            "Linked resource",
            "Medium"
        )

    # Google Fonts

    if (
        "fonts.googleapis.com"
        in html_lower
        or "fonts.gstatic.com"
        in html_lower
    ):

        add_technology(
            result,
            "Google Fonts",
            "Linked resource",
            "High"
        )


def classify_http_error(error):
    """
    Convert low-level requests errors into
    a simple scanner-friendly message.
    """

    error_text = str(error)

    lower_error = error_text.lower()

    if (
        "unexpected eof"
        in lower_error
    ):

        return (
            "TLS connection was closed "
            "before an HTTP response was received."
        )

    if (
        "sslerror"
        in lower_error
        or "ssl:" in lower_error
    ):

        return (
            "TLS/SSL connection failed "
            "before an HTTP response was received."
        )

    if "timed out" in lower_error:

        return (
            "HTTP request timed out."
        )

    if (
        "connection refused"
        in lower_error
    ):

        return (
            "Target refused the HTTP connection."
        )

    if (
        "name or service not known"
        in lower_error
        or "failed to resolve"
        in lower_error
    ):

        return (
            "Target hostname could not be resolved."
        )

    return error_text


def detect_technology(url):
    """
    Main technology detection function.
    """

    result = {
        "status": "completed",
        "url": url,
        "final_url": url,
        "http_status": None,
        "server": None,
        "content_type": None,
        "technologies": [],
        "headers": {},
        "error": None,
        "response_received": False
    }

    try:

        response = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            allow_redirects=True,
            verify=False,
            headers={
                "User-Agent": USER_AGENT,
                "Accept": (
                    "text/html,"
                    "application/xhtml+xml,"
                    "application/xml;q=0.9,"
                    "*/*;q=0.8"
                )
            }
        )

        result["response_received"] = True

        result["final_url"] = (
            response.url
        )

        result["http_status"] = (
            response.status_code
        )

        result["server"] = (
            response.headers.get(
                "Server"
            )
        )

        result["content_type"] = (
            response.headers.get(
                "Content-Type"
            )
        )

        # --------------------------------------------------
        # Interesting Headers
        # --------------------------------------------------

        interesting_headers = [
            "Server",
            "X-Powered-By",
            "X-AspNet-Version",
            "X-AspNetMvc-Version",
            "X-Generator",
            "Via",
            "CF-Ray",
            "CF-Cache-Status",
            "X-Drupal-Cache",
            "X-Shopify-Stage"
        ]

        for header in interesting_headers:

            if header in response.headers:

                result["headers"][header] = (
                    response.headers.get(
                        header
                    )
                )

        # --------------------------------------------------
        # Detection
        # --------------------------------------------------

        detect_from_headers(
            response,
            result
        )

        detect_from_html(
            response,
            result
        )

        detect_from_meta(
            response,
            result
        )

        detect_from_links(
            response,
            result
        )

        # --------------------------------------------------
        # Remove duplicates
        # --------------------------------------------------

        unique_technologies = []

        seen = set()

        for technology in (
            result["technologies"]
        ):

            key = (
                technology["name"]
                .lower()
            )

            if key not in seen:

                seen.add(key)

                unique_technologies.append(
                    technology
                )

        result["technologies"] = (
            unique_technologies
        )

        return result

    except requests.RequestException as error:

        result["status"] = "error"

        result["error"] = (
            classify_http_error(error)
        )

        return result

    except Exception as error:

        result["status"] = "error"

        result["error"] = str(error)

        return result
