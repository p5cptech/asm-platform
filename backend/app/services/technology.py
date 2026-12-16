"""Technology categorization helpers for the Asset Group inventory."""
from ..models import Technology

TECHNOLOGY_CATEGORIES = [
    "CMS", "Message boards", "Database managers", "Documentation tools", "Widgets", "Ecommerce",
    "Photo galleries", "Wikis", "Hosting panels", "Analytics", "Blogs", "JavaScript frameworks",
    "Issue trackers", "Video players", "Comment systems", "Security", "Font scripts", "Web frameworks",
    "Miscellaneous", "Editor", "LMS", "Web servers", "Caching", "Rich text editors",
    "JavaScript graphics", "Mobile frameworks", "Programming languages", "Operating systems",
    "Search engines", "Webmail", "CDN", "Marketing automation", "Web server extensions", "Databases",
    "Maps", "Advertising", "Network services", "Media servers", "Webcams", "Payment processors",
    "Tag managers", "CI",
]

def technology_category(technology: Technology) -> str:
    text_value = f"{technology.vendor} {technology.product}".lower()
    # HTTP response headers are security observations, not detected technologies.
    header_tokens = {
        "strict-transport-security", "content-security-policy", "x-frame-options",
        "x-content-type-options", "referrer-policy", "permissions-policy",
        "cross-origin-opener-policy", "cross-origin-resource-policy",
        "cross-origin-embedder-policy",
    }
    if technology.vendor.strip().lower() == "http security header" or technology.product.strip().lower() in header_tokens:
        return "Miscellaneous"
    rules = [
        ("waf", "Security"), ("security", "Security"),
        ("wordpress", "CMS"), ("drupal", "CMS"), ("joomla", "CMS"), ("magento", "Ecommerce"),
        ("shopify", "Ecommerce"), ("woocommerce", "Ecommerce"), ("php", "Programming languages"),
        ("python", "Programming languages"), ("ruby", "Programming languages"), ("java", "Programming languages"),
        ("asp.net", "Web frameworks"), ("laravel", "Web frameworks"), ("django", "Web frameworks"),
        ("codeigniter", "Web frameworks"), ("express", "Web frameworks"), ("react", "JavaScript frameworks"),
        ("vue", "JavaScript frameworks"), ("angular", "JavaScript frameworks"), ("jquery", "JavaScript frameworks"),
        ("bootstrap", "Widgets"), ("plesk", "Hosting panels"), ("elementor", "Editor"), ("site kit", "Analytics"), ("slider revolution", "Widgets"), ("font awesome", "Font scripts"), ("font awesome", "Font scripts"), ("google font", "Font scripts"),
        ("nginx", "Web servers"), ("apache", "Web servers"), ("iis", "Web servers"), ("httpserver", "Web servers"), ("browser insights", "Analytics"), ("cloudflare", "CDN"),
        ("akamai", "CDN"), ("fastly", "CDN"), ("cloudfront", "CDN"), ("redis", "Caching"),
        ("varnish", "Caching"), ("mysql", "Database managers"), ("postgres", "Database managers"),
        ("mariadb", "Database managers"), ("mongodb", "Database managers"), ("google analytics", "Analytics"),
        ("facebook pixel", "Analytics"), ("google maps", "Maps"), ("adsense", "Advertising"),
        ("youtube", "Video players"), ("vimeo", "Video players"), ("mail", "Webmail"),
        ("jenkins", "CI"), ("gitlab", "CI"), ("github actions", "CI"),
    ]
    for token, category in rules:
        if token in text_value:
            return category
    return "Miscellaneous"


# WhatWeb and other fingerprinters sometimes emit HTTP cookie names, response
# headers, protocol guesses, and explanatory probe strings as if they were
# products. Keep those observations out of the Technology inventory; they
# belong in HTTP header or Service evidence instead.
import re

_NON_TECH_EXACT = {
    "httponly", "secure", "samesite", "x-xss-protection", "xss-protection",
    "smtp", "pop3", "imap", "dns", "http", "https", "ssh", "ftp",
    "telnet", "snmp", "tcp", "udp", "ssl", "tls", "unknown",
    "generic dns response: notimp", "generic dns response",
}
_NON_TECH_HEADERS = {
    "strict-transport-security", "content-security-policy", "x-frame-options",
    "x-content-type-options", "x-xss-protection", "x-ua-compatible",
    "referrer-policy", "permissions-policy", "cross-origin-opener-policy",
    "cross-origin-resource-policy", "cross-origin-embedder-policy",
    "server", "x-powered-by", "set-cookie", "cookie", "uncommonheaders",
}


def is_displayable_technology(vendor: str, product: str, version: str = "") -> bool:
    """Return True only for meaningful product/framework/platform fingerprints."""
    name = re.sub(r"\s+", " ", str(product or "")).strip()
    vendor_text = re.sub(r"\s+", " ", str(vendor or "")).strip()
    lowered = name.lower()
    normalized = re.sub(r"[^a-z0-9]+", "", lowered)
    vendor_lower = vendor_text.lower()
    if not name or lowered in _NON_TECH_EXACT or normalized in {re.sub(r"[^a-z0-9]+", "", x) for x in _NON_TECH_HEADERS}:
        return False
    if lowered.endswith("?") or "generic dns response" in lowered or "and/or" in lowered:
        return False
    if any(token in lowered for token in ("httponly", "x-xss-protection", "uncommonheaders", "redirectlocation")):
        return False
    # BIG-IP persistence cookie names (e.g. BIGipServerpool_ppid_http) are
    # cookie evidence, not an identified F5 software/version fingerprint.
    if re.match(r"^bigipserver(?:pool|_)?", lowered.replace(" ", "")):
        return False
    if lowered.startswith("bigipserver"):
        return False
    # Protocol/service labels belong in Services, not Technologies.
    if normalized in {"smtp", "smtps", "pop3", "pop3s", "imap", "imaps", "dns", "domain", "http", "https", "ssh", "ftp", "telnet", "snmp", "tcp", "udp"}:
        return False
    if "generic dns" in lowered or lowered.startswith("(generic"):
        return False
    # A WhatWeb string listing mutually exclusive guesses is not a reliable
    # product fingerprint. Keep the underlying raw evidence in scan artifacts.
    if " and/or " in lowered:
        return False
    return True
