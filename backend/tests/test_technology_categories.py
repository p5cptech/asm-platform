from app.models import Technology
from app.services.technology import technology_category


def tech(vendor: str, product: str, version: str = ""):
    return Technology(asset_id=1, vendor=vendor, product=product, version=version)


def test_http_security_headers_are_not_technology_categories():
    assert technology_category(tech("HTTP Security Header", "Strict-Transport-Security", "max-age=2592000")) == "Miscellaneous"
    assert technology_category(tech("WhatWeb", "X-Frame-Options", "SAMEORIGIN")) == "Miscellaneous"
    assert technology_category(tech("WhatWeb", "Cloudflare WAF", "")) == "Security"


def test_common_technology_categories_are_classified():
    assert technology_category(tech("WhatWeb", "CodeIgniter", "4.5.0")) == "Web frameworks"
    assert technology_category(tech("WhatWeb", "Cloudflare", "")) == "CDN"
    assert technology_category(tech("WhatWeb", "Google AdSense", "")) == "Advertising"
    assert technology_category(tech("WhatWeb", "Google Font API", "")) == "Font scripts"
    assert technology_category(tech("WhatWeb", "Cloudflare Browser Insights", "")) == "Analytics"


def test_non_technology_fingerprints_are_suppressed():
    from app.services.technology import is_displayable_technology

    rejected = [
        ("WhatWeb", "HttpOnly BIGipServerpool_ppid_http", ""),
        ("WhatWeb", "X-XSS-Protection", "1; mode=block"),
        ("WhatWeb", "F5 BIG-IP AppSec Manager and/or BIG-IP Local Traffic Manager and/or Cloudflare", ""),
        ("WhatWeb", "smtp?", ""),
        ("WhatWeb", "(generic dns response: NOTIMP)", ""),
        ("WhatWeb", "pop3?", ""),
        ("WhatWeb", "imap?", ""),
        ("WhatWeb", "BIGipServerpool_ppid_http", ""),
    ]
    assert all(not is_displayable_technology(*row) for row in rejected)


def test_real_technology_fingerprints_are_retained():
    from app.services.technology import is_displayable_technology

    accepted = [
        ("WhatWeb", "WordPress", "6.9.12"),
        ("WhatWeb", "Bootstrap", "5.0.2"),
        ("WhatWeb", "jQuery", "3.7.1"),
        ("Web Server", "nginx", "1.26.2"),
        ("WhatWeb", "Cloudflare", ""),
    ]
    assert all(is_displayable_technology(*row) for row in accepted)
