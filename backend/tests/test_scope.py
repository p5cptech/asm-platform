from app.services.scope import normalize_domain, hostname_in_root


def test_normalize_domain_lowercases_and_removes_trailing_dot():
    assert normalize_domain("App.Example.com.") == "app.example.com"


def test_normalize_domain_converts_idn_to_ascii():
    assert normalize_domain("münich.example") == "xn--mnich-kva.example"


def test_hostname_in_root_uses_label_boundary():
    assert hostname_in_root("app.example.com", "example.com") is True
    assert hostname_in_root("example.com", "example.com") is True
    assert hostname_in_root("notexample.com", "example.com") is False
    assert hostname_in_root("example.com.attacker.test", "example.com") is False
