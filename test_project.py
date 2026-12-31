from project import (
    analyze_content,
    analyze_url,
    classify_content,
    calculate_risk_score,
    check_brand_impersonation,
    extract_page_signals,
    is_ip_address,
    parse_rdap_date,
    verdict,
)


def test_analyze_url_safe():
    findings = analyze_url("https://www.google.com")
    assert findings == []
    assert calculate_risk_score(findings) == 0


def test_analyze_url_phishing():
    url = "http://paypal-secure-login.verify-account.xyz/login"
    findings = analyze_url(url)
    titles = [f["title"] for f in findings]
    assert "No HTTPS encryption" in titles
    assert calculate_risk_score(findings) >= 60
    assert verdict(calculate_risk_score(findings)) == "DANGEROUS"


def test_analyze_url_ip():
    findings = analyze_url("http://185.220.10.5/login")
    titles = [f["title"] for f in findings]
    assert "IP address instead of domain" in titles


def test_analyze_url_shortener():
    findings = analyze_url("https://bit.ly/3xYzAbc")
    titles = [f["title"] for f in findings]
    assert "Shortened link" in titles


def test_analyze_url_not_a_link():
    findings = analyze_url("WIFI:T:WPA;S:HomeNetwork;P:secret;;")
    assert findings[0]["title"] == "Not a web link"


def test_check_brand_impersonation():
    findings = check_brand_impersonation(
        "paypal-login.evil.com", "https://paypal-login.evil.com"
    )
    assert len(findings) == 1
    assert findings[0]["severity"] == "high"


def test_check_brand_real_domain():
    findings = check_brand_impersonation(
        "www.paypal.com", "https://www.paypal.com/login"
    )
    assert findings == []


def test_is_ip_address():
    assert is_ip_address("192.168.1.1") is True
    assert is_ip_address("google.com") is False


def test_calculate_risk_score():
    findings = [
        {"severity": "high", "title": "a", "detail": "a"},
        {"severity": "medium", "title": "b", "detail": "b"},
        {"severity": "low", "title": "c", "detail": "c"},
    ]
    assert calculate_risk_score(findings) == 63
    assert calculate_risk_score([]) == 0


def test_verdict():
    assert verdict(0) == "LIKELY SAFE"
    assert verdict(30) == "SUSPICIOUS"
    assert verdict(80) == "DANGEROUS"


def test_extract_page_signals():
    html = '<title>PayPal Login</title><form action="https://evil.com/steal"><input type="password"></form>'
    findings = extract_page_signals(html, "fake-login.xyz")
    titles = [f["title"] for f in findings]
    assert "Page asks for a password" in titles
    assert "Form sends data to another domain" in titles
    assert "Page pretends to be paypal" in titles


def test_parse_rdap_date():
    data = {"events": [{"eventAction": "registration", "eventDate": "2020-01-15T10:00:00Z"}]}
    created = parse_rdap_date(data)
    assert created.year == 2020
    assert parse_rdap_date({"events": []}) is None


def test_classify_content():
    assert classify_content("https://google.com") == "url"
    assert classify_content("WIFI:T:WPA;S:Home;P:1234;;") == "wifi"
    assert classify_content("tel:+972501234567") == "phone"
    assert classify_content("bitcoin:bc1qexample") == "crypto payment"


def test_analyze_content_wifi_open():
    findings = analyze_content("WIFI:T:nopass;S:FreeWifi;;")
    titles = [f["title"] for f in findings]
    assert "Open or weak WiFi network" in titles
