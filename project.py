"""QR Guardian - check a QR code before you open it.

The tool decodes a QR code image (or takes a URL directly), analyzes
the link for phishing signs, and prints a risk report.

Only use it to check links. It never opens the link in a browser.
"""

import argparse
import datetime
import difflib
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import urllib.error
import urllib.request
from urllib.parse import unquote, urljoin, urlparse

# known brands and their real domains
BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "apple": "apple.com",
    "amazon": "amazon.com",
    "facebook": "facebook.com",
    "instagram": "instagram.com",
    "netflix": "netflix.com",
    "whatsapp": "whatsapp.com",
    "bankhapoalim": "bankhapoalim.co.il",
    "leumi": "leumi.co.il",
    "discountbank": "discountbank.co.il",
    "mizrahi": "mizrahi-tefahot.co.il",
    "israelpost": "israelpost.co.il",
}

# link shorteners hide the real destination
SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy",
}

# words that often appear in phishing links
SUSPICIOUS_WORDS = [
    "login", "verify", "password", "secure", "account", "update",
    "confirm", "payment", "billing", "suspended", "unlock", "signin",
]

# risky top level domains, often used for scams
RISKY_TLDS = {".zip", ".mov", ".xyz", ".top", ".click", ".loan", ".work"}



# terminal colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"


def color(text, code):
    """Wrap text in a terminal color, only when output is a terminal."""
    if sys.stdout.isatty():
        return f"{code}{text}{RESET}"
    return text


def main():
    parser = argparse.ArgumentParser(
        description="Check a QR code or URL for phishing signs."
    )
    parser.add_argument("target", help="QR code image file or a URL")
    parser.add_argument(
        "--make-demo",
        action="store_true",
        help="create a demo QR code image from the URL and check it",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="only check the link text, without live network checks",
    )
    args = parser.parse_args()

    target = args.target

    # demo mode: build a QR image first, then decode it like a real scan
    if args.make_demo:
        target = make_demo_qr(target)
        print(f"Demo QR code saved as {target}")

    # decide if the target is an image or a direct URL
    if target.lower().endswith((".png", ".jpg", ".jpeg", ".bmp")):
        text = decode_qr_image(target)
        if not text:
            sys.exit("No QR code found in the image.")
        print(f"QR code contains: {text}")
    else:
        text = target

    findings = analyze_content(text)
    if not args.offline and text.lower().startswith(("http://", "https://")):
        print("Running live checks: DNS, domain age, redirects, page, SSL...")
        findings.extend(check_online(text))
    score = calculate_risk_score(findings)
    print_report(text, findings, score)


def decode_qr_image(path):
    """Decode the text inside a QR code image."""
    try:
        import cv2
    except ImportError:
        sys.exit("opencv is not installed. Run: pip install -r requirements.txt")

    image = cv2.imread(path)
    if image is None:
        sys.exit(f"Could not open image: {path}")

    detector = cv2.QRCodeDetector()
    text, points, _ = detector.detectAndDecode(image)
    return text.strip() if text else ""


def make_demo_qr(url):
    """Create a QR code image for a URL, for demo and testing."""
    try:
        import qrcode
    except ImportError:
        sys.exit("qrcode is not installed. Run: pip install -r requirements.txt")

    image = qrcode.make(url)
    path = "demo_qr.png"
    image.save(path)
    return path



def classify_content(text):
    """Identify what type of data a QR code contains."""
    lower = text.strip().lower()
    if lower.startswith(("http://", "https://")):
        return "url"
    if lower.startswith("wifi:"):
        return "wifi"
    if lower.startswith("tel:"):
        return "phone"
    if lower.startswith(("sms:", "smsto:")):
        return "sms"
    if lower.startswith("mailto:"):
        return "email"
    if lower.startswith("geo:"):
        return "location"
    if lower.startswith("begin:vcard"):
        return "contact"
    if lower.startswith(("bitcoin:", "ethereum:")):
        return "crypto payment"
    return "text"


def analyze_content(text):
    """Analyze any QR code content, not only web links."""
    kind = classify_content(text)
    lower = text.lower()

    if kind == "url":
        return analyze_url(text)

    findings = [{
        "severity": "info",
        "title": f"QR type: {kind}",
        "detail": "This QR code does not contain a website link.",
    }]

    if kind == "wifi":
        if "t:nopass" in lower or "t:wep" in lower:
            findings.append({
                "severity": "medium",
                "title": "Open or weak WiFi network",
                "detail": "This QR code connects you to an open or weakly protected network.",
            })
        else:
            findings.append({
                "severity": "low",
                "title": "WiFi connection QR",
                "detail": "Only connect if you trust the place that gave you this code.",
            })
    elif kind == "sms":
        findings.append({
            "severity": "medium",
            "title": "SMS QR code",
            "detail": "This code can send a text message. Check the number and text first.",
        })
        for link in re.findall(r"https?://[^\s]+", text):
            findings.extend(analyze_url(link))
    elif kind == "phone":
        findings.append({
            "severity": "low",
            "title": "Phone call QR",
            "detail": "Check the number before calling. Some numbers cost extra money.",
        })
    elif kind == "crypto payment":
        findings.append({
            "severity": "high",
            "title": "Crypto payment QR",
            "detail": "This code asks for a crypto payment. Payments cannot be cancelled.",
        })
    elif kind == "email":
        findings.append({
            "severity": "low",
            "title": "Email QR code",
            "detail": "Check the address and message before sending.",
        })

    return findings


def analyze_url(url):
    """Check a URL for phishing signs and return a list of findings.

    Each finding is a dict with severity, title and detail.
    """
    findings = []

    # a QR code can also hold plain text, wifi data or a phone number
    if not url.lower().startswith(("http://", "https://")):
        findings.append({
            "severity": "low",
            "title": "Not a web link",
            "detail": "The QR code does not contain a website URL.",
        })
        return findings

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    full = unquote(url).lower()

    # check 1: no encryption
    if parsed.scheme == "http":
        findings.append({
            "severity": "medium",
            "title": "No HTTPS encryption",
            "detail": "The link uses HTTP, so data can be read or changed in transit.",
        })

    # check 2: raw IP address instead of a domain name
    if is_ip_address(host):
        findings.append({
            "severity": "high",
            "title": "IP address instead of domain",
            "detail": f"The link goes to a raw IP address ({host}), not a known domain.",
        })

    # check 3: the @ trick, everything before @ is ignored by the browser
    if "@" in parsed.netloc:
        findings.append({
            "severity": "high",
            "title": "@ trick in URL",
            "detail": "Text before @ is fake. The browser only uses the part after @.",
        })

    # check 4: punycode can hide look-alike letters
    if "xn--" in host:
        findings.append({
            "severity": "high",
            "title": "Punycode domain",
            "detail": "The domain uses punycode, which can hide look-alike characters.",
        })

    # check 5: link shortener hides the destination
    if host in SHORTENERS:
        findings.append({
            "severity": "medium",
            "title": "Shortened link",
            "detail": f"{host} hides the real destination of the link.",
        })

    # check 6: brand impersonation
    findings.extend(check_brand_impersonation(host, full))

    # check 7: suspicious words in the link
    words = [w for w in SUSPICIOUS_WORDS if w in full]
    if len(words) >= 2:
        findings.append({
            "severity": "medium",
            "title": "Suspicious words in link",
            "detail": "Words like " + ", ".join(words[:4]) + " are common in phishing links.",
        })

    # check 8: too many subdomains
    if host.count(".") >= 4 and not is_ip_address(host):
        findings.append({
            "severity": "medium",
            "title": "Many subdomains",
            "detail": "Scammers hide fake names in subdomains to look trusted.",
        })

    # check 9: risky top level domain
    for tld in RISKY_TLDS:
        if host.endswith(tld):
            findings.append({
                "severity": "medium",
                "title": "Risky domain ending",
                "detail": f"Domains ending in {tld} are often used for scams.",
            })
            break

    # check 10: unusual port
    if parsed.port and parsed.port not in (80, 443):
        findings.append({
            "severity": "low",
            "title": "Unusual port",
            "detail": f"The link uses port {parsed.port}, which normal websites rarely do.",
        })

    # check 11: very long link with lots of encoding
    if len(url) > 120 or full.count("%") >= 5:
        findings.append({
            "severity": "low",
            "title": "Long or encoded link",
            "detail": "Long encoded links can hide the real destination.",
        })

    # check 12: many hyphens and digits in the domain
    domain_part = host.split(".")[0]
    if domain_part.count("-") >= 2 or sum(c.isdigit() for c in domain_part) >= 4:
        findings.append({
            "severity": "low",
            "title": "Messy domain name",
            "detail": "Real companies rarely use many hyphens or digits in their domain.",
        })

    return findings


def check_online(url):
    """Run live checks: DNS, domain age, redirects, page and SSL."""
    findings = []
    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()

    findings.extend(check_dns(host))
    findings.extend(check_domain_age(host))
    findings.extend(check_redirects(url))
    findings.extend(check_page(url, host))
    if parsed.scheme == "https":
        findings.extend(check_ssl(host))
    findings.extend(check_safe_browsing(url))
    return findings


def check_dns(host):
    """Check that the domain really exists in DNS."""
    if is_ip_address(host):
        return []
    try:
        socket.gethostbyname(host)
        return []
    except socket.gaierror:
        return [{
            "severity": "high",
            "title": "Domain does not resolve",
            "detail": f"{host} has no DNS record. Real companies use real domains.",
        }]


def check_domain_age(host):
    """Check how old the domain is, using public RDAP data."""
    if is_ip_address(host):
        return []
    domain = ".".join(host.split(".")[-2:])
    try:
        request = urllib.request.Request(
            f"https://rdap.org/domain/{domain}",
            headers={"User-Agent": "QR-Guardian"},
        )
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.load(response)
    except Exception:
        return [{
            "severity": "info",
            "title": "Domain age unknown",
            "detail": "Could not read public registration data for this domain.",
        }]

    created = parse_rdap_date(data)
    if not created:
        return []
    age_days = (datetime.datetime.now(datetime.timezone.utc) - created).days
    if age_days < 30:
        return [{
            "severity": "high",
            "title": "Very new domain",
            "detail": f"This domain was registered only {age_days} days ago. Scam sites are usually new.",
        }]
    if age_days < 180:
        return [{
            "severity": "medium",
            "title": "New domain",
            "detail": f"This domain is only {age_days} days old.",
        }]
    return [{
        "severity": "info",
        "title": "Domain age",
        "detail": f"This domain is about {age_days // 365} years old.",
    }]


def parse_rdap_date(data):
    """Extract the registration date from RDAP data."""
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            try:
                return datetime.datetime.fromisoformat(
                    event["eventDate"].replace("Z", "+00:00")
                )
            except (KeyError, ValueError):
                return None
    return None


def check_redirects(url):
    """Follow redirects and report where the link really goes."""
    findings = []
    current = url
    start_host = (urlparse(url).hostname or "").lower()

    for _ in range(5):
        request = urllib.request.Request(
            current, method="HEAD", headers={"User-Agent": "QR-Guardian"}
        )
        opener = urllib.request.build_opener(NoRedirect())
        try:
            opener.open(request, timeout=6)
            break
        except urllib.error.HTTPError as error:
            location = error.headers.get("Location")
            if error.code in (301, 302, 303, 307, 308) and location:
                current = urljoin(current, location)
                continue
            break
        except Exception:
            break

    final_host = (urlparse(current).hostname or "").lower()
    if final_host and final_host != start_host:
        findings.append({
            "severity": "medium",
            "title": "Redirects to another domain",
            "detail": f"The link starts at {start_host} but ends at {final_host}.",
        })
    return findings


class NoRedirect(urllib.request.HTTPRedirectHandler):
    """Stop urllib from following redirects automatically."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def check_page(url, host):
    """Fetch the page safely (no JavaScript) and look for danger signs."""
    try:
        request = urllib.request.Request(
            url, headers={"User-Agent": "QR-Guardian"}
        )
        with urllib.request.urlopen(request, timeout=6) as response:
            html = response.read(200000).decode("utf-8", errors="ignore")
    except Exception:
        return [{
            "severity": "low",
            "title": "Page could not be fetched",
            "detail": "The page did not answer. It may be offline or blocking checks.",
        }]
    return extract_page_signals(html, host)


def extract_page_signals(html, host):
    """Look for phishing signs inside page HTML."""
    findings = []
    lower = html.lower()

    if 'type="password"' in lower or "type='password'" in lower:
        findings.append({
            "severity": "medium",
            "title": "Page asks for a password",
            "detail": "Never enter your password from a QR code link. Open the real site yourself.",
        })

    # a form that sends data to a different domain
    for action in re.findall(r'<form[^>]+action=["\']([^"\']+)', lower):
        action_host = (urlparse(action).hostname or "").lower()
        if action_host and action_host != host:
            findings.append({
                "severity": "high",
                "title": "Form sends data to another domain",
                "detail": f"The form sends your data to {action_host}, not to {host}.",
            })
            break

    # page title mentions a brand, but the domain is not theirs
    title_match = re.search(r"<title>(.*?)</title>", lower, re.DOTALL)
    if title_match:
        title = title_match.group(1)
        for brand, real_domain in BRANDS.items():
            if brand in title and not (
                host == real_domain or host.endswith("." + real_domain)
            ):
                findings.append({
                    "severity": "high",
                    "title": f"Page pretends to be {brand}",
                    "detail": f"The page title says {brand}, but the domain is {host}.",
                })
                break

    return findings


def check_ssl(host):
    """Check the SSL certificate of an HTTPS site."""
    try:
        context = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=6) as sock:
            with context.wrap_socket(sock, server_hostname=host) as secure:
                cert = secure.getpeercert()
        expires = datetime.datetime.strptime(
            cert["notAfter"], "%b %d %H:%M:%S %Y %Z"
        ).replace(tzinfo=datetime.timezone.utc)
        days_left = (expires - datetime.datetime.now(datetime.timezone.utc)).days
        if days_left < 0:
            return [{
                "severity": "high",
                "title": "Expired SSL certificate",
                "detail": "The security certificate of this site has expired.",
            }]
        return [{
            "severity": "info",
            "title": "SSL certificate",
            "detail": f"Valid certificate, expires in {days_left} days.",
        }]
    except ssl.SSLCertVerificationError:
        return [{
            "severity": "high",
            "title": "Invalid SSL certificate",
            "detail": "The security certificate of this site is not trusted.",
        }]
    except Exception:
        return [{
            "severity": "info",
            "title": "SSL check unavailable",
            "detail": "Could not reach the site to check its certificate.",
        }]


def check_safe_browsing(url):
    """Check the URL against Google Safe Browsing, if a key is set."""
    api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY")
    if not api_key:
        return [{
            "severity": "info",
            "title": "Google Safe Browsing",
            "detail": "Not checked. Set GOOGLE_SAFE_BROWSING_API_KEY to enable it.",
        }]

    body = json.dumps({
        "client": {"clientId": "qr-guardian", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE"],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }).encode()
    request = urllib.request.Request(
        "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + api_key,
        data=body,
        headers={"Content-Type": "application/json"},
    )
    try:
        with urllib.request.urlopen(request, timeout=6) as response:
            data = json.load(response)
    except Exception:
        return [{
            "severity": "low",
            "title": "Google Safe Browsing failed",
            "detail": "The Google check did not answer.",
        }]

    if data.get("matches"):
        return [{
            "severity": "high",
            "title": "Listed by Google as dangerous",
            "detail": "Google Safe Browsing flags this link as malware or phishing.",
        }]
    return [{
        "severity": "info",
        "title": "Google Safe Browsing",
        "detail": "Google does not list this link as dangerous.",
    }]


def check_brand_impersonation(host, full_url):
    """Check if the link pretends to be a known brand."""
    findings = []

    for brand, real_domain in BRANDS.items():
        # the real domain is fine
        if host == real_domain or host.endswith("." + real_domain):
            continue

        # brand name appears, but the domain is not the real one
        if brand in full_url:
            findings.append({
                "severity": "high",
                "title": f"Possible {brand} impersonation",
                "detail": f"The link mentions {brand} but does not go to {real_domain}.",
            })
            continue

        # look-alike domain, for example paypa1 or g00gle
        name = host.split(".")[0]
        ratio = difflib.SequenceMatcher(None, name, brand).ratio()
        if ratio >= 0.8 and name != brand:
            findings.append({
                "severity": "high",
                "title": f"Look-alike domain of {brand}",
                "detail": f"{host} looks like {brand} but is not {real_domain}.",
            })

    return findings


def is_ip_address(host):
    """Return True if the host is a raw IP address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def calculate_risk_score(findings):
    """Turn findings into a risk score from 0 to 100."""
    points = {"high": 35, "medium": 20, "low": 8, "info": 0}
    score = sum(points[f["severity"]] for f in findings)
    return min(score, 100)


def verdict(score):
    """Return a simple verdict for a risk score."""
    if score >= 60:
        return "DANGEROUS"
    if score >= 20:
        return "SUSPICIOUS"
    return "LIKELY SAFE"


def print_report(url, findings, score):
    """Print the final report."""
    print()
    print("=" * 55)
    print(color("🛡️  QR GUARDIAN REPORT", BOLD + CYAN))
    print("=" * 55)
    print(f"Link checked : {url}")
    score_color = RED if score >= 60 else YELLOW if score >= 20 else GREEN
    print(f"Risk score   : {color(str(score) + '/100', BOLD + score_color)}")
    print(f"Verdict      : {color(verdict(score), BOLD + score_color)}")
    print("-" * 55)

    if not findings:
        print("No phishing signs found.")
    else:
        for finding in findings:
            sev_color = {"high": RED, "medium": YELLOW, "low": CYAN, "info": GREEN}[finding["severity"]]
            print(color(f"[{finding['severity'].upper()}]", BOLD + sev_color) + f" {finding['title']}")
            print(f"       {finding['detail']}")

    print("-" * 55)
    if score >= 60:
        print("Recommendation: Do NOT open this link. Do not enter")
        print("any password or payment details.")
    elif score >= 20:
        print("Recommendation: Be careful. Open the real website")
        print("yourself instead of using this link.")
    else:
        print("Recommendation: No clear danger signs, but always")
        print("check the domain before entering sensitive details.")
    print("=" * 55)


if __name__ == "__main__":
    main()
