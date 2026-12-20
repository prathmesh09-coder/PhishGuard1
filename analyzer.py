"""PhishGuard - rule-based phishing URL / email analyzer."""
import re
import ipaddress
from urllib.parse import urlparse

SUSPICIOUS_TLDS = {"tk", "ml", "ga", "cf", "gq", "xyz", "top", "click", "work", "zip", "country", "support"}
SHORTENERS = {"bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "is.gd", "buff.ly", "rebrand.ly", "cutt.ly"}
BRANDS = ["paypal", "google", "facebook", "amazon", "microsoft", "apple", "netflix",
          "instagram", "whatsapp", "sbi", "hdfc", "icici", "paytm", "flipkart", "linkedin"]
KEYWORDS = ["login", "signin", "verify", "update", "secure", "account", "bank", "password",
            "confirm", "wallet", "suspend", "billing", "otp", "kyc"]
URGENT_PHRASES = ["urgent", "immediately", "act now", "within 24 hours", "account suspended",
                  "account will be closed", "verify your account", "confirm your identity",
                  "click here", "limited time", "unusual activity", "you have won", "lottery",
                  "update your password", "kyc", "final warning"]
URL_RE = re.compile(r"https?://[^\s<>\"']+", re.I)


def _level(score):
    if score >= 60:
        return "High Risk"
    if score >= 30:
        return "Medium Risk"
    return "Low Risk"


def analyze_url(raw):
    """Return (score 0-100, level, list of findings)."""
    findings = []
    url = raw.strip()
    if not re.match(r"^[a-z][a-z0-9+.-]*://", url, re.I):
        url = "http://" + url
        findings.append(("No scheme given; treated as HTTP", 5))
    try:
        p = urlparse(url)
        host = (p.hostname or "").lower()
    except ValueError:
        return 90, "High Risk", [("URL could not be parsed (malformed)", 90)]
    if not host:
        return 90, "High Risk", [("No valid hostname found", 90)]

    if p.scheme == "http":
        findings.append(("Uses HTTP instead of HTTPS (traffic not encrypted)", 15))

    try:
        ipaddress.ip_address(host)
        findings.append(("Hostname is a raw IP address instead of a domain", 30))
    except ValueError:
        pass

    if "@" in p.netloc:
        findings.append(("Contains '@' symbol, which can hide the real destination", 25))
    if len(url) > 75:
        findings.append((f"Very long URL ({len(url)} characters)", 10))
    if host.count(".") >= 4:
        findings.append(("Too many subdomains (possible domain spoofing)", 15))
    if host.startswith("xn--") or ".xn--" in host:
        findings.append(("Punycode (xn--) domain, possible lookalike characters", 25))
    if "-" in host and host.count("-") >= 3:
        findings.append(("Many hyphens in domain name", 10))
    tld = host.rsplit(".", 1)[-1]
    if tld in SUSPICIOUS_TLDS:
        findings.append((f"Suspicious top-level domain '.{tld}'", 20))
    if host in SHORTENERS:
        findings.append(("URL shortener hides the final destination", 20))
    if p.port and p.port not in (80, 443):
        findings.append((f"Non-standard port {p.port}", 10))

    labels = host.split(".")
    registered = ".".join(labels[-2:]) if len(labels) >= 2 else host
    for brand in BRANDS:
        if brand in host and not (registered.startswith(brand + ".") and len(labels) <= 3 and brand == labels[-2]):
            findings.append((f"Brand name '{brand}' used in a domain that does not belong to it", 30))
            break
    # digit-for-letter lookalikes e.g. paypa1, g00gle
    norm = host.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
    if norm != host:
        for brand in BRANDS:
            if brand in norm and brand not in host:
                findings.append((f"Lookalike domain imitating '{brand}' using digits", 35))
                break

    path_q = (p.path + "?" + p.query).lower()
    hits = [k for k in KEYWORDS if k in host or k in path_q]
    if len(hits) >= 2:
        findings.append((f"Sensitive keywords in URL: {', '.join(hits[:4])}", 15))
    if "//" in p.path:
        findings.append(("Double slash in path (possible redirect trick)", 5))

    score = min(100, sum(w for _, w in findings))
    if not findings:
        findings.append(("No suspicious indicators found", 0))
    return score, _level(score), findings


def analyze_email(text):
    """Analyze pasted email text: urgent language + embedded links."""
    findings = []
    lower = text.lower()
    hits = [ph for ph in URGENT_PHRASES if ph in lower]
    if hits:
        findings.append((f"Pressure / scam phrases: {', '.join(hits[:5])}", min(40, 10 * len(hits))))
    urls = URL_RE.findall(text)
    worst = 0
    for u in urls[:10]:
        s, _, f = analyze_url(u)
        if s >= 30:
            worst = max(worst, s)
            findings.append((f"Risky link: {u[:60]} (score {s})", min(40, s // 2)))
    if re.search(r"(dear (customer|user|member)|valued customer)", lower):
        findings.append(("Generic greeting instead of your real name", 10))
    if re.search(r"(password|otp|pin|card number|cvv)", lower) and hits:
        findings.append(("Asks for sensitive credentials", 20))
    score = min(100, sum(w for _, w in findings))
    if not findings:
        findings.append(("No suspicious indicators found", 0))
    return score, _level(score), findings
