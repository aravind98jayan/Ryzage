"""IOC hygiene: drop indicators that are almost always benign, and defang the rest.

Nearly every program contains schema/OCSP/CRL URLs and some strings that look
like IPv4 addresses. Scoring those as "possible C2" produces constant false
positives, so they are filtered out before scoring.
"""

import ipaddress
from urllib.parse import urlparse

# Hostname suffixes that show up in legitimate binaries (schemas, certificate
# infrastructure, vendor/update endpoints, licence/standards URLs).
BENIGN_DOMAIN_SUFFIXES = (
    "schemas.microsoft.com", "schemas.openxmlformats.org", "w3.org", "xml.org",
    "purl.org", "xmlsoap.org", "microsoft.com", "windowsupdate.com",
    "digicert.com", "verisign.com", "symantec.com", "symcb.com", "symcd.com",
    "sectigo.com", "comodoca.com", "globalsign.com", "entrust.net",
    "letsencrypt.org", "godaddy.com", "usertrust.com", "apache.org",
    "gnu.org", "mozilla.org", "openssl.org", "python.org", "localhost",
)


def _hostname(url):
    try:
        parsed = urlparse(url if "://" in url else "http://" + url)
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def is_benign_url(url):
    host = _hostname(url)
    if not host:
        return False
    return any(host == d or host.endswith("." + d) for d in BENIGN_DOMAIN_SUFFIXES)


def is_interesting_ip(ip):
    """True only for publicly routable addresses (not private/loopback/etc.)."""
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    if addr.version == 4:
        octets = str(addr).split(".")
        # 0.x.x.x, and strings like 1.0.0.0 / 6.0.0.0 that are almost always
        # version numbers rather than hosts (trade-off: Cloudflare's 1.0.0.1
        # is also dropped).
        if octets[0] == "0" or octets.count("0") >= 2:
            return False
    return not (
        addr.is_private or addr.is_loopback or addr.is_link_local
        or addr.is_multicast or addr.is_reserved or addr.is_unspecified
    )


def filter_iocs(urls, ips):
    """Return (kept_urls, kept_ips, dropped_count)."""
    urls, ips = list(urls or []), list(ips or [])
    kept_urls = [u for u in urls if not is_benign_url(u)]
    kept_ips = [i for i in ips if is_interesting_ip(i)]
    dropped = (len(urls) - len(kept_urls)) + (len(ips) - len(kept_ips))
    return kept_urls, kept_ips, dropped


def defang(ioc):
    """hxxp://evil[.]example - safe to paste into tickets/reports."""
    return str(ioc).replace("http", "hxxp").replace(".", "[.]")
