"""Update check. The app only touches the network when the user presses a button here: nothing runs in the background.

One HTTPS request goes to the GitHub releases API (no file, hash or personal data is sent). "Update now" downloads the
Windows installer from the release and runs it only if its SHA-256 matches the value GitHub published for that file.
"""

import hashlib
import json
import os
import re
import tempfile
import time
import urllib.request

REPO = "aravind98jayan/Ryzage"                   # the GitHub repository whose releases are checked (owner/name)
API_URL = "https://api.github.com/repos/{}/releases/latest"
PAGE_URL = "https://github.com/{}/releases/latest"
REMIND_DAYS = 30
SNOOZE_DAYS = 7
MAX_INSTALLER_BYTES = 600 * 1024 * 1024
INSTALLER_PATTERN = re.compile(r"^Ryzage-Setup-[\w.\-]+\.exe$", re.I)
ALLOWED_HOSTS = ("github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com")
USER_AGENT = "Ryzage-update-check"


class UpdateError(Exception):
    """Something went wrong; the message is written for the user."""


def parse_version(text):
    match = re.match(r"^\s*v?(\d+)\.(\d+)\.(\d+)", str(text or ""))
    return tuple(int(x) for x in match.groups()) if match else None


def is_newer(latest, current):
    a, b = parse_version(latest), parse_version(current)
    return bool(a and b and a > b)


def _safe_url(url):
    match = re.match(r"^https://([^/:]+)/", str(url or ""))
    return bool(match) and match.group(1).lower() in ALLOWED_HOSTS


def _digest(asset, body):
    value = str(asset.get("digest") or "")
    if value.lower().startswith("sha256:") and re.fullmatch(r"[0-9a-fA-F]{64}", value[7:]):
        return value[7:].lower()
    for found in re.finditer(r"([0-9a-fA-F]{64})\s+\*?(\S+)", str(body or "")):
        if found.group(2) == asset.get("name"):
            return found.group(1).lower()
    return ""


def pick_installer(release):
    """The Windows installer asset of a release, with its published SHA-256 (empty when none was published)."""
    for asset in release.get("assets") or []:
        name, url = str(asset.get("name") or ""), asset.get("browser_download_url")
        if INSTALLER_PATTERN.match(name) and _safe_url(url):
            return {"name": name, "url": url, "size": int(asset.get("size") or 0), "sha256": _digest(asset, release.get("body"))}
    return None


def _explain_failure(exc):
    code = getattr(exc, "code", None)
    if code == 404:
        return "No release has been published for Ryzage on GitHub yet, so there is nothing to update to."
    if code in (403, 429):
        return "GitHub is not answering requests from this connection right now ({}). Try again later, or use the release page.".format(code)
    if isinstance(code, int):
        return "GitHub answered with an error ({}). Try again later.".format(code)
    return "Could not reach GitHub ({}). Check your internet connection and try again.".format(
        getattr(exc, "reason", None) or exc.__class__.__name__)


def check(current_version, repo=REPO, opener=urllib.request.urlopen, timeout=12):
    """Ask GitHub for the latest release. Returns a dict; never raises."""
    request = urllib.request.Request(API_URL.format(repo), headers={"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"})
    try:
        with opener(request, timeout=timeout) as response:
            release = json.loads(response.read(2_000_000).decode("utf-8", "replace"))
    except Exception as exc:  # noqa: BLE001 - offline, rate-limited, no releases yet...
        # GitHub's /releases/latest endpoint returns 404 when the repository
        # exists but has no published releases. That is a successful check.
        if getattr(exc, "code", None) == 404:
            return {"ok": True, "newer": False, "version": str(current_version),
                    "page": PAGE_URL.format(repo), "installer": None,
                    "checked_at": time.time(), "no_release": True}
        return {"ok": False, "error": _explain_failure(exc)}
    if not isinstance(release, dict) or not parse_version(release.get("tag_name")):
        return {"ok": False, "error": "GitHub did not return a release this app can read."}
    version = ".".join(str(x) for x in parse_version(release["tag_name"]))
    page = release.get("html_url") if _safe_url(release.get("html_url")) else PAGE_URL.format(repo)
    return {"ok": True, "newer": is_newer(version, current_version), "version": version, "page": page,
            "installer": pick_installer(release), "checked_at": time.time()}


def download_installer(installer, progress=None, opener=urllib.request.urlopen, folder=None, timeout=30):
    """Download and verify the installer. Returns its path; raises UpdateError. The file is deleted if it does not match."""
    if not installer or not _safe_url(installer.get("url")):
        raise UpdateError("This release has no installer the app can download. Use the release page instead.")
    expected = installer.get("sha256") or ""
    if not re.fullmatch(r"[0-9a-f]{64}", expected):
        raise UpdateError("This release does not publish a checksum for its installer, so the app will not run it. "
                          "Use the release page and download it yourself.")
    folder = folder or tempfile.mkdtemp(prefix="ryzage-update-")
    target = os.path.join(folder, installer["name"])
    digest, total = hashlib.sha256(), 0
    request = urllib.request.Request(installer["url"], headers={"User-Agent": USER_AGENT})
    try:
        with opener(request, timeout=timeout) as response, open(target, "wb") as fh:
            for chunk in iter(lambda: response.read(256 * 1024), b""):
                total += len(chunk)
                if total > MAX_INSTALLER_BYTES:
                    raise UpdateError("The download is larger than expected, so it was stopped.")
                digest.update(chunk)
                fh.write(chunk)
                if progress:
                    progress(total, installer.get("size") or 0)
    except UpdateError:
        _remove(target)
        raise
    except Exception as exc:  # noqa: BLE001
        _remove(target)
        raise UpdateError("The download failed ({}).".format(getattr(exc, "reason", None) or exc.__class__.__name__))
    if digest.hexdigest() != expected:
        _remove(target)
        raise UpdateError("The downloaded installer does not match the checksum published for it, so it was deleted. "
                          "It was not run. Try again later or use the release page.")
    return target


def _remove(path):
    try:
        os.remove(path)
    except OSError:
        pass


def reminder_due(settings, now=None):
    """True when the user has not checked for 30 days (counted from the first start until the first check)."""
    now = time.time() if now is None else now
    if not settings.update_remind or now < settings.update_snooze_until:
        return False
    base = settings.last_update_check or settings.first_run_at
    return bool(base) and now - base >= REMIND_DAYS * 86400
