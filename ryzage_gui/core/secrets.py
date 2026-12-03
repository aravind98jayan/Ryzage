"""VirusTotal API key storage.

The key is kept in the operating system's credential store through the optional
`keyring` package (Windows Credential Manager, GNOME Keyring / KWallet on Linux),
never in settings.json. If no credential store is available the key is held for
the current session only, and the UI says so.
"""

import os

SERVICE = "Ryzage"
ACCOUNT = "virustotal_api_key"


def _keyring():
    try:
        import keyring
        return keyring
    except ImportError:
        return None


def keyring_available():
    kr = _keyring()
    if kr is None:
        return False
    try:
        backend = kr.get_keyring()
        return "fail" not in type(backend).__module__.lower() and "null" not in type(backend).__name__.lower()
    except Exception:
        return False


def load_key():
    """Stored key if any, else the VT_API_KEY environment variable, else ''."""
    kr = _keyring()
    if kr is not None:
        try:
            value = kr.get_password(SERVICE, ACCOUNT)
            if value:
                return value
        except Exception:
            pass
    return os.environ.get("VT_API_KEY", "").strip()


def save_key(key):
    """Returns (persisted: bool, message: str). The key is always applied to the
    current process so lookups work immediately."""
    key = (key or "").strip()
    apply_to_environment(key)
    kr = _keyring()
    if kr is None:
        return False, "Key applied for this session only (install 'keyring' to store it securely)."
    try:
        if key:
            kr.set_password(SERVICE, ACCOUNT, key)
            return True, "Key saved to the system credential store."
        try:
            kr.delete_password(SERVICE, ACCOUNT)
        except Exception:
            pass
        return True, "Key removed."
    except Exception as exc:
        return False, "Credential store unavailable ({}); key applied for this session only.".format(exc)


def apply_to_environment(key=None):
    key = load_key() if key is None else key
    if key:
        os.environ["VT_API_KEY"] = key
    else:
        os.environ.pop("VT_API_KEY", None)
