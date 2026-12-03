"""Discover drives and common user folders (Windows and Linux, standard library only)."""

import os
import string

from ryzage_gui.core import safefs

_PSEUDO_FS = {
    "proc", "sysfs", "devtmpfs", "devpts", "tmpfs", "cgroup", "cgroup2", "securityfs", "debugfs", "tracefs",
    "overlay", "squashfs", "autofs", "mqueue", "hugetlbfs", "pstore", "bpf", "configfs", "fusectl", "binfmt_misc",
    "ramfs", "efivarfs", "nsfs", "fuse.gvfsd-fuse", "fuse.portal", "fuse.snapfuse",
}
_WIN_KINDS = {2: "removable", 3: "fixed", 4: "network"}


def parse_proc_mounts(text):
    """Yield (device, mountpoint, fstype) from /proc/mounts text."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 3:
            device, mountpoint, fstype = parts[0], parts[1], parts[2]
            yield device, mountpoint.replace("\\040", " "), fstype


def _linux_drives(mounts_text):
    drives = []
    for device, mountpoint, fstype in parse_proc_mounts(mounts_text):
        if fstype in _PSEUDO_FS or device.startswith("/dev/loop"):
            continue
        if mountpoint == "/":
            drives.append({"path": "/", "label": "System drive (/)", "kind": "system"})
        elif mountpoint.startswith(("/media/", "/run/media/")):
            drives.append({"path": mountpoint, "label": os.path.basename(mountpoint) or mountpoint, "kind": "removable"})
        elif mountpoint.startswith("/mnt/"):
            drives.append({"path": mountpoint, "label": mountpoint, "kind": "fixed"})
    return drives


def _windows_drives():
    import ctypes
    kernel32 = ctypes.windll.kernel32
    mask = kernel32.GetLogicalDrives()
    drives = []
    for i, letter in enumerate(string.ascii_uppercase):
        if mask >> i & 1:
            root = "{}:\\".format(letter)
            kind = _WIN_KINDS.get(kernel32.GetDriveTypeW(root))
            if kind:
                label = "Local disk ({}:)".format(letter) if kind == "fixed" else "{} drive ({}:)".format(kind.capitalize(), letter)
                if letter == "C":
                    kind, label = "system", "System drive (C:)"
                drives.append({"path": root, "label": label, "kind": kind})
    return drives


def list_drives():
    """Mounted drives as [{"path", "label", "kind"}]; kind is system|fixed|removable|network."""
    try:
        if os.name == "nt":
            return _windows_drives()
        with open("/proc/mounts", encoding="utf-8", errors="replace") as fh:
            return _linux_drives(fh.read())
    except Exception:
        return []


def quick_folders():
    """Common places malware arrives from (only those that exist)."""
    home = os.path.expanduser("~")
    folders = []
    for name, note in (("Downloads", "Where browsers and chat apps save files"), ("Desktop", "Files saved or dropped on the desktop"),
                       ("Documents", "Office files and PDFs")):
        path = os.path.join(home, name)
        if os.path.isdir(path):
            folders.append({"path": path, "label": name, "kind": "folder", "note": note})
    return folders


def is_drive_root(path):
    path = os.path.abspath(path)
    return os.path.dirname(path) == path


def removable_drives():
    """Connected removable drives (USB sticks, SD cards) that are readable right now."""
    return [d for d in list_drives() if d["kind"] == "removable" and safefs.isdir(d["path"])]
