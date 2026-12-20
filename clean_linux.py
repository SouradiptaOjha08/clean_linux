#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
clean_linux — disk cleaner and junk hunter for Linux (Zorin / Ubuntu / Debian).

Linux counterpart of clean_mac. It scans the places where junk, leftovers and
unnecessary files pile up and gives a recommendation for each item:

  ✔ RECOMMENDED  safe to remove: regenerated automatically, or plain junk
  ? REVIEW       probably not needed, but it is your data / your call
  ■ KEEP         shown for information; removing it is possible but not advised

Safety:
  * hard-coded protected locations (keys, keyrings, agent data, .git, system
    folders, ...) can never be deleted
  * symlinks are never followed
  * personal files (downloads, large files, duplicates) go to the Trash
  * items of running apps are skipped unless you say otherwise
  * scan and dry-run never use sudo and never change your files (a dry run only appends to the log file)
  * every action is logged to ~/.local/state/clean_linux/clean_linux.log
  * dry-run mode, and an ignore list in ~/.clean_linux_ignore

Usage:
  clean_linux                          interactive dashboard
  clean_linux --scan                   full report, changes nothing
  clean_linux --clean recommended      remove every RECOMMENDED item (asks once)
  clean_linux --clean all              RECOMMENDED + REVIEW items (not large/duplicate/personal files,
                                       models or "Empty the Trash": pick those by number in the menu)
  clean_linux --area caches,logs ...   limit to some areas (see --list-areas)
  clean_linux --dry-run --clean recommended     simulate only

Docker / Colima (area 14) always shows how much space Colima's disks take; Docker and Kubernetes are queried only while
Colima runs. The sizes are information; in the interactive menu, key
c opens Colima so you can remove images, containers, volumes and Kubernetes pods yourself, one confirmed batch
(you type yes) at a time. It is never part of --clean, -y, Smart Clean or a non-interactive run.
"""

import argparse
import concurrent.futures
import configparser
import datetime as _dt
import filecmp
import fnmatch
import glob
import hashlib
import json
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
import sys
import time
import urllib.parse
import xml.etree.ElementTree as ET
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set, Tuple

VERSION = "1.0.0"

# =============================================================================
# Process helpers and scan purity
# =============================================================================

PHASE = "scan"          # "scan" (also dry-run) or "exec"; only Executor switches to "exec"
PROC_ROOT = "/proc"


class ScanPurityError(BaseException):
    """A state-changing command was about to run during a scan or dry-run.

    Derives from BaseException so that no scanner's `except Exception` can hide it.
    """


def _strip_env(argv: List[str]) -> List[str]:
    a = list(argv)
    if a and os.path.basename(a[0]) == "env":
        a = a[1:]
        while a and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", a[0]):
            a = a[1:]
    return a


def _scan_allowed(argv: List[str]) -> bool:
    a = _strip_env(argv)
    if not a:
        return False
    name, args = os.path.basename(a[0]), a[1:]
    opts = [x for x in args if x.startswith("-")]
    words = [x for x in args if not x.startswith("-")]
    if name in ("dpkg-query", "xdg-user-dir", "findmnt", "lsblk"):
        return True
    if name == "dpkg-deb":
        return len(args) >= 2 and args[0] == "-f" and not args[1].startswith("-")
    if name == "dpkg":
        return args == ["--print-architecture"]
    if name == "apt-get":
        if "-s" not in args and "--simulate" not in args:
            return False
        return not any(x.startswith(("-o", "-c", "--option", "--config-file", "--no-s")) for x in args)
    if name == "apt":
        return words[:1] == ["list"] and not any(x.startswith(("-o", "-c")) for x in opts)
    if name == "apt-mark":
        return args in (["showmanual"], ["showauto"])
    if name == "flatpak":
        if args == ["--version"]:
            return True
        if args[:1] == ["pin"]:
            return all(x in ("--user", "--system") for x in args[1:])
        return args == ["--help"] or args[:1] and args[0] in ("list", "ps", "info", "remotes")
    if name == "journalctl":
        return "--disk-usage" in args and all(x in ("--disk-usage", "--user") for x in args)
    if name == "systemctl":
        if any(x.startswith(("-H", "--host", "-M", "--machine", "--root")) for x in opts):
            return False
        if not words:
            return False
        sub = words[0]
        if sub in ("is-active", "is-enabled", "show", "list-timers"):
            return True
        return sub == "list-units" and "--failed" in args
    if name == "uname":
        return args == ["-r"]
    if name in CONTAINER_TOOLS:      # read-only queries, and only while Colima is running
        socks = colima_running()
        if name == "docker":
            if not (args[:1] == ["--host"] and args[2:4] == ["system", "df"]
                    and args[1] in ["unix://" + s for s in socks.values()]):
                return False
            # read-only listings only (the Docker / Colima drill-in): totals, or the verbose JSON listing
            return (all(x in ("--format", "{{.Type}}|{{.Size}}|{{.Reclaimable}}") for x in args[4:])
                    or args[4:] == ["-v", "--format", "{{json .}}"])
        if name == "kubectl":
            if socks and args == ["config", "current-context"]:
                return True
            if (socks and len(args) == 8 and args[0] == "--context" and LOCAL_KUBE_CTX_RE.match(args[1])
                    and args[2:] == ["get", "pods", "-A", "-o", "json", "--request-timeout=8s"]):
                return True
            return (args[:1] == ["--context"] and len(args) > 3 and args[1] in [_colima_context(p) for p in socks]
                    and args[2] == "get" and args[3] in ("nodes", "pods", "persistentvolumes")
                    and all(x in ("-A", "--no-headers", "--request-timeout=10s") for x in args[4:]))
        return False                 # colima, limactl, kind are never run
    if name == "brew":
        return args[:2] == ["cleanup", "-n"] or args == ["autoremove", "-n"]
    if name == "snap":
        return args[:1] == ["list"]
    if name == "nautilus":
        return len(args) == 2 and args[0] == "--select"
    if name == "xdg-open":
        return len(args) == 1 and not args[0].startswith("-")
    if name == "gnome-session-properties":
        return not args
    if name == "dconf":              # key names under one schema path of an uninstalled app; values are never read
        return len(args) == 2 and args[0] == "list" and re.match(r"^/org/(gnome/)?[a-z0-9_-]+/$", args[1]) is not None
    return False   # includes git, sudo, pkexec, rm, gio, ...


CONTAINER_TOOLS = ("colima", "docker", "kubectl", "kind", "limactl")
LOCAL_KUBE_CTX_RE = re.compile(r"^(kind-[A-Za-z0-9][\w.-]*|colima(-[\w.-]+)?)$")   # local clusters only


def _colima_context(profile: str) -> str:
    return "colima" if profile == "default" else "colima-" + profile


def colima_dirs() -> List[str]:
    return [os.path.join(HOME, ".colima"), os.path.join(XDG_CONFIG, "colima")]


def colima_running() -> Dict[str, str]:
    """{profile: docker socket} of running Colima VMs, read from /proc only (nothing is executed)."""
    found: Dict[str, str] = {}
    for pid in listdir(PROC_ROOT):
        if not pid.isdigit():
            continue
        try:
            d = os.path.join(PROC_ROOT, pid)
            if os.stat(d).st_uid != UID:
                continue
            with open(os.path.join(d, "cmdline"), "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
        except OSError:
            continue
        if not argv:
            continue
        exe, inst = os.path.basename(argv[0]), ""
        if exe == "limactl" and "hostagent" in argv:
            inst = argv[-1]
        elif exe.startswith("qemu-system"):
            inst = next((b[len("lima-"):] for a, b in zip(argv, argv[1:]) if a == "-name" and
                         b.startswith("lima-")), "")
        m = re.match(r"^colima(?:-([\w.-]+))?(?:,.*)?$", inst)
        if m:
            profile = m.group(1) or "default"
            root = next((r for r in colima_dirs() if isdir(r)), colima_dirs()[0])
            found[profile] = os.path.join(root, profile, "docker.sock")
    return found


def container_roots() -> List[str]:
    """Container / Kubernetes data: reported for information at most, never removed by any area."""
    j = os.path.join
    return [j(HOME, ".kube"), j(HOME, ".kind"), j(HOME, ".minikube"), j(HOME, ".lima"), j(XDG_DATA, "lima"),
            j(XDG_CACHE, "lima"), j(XDG_CACHE, "colima"), "/var/lib/docker", "/var/lib/containerd",
            "/opt/containerd"] + colima_dirs()


def _check_cmd(argv: List[str]):
    """Raise ScanPurityError unless argv is allowed in the current phase."""
    if PHASE == "exec":
        return
    if not _scan_allowed(list(argv)):
        raise ScanPurityError("command not allowed during scan/dry-run: %s" % " ".join(argv))


def run(cmd: List[str], timeout: int = 60, env: Optional[Dict[str, str]] = None) -> Tuple[int, str, str]:
    """Run a command and capture output. Only raises ScanPurityError."""
    _check_cmd(cmd)
    try:
        full_env = None
        if env:
            full_env = dict(os.environ)
            full_env.update(env)
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           errors="replace", env=full_env, stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "command not found: %s" % cmd[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except Exception as e:  # pragma: no cover - defensive
        return 1, "", str(e)


def _run_tty(cmd: List[str], interactive: bool) -> int:
    """Run an ACT_CMD / sudo command. With interactive=True the terminal is inherited."""
    _check_cmd(cmd)
    try:
        if interactive:
            return subprocess.run(cmd).returncode
        return subprocess.run(cmd, stdin=subprocess.DEVNULL).returncode
    except FileNotFoundError:
        return 127
    except OSError:
        return 126


def _spawn_gui(cmd: List[str]) -> bool:
    """Start a GUI program detached (file manager, editor, startup-apps settings)."""
    _check_cmd(cmd)
    try:
        subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, start_new_session=True)
        return True
    except OSError:
        return False


def _resolve_user() -> Tuple[str, int, str]:
    pw = pwd.getpwuid(os.getuid())
    return pw.pw_dir, pw.pw_uid, pw.pw_name


_REAL_HOME, UID, USER = _resolve_user()
NOW = time.time()
DAY = 86400.0

# =============================================================================
# Output formatting
# =============================================================================

USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")
RESET, BOLD, DIM = "\033[0m", "\033[1m", "\033[2m"
RED, GREEN, YELLOW, BLUE, MAGENTA, CYAN = ("\033[31m", "\033[32m", "\033[33m",
                                           "\033[34m", "\033[35m", "\033[36m")


def c(text, *codes) -> str:
    if not USE_COLOR or not codes:
        return str(text)
    return "".join(codes) + str(text) + RESET


def human(n: float) -> str:
    """GNOME Files-style (base-1000) sizes."""
    if not n or n <= 0:
        return "0 B"
    units = ["B", "KB", "MB", "GB", "TB"]
    f = float(n)
    i = 0
    while f >= 1000 and i < len(units) - 1:
        f /= 1000.0
        i += 1
    return ("%.0f %s" if i < 2 else "%.1f %s") % (f, units[i])


def safe_name(text: str) -> str:
    """Names are printed as one harmless piece of text: a newline or other control character in a file name is
    shown escaped (\\n), so a name cannot fake a line of a plan."""
    return "".join(ch if ch.isprintable() else ch.encode("unicode_escape").decode() for ch in text)


def short(p: str) -> str:
    """The path as shown to the user (~ for the home folder; control characters escaped)."""
    if p == HOME:
        return "~"
    if p.startswith(HOME + "/"):
        return safe_name("~" + p[len(HOME):])
    return safe_name(p)


def trunc(s: str, n: int) -> str:
    return s if len(s) <= n else s[: max(1, n - 1)] + "…"


def term_width() -> int:
    try:
        return max(70, min(140, shutil.get_terminal_size((100, 30)).columns))
    except Exception:
        return 100


def parse_size(s: str) -> int:
    """Parse '1.2GB', '532 MB', '12kB' into bytes."""
    m = re.search(r"([\d.]+)\s*([KMGTP]?i?B)", s or "", re.I)
    if not m:
        return 0
    try:
        val = float(m.group(1))
    except ValueError:
        return 0
    unit = m.group(2).upper().replace("I", "")
    mult = {"B": 1, "KB": 1e3, "MB": 1e6, "GB": 1e9, "TB": 1e12, "PB": 1e15}.get(unit, 1)
    return int(val * mult)


def parse_version(v) -> Tuple[int, ...]:
    if not v:
        return ()
    return tuple(int(n) for n in re.findall(r"\d+", str(v))[:6])

# =============================================================================
# Filesystem helpers
# =============================================================================

_DU: Dict[str, int] = {}
_DUF: Dict[str, int] = {}

def du(path: str) -> int:
    """Real disk usage in bytes (allocated blocks), never follows symlinks."""
    if path in _DU:
        return _DU[path]
    try:
        st = os.lstat(path)
    except OSError:
        _DU[path] = 0
        return 0
    total = st.st_blocks * 512
    if stat.S_ISDIR(st.st_mode):
        seen: Set[Tuple[int, int]] = set()
        stack = [path]
        while stack:
            d = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        try:
                            s = e.stat(follow_symlinks=False)
                        except OSError:
                            continue
                        if stat.S_ISDIR(s.st_mode):
                            total += s.st_blocks * 512
                            stack.append(e.path)
                        else:
                            if s.st_nlink > 1:
                                k = (s.st_dev, s.st_ino)
                                if k in seen:
                                    continue
                                seen.add(k)
                            total += s.st_blocks * 512
            except OSError:
                continue
    _DU[path] = total
    return total


def du_clear():
    _DU.clear()
    _DUF.clear()


def du_freeable(path: str) -> int:
    """Like du, but a multiply-linked file counts only if all its links are inside path."""
    if path in _DUF:
        return _DUF[path]
    total = 0
    linked: Dict[Tuple[int, int], List[int]] = {}
    stack = [path]
    while stack:
        p = stack.pop()
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            total += st.st_blocks * 512
            try:
                with os.scandir(p) as it:
                    stack.extend(e.path for e in it)
            except OSError:
                pass
        elif st.st_nlink > 1:
            rec = linked.setdefault((st.st_dev, st.st_ino), [0, st.st_nlink, st.st_blocks * 512])
            rec[0] += 1
        else:
            total += st.st_blocks * 512
    total += sum(blocks for seen, links, blocks in linked.values() if seen >= links)
    _DUF[path] = total
    return total


def apparent_size(path: str) -> int:
    """Sum of file lengths (st_size); larger than du() for sparse files."""
    total = 0
    seen: Set[Tuple[int, int]] = set()
    stack = [path]
    while stack:
        p = stack.pop()
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISDIR(st.st_mode):
            try:
                with os.scandir(p) as it:
                    stack.extend(e.path for e in it)
            except OSError:
                pass
        elif stat.S_ISREG(st.st_mode) and (st.st_dev, st.st_ino) not in seen:
            seen.add((st.st_dev, st.st_ino))
            total += st.st_size
    return total


def isdir(p: str) -> bool:
    return os.path.isdir(p) and not os.path.islink(p)


def listdir(d: str) -> List[str]:
    try:
        return sorted(os.listdir(d))
    except OSError:
        return []


def mtime(p: str) -> float:
    try:
        return os.lstat(p).st_mtime
    except OSError:
        return NOW


def newest_mtime(p: str, depth: int = 1, limit: int = 400) -> float:
    """Most recent modification time of p and its descendants (bounded)."""
    best = mtime(p)
    if depth <= 0 or not isdir(p):
        return best
    count = 0
    stack = [(p, 0)]
    while stack:
        d, lvl = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    count += 1
                    if count > limit:
                        return best
                    try:
                        s = e.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    if s.st_mtime > best:
                        best = s.st_mtime
                    if stat.S_ISDIR(s.st_mode) and lvl + 1 < depth:
                        stack.append((e.path, lvl + 1))
        except OSError:
            continue
    return best


def age_days(p: str) -> float:
    return max(0.0, (NOW - mtime(p)) / DAY)


def children(d: str, min_age_days: float = 0.0, exclude=(), depth_for_age: int = 1) -> List[str]:
    """Direct children of d (optionally only those untouched for min_age_days)."""
    out = []
    for n in listdir(d):
        if n in exclude:
            continue
        p = os.path.join(d, n)
        if min_age_days > 0 and newest_mtime(p, depth=depth_for_age) > NOW - min_age_days * DAY:
            continue
        out.append(p)
    return out


def read_json(path: str):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.load(fh)
    except Exception:
        return None


def disk_free() -> Tuple[int, int]:
    try:
        st = os.statvfs(HOME)
        return st.f_frsize * st.f_bavail, st.f_frsize * st.f_blocks
    except OSError:
        return 0, 0


def under(p: str, root: str) -> bool:
    root = root.rstrip("/")
    if not root:
        return p != "/"
    return p.startswith(root + "/")


def _n(p: str) -> str:
    return os.path.normpath(p)


def alnum(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", (s or "").lower())


def read_desktop_file(path: str) -> Dict[str, str]:
    """[Desktop Entry] keys of a .desktop file ({} when unreadable)."""
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",),
                                       comment_prefixes=("#",))
        cp.optionxform = str
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            cp.read_string(fh.read())
        sec = cp["Desktop Entry"]
        keys = ("Name", "Exec", "TryExec", "Hidden", "NoDisplay", "StartupWMClass", "X-Flatpak", "Categories")
        return {k: sec[k] for k in keys if k in sec}
    except Exception:
        return {}

# =============================================================================
# Paths (all HOME-derived; rebuilt by configure_paths so tests can use a fake home)
# =============================================================================

_USER_DIR_DEFAULTS = {"DESKTOP": "Desktop", "DOCUMENTS": "Documents", "DOWNLOADS": "Downloads",
                      "MUSIC": "Music", "PICTURES": "Pictures", "PUBLIC": "Public",
                      "TEMPLATES": "Templates", "VIDEOS": "Videos"}
_USER_DIR_KEYS = {"XDG_DESKTOP_DIR": "DESKTOP", "XDG_DOCUMENTS_DIR": "DOCUMENTS",
                  "XDG_DOWNLOAD_DIR": "DOWNLOADS", "XDG_MUSIC_DIR": "MUSIC", "XDG_PICTURES_DIR": "PICTURES",
                  "XDG_PUBLICSHARE_DIR": "PUBLIC", "XDG_TEMPLATES_DIR": "TEMPLATES", "XDG_VIDEOS_DIR": "VIDEOS"}


def _read_user_dirs(home: str, config: str) -> Dict[str, str]:
    dirs = {k: os.path.join(home, v) for k, v in _USER_DIR_DEFAULTS.items()}
    try:
        with open(os.path.join(config, "user-dirs.dirs"), "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = re.match(r'^\s*(XDG_\w+_DIR)\s*=\s*"(.*)"\s*$', line)
                if not m or m.group(1) not in _USER_DIR_KEYS:
                    continue
                v = os.path.normpath(m.group(2).replace("$HOME", home))
                if os.path.isabs(v) and v != home:   # "$HOME/" disables a dir: keep the default name
                    dirs[_USER_DIR_KEYS[m.group(1)]] = v
    except OSError:
        pass
    return dirs


def configure_paths(home: str, xdg_env=os.environ):
    global HOME, XDG_CONFIG, XDG_DATA, XDG_STATE, XDG_CACHE, VAR_APP, TRASH_HOME
    global LOG_DIR, LOG_FILE, IGNORE_FILE, USER_DIRS, CTX_KERNEL
    j = os.path.join
    HOME = os.path.realpath(home)
    cfg = xdg_env.get("XDG_CONFIG_HOME") or ""
    XDG_CONFIG = os.path.normpath(cfg) if os.path.isabs(cfg) else j(HOME, ".config")
    XDG_DATA = j(HOME, ".local", "share")
    XDG_STATE = j(HOME, ".local", "state")
    XDG_CACHE = j(HOME, ".cache")
    VAR_APP = j(HOME, ".var", "app")
    TRASH_HOME = j(XDG_DATA, "Trash")
    state = xdg_env.get("XDG_STATE_HOME") or ""
    LOG_DIR = j(os.path.normpath(state) if os.path.isabs(state) else XDG_STATE, "clean_linux")
    LOG_FILE = j(LOG_DIR, "clean_linux.log")
    IGNORE_FILE = j(HOME, ".clean_linux_ignore")
    USER_DIRS = _read_user_dirs(HOME, XDG_CONFIG)
    CTX_KERNEL = None
    du_clear()
    reset_probe_caches()
    build_guard(HOME)


# =============================================================================
# Safety guard — nothing is ever deleted without passing is_safe()
# =============================================================================

PROTECTED_EXACT: Set[str] = set()
PROTECTED_TREES: List[str] = []
ALLOWED_TREES: List[str] = []
CARVE_OUTS: list = []
APP_ROOT_PARENTS: Set[str] = set()
MOUNT_POINTS: List[str] = []
CTX_KERNEL: Optional[Tuple[str, Set[str]]] = None   # (running, installed image versions)

VIRTUAL_FS = {"proc", "sysfs", "tmpfs", "devtmpfs", "devpts", "cgroup2", "securityfs", "pstore", "efivarfs",
              "bpf", "tracefs", "debugfs", "configfs", "fusectl", "mqueue", "hugetlbfs", "autofs",
              "squashfs", "overlay", "nsfs", "fuse.portal", "fuse.gvfsd-fuse", "binfmt_misc", "ramfs"}

_PROC_LINKS: Optional[Set[str]] = None
_FP_COMMITS: Optional[Tuple[Optional[Set[str]]]] = None


def reset_probe_caches():
    global _PROC_LINKS, _FP_COMMITS
    _PROC_LINKS = None
    _FP_COMMITS = None


def read_mounts(path: str = "/proc/self/mounts") -> List[Tuple[str, str]]:
    """[(mount point, fstype)] with octal escapes decoded."""
    res = []
    try:
        with open(path, "r", encoding="utf-8", errors="surrogateescape") as fh:
            for line in fh:
                parts = line.split()
                if len(parts) >= 3:
                    mp = re.sub(r"\\([0-7]{3})", lambda m: chr(int(m.group(1), 8)), parts[1])
                    res.append((mp, parts[2]))
    except OSError:
        pass
    return res


def proc_links() -> Set[str]:
    """Resolved exe and cwd paths of our processes (cached per scan)."""
    global _PROC_LINKS
    if _PROC_LINKS is None:
        links: Set[str] = set()
        try:
            pids = [n for n in os.listdir(PROC_ROOT) if n.isdigit()]
        except OSError:
            pids = []
        for pid in pids:
            for name in ("exe", "cwd"):
                try:
                    t = os.readlink(os.path.join(PROC_ROOT, pid, name))
                except OSError:
                    continue
                links.add(_n(t.replace(" (deleted)", "")))
        _PROC_LINKS = links
    return _PROC_LINKS


def _own_sandbox_running() -> bool:
    for pid in listdir(PROC_ROOT):
        if not pid.isdigit():
            continue
        d = os.path.join(PROC_ROOT, pid)
        try:
            with open(os.path.join(d, "comm"), "r", errors="replace") as fh:
                if fh.read().strip() == "bwrap" and os.stat(d).st_uid == UID:
                    return True
        except OSError:
            continue
    return False


def flatpak_ps_commits() -> Optional[Set[str]]:
    """Commits in use by running flatpak apps; None when it cannot be determined."""
    global _FP_COMMITS
    if _FP_COMMITS is None:
        rc, out, _ = run(["flatpak", "ps", "--columns=commit:f,runtime-commit:f"], 30)
        commits = set(re.findall(r"[0-9a-f]{12,64}", out)) if rc == 0 else None
        if commits is not None and not commits and _own_sandbox_running():
            commits = None      # sandboxes run but flatpak names none: treat as unknown
        _FP_COMMITS = (commits,)
    return _FP_COMMITS[0]


CLAUDE_VER_RE = re.compile(r"^\d+(\.\d+)+$")


def _claude_code_removable(path: str) -> bool:
    name = os.path.basename(path)
    if not CLAUDE_VER_RE.match(name) or not isdir(path):
        return False
    parent = os.path.dirname(path)
    vers = [v for v in listdir(parent) if CLAUDE_VER_RE.match(v) and isdir(os.path.join(parent, v))]
    if not vers or parse_version(name) >= max(parse_version(v) for v in vers):
        return False
    real = os.path.realpath(path)
    return not any(t == real or under(t, real) for t in proc_links())


ENGINE_VER_RE = re.compile(r"-(\d+(?:\.\d+)+)$")


def lms_pinned(root: str) -> Optional[Dict[str, str]]:
    """Pinned engine versions from LM Studio's preferences; None when unreadable."""
    data = read_json(os.path.join(root, ".internal", "backend-preferences-v2.json"))
    if not isinstance(data, dict) or not isinstance(data.get("versions"), dict):
        return None
    return {str(k): str(v) for k, v in data["versions"].items()}


def _lms_backend_removable(path: str) -> bool:
    name = os.path.basename(path)
    m = ENGINE_VER_RE.search(name)
    if not m or not isdir(path):
        return False
    parent = os.path.dirname(path)                  # <LMS>/extensions/backends
    pinned = lms_pinned(os.path.dirname(os.path.dirname(parent)))
    if pinned is None:
        return False
    family, ver = name[:m.start()], m.group(1)
    if pinned.get(family) == ver:
        return False
    sibs = []
    for n in listdir(parent):
        sm = ENGINE_VER_RE.search(n)
        if sm and n[:sm.start()] == family and isdir(os.path.join(parent, n)):
            sibs.append(parse_version(sm.group(1)))
    return parse_version(ver) < max(sibs)


def _flatpak_removed_unused(path: str) -> bool:
    m = re.search(r"-([0-9a-f]{8,64})$", os.path.basename(path))
    if not m:
        return False
    commits = flatpak_ps_commits()
    if commits is None:
        return False
    suffix = m.group(1)
    return not any(c_.startswith(suffix) or suffix.startswith(c_) for c_ in commits)


def _modules_dir_removable(ver: str) -> bool:
    if CTX_KERNEL is None:
        return False
    running, installed = CTX_KERNEL
    if not re.fullmatch(r"\d+\.\d+\.\d+-\d+-[a-z0-9]+", ver):     # not 'kernel', 'updates', ...
        return False
    return bool(running) and ver != running and ver not in installed


def _regular_file(p: str) -> bool:
    try:
        return stat.S_ISREG(os.lstat(p).st_mode)
    except OSError:
        return False


def _broken_link(p: str) -> bool:
    """True only for a symlink whose target certainly does not exist (not merely unreadable)."""
    if not os.path.islink(p):
        return False
    try:
        os.stat(p)
    except (FileNotFoundError, NotADirectoryError):
        return True
    except OSError:
        return False
    return False


def lms_roots() -> List[str]:
    return [os.path.join(VAR_APP, "ai.lmstudio.lm-studio", ".lmstudio"), os.path.join(HOME, ".lmstudio")]


def build_guard(home: str):
    global PROTECTED_EXACT, PROTECTED_TREES, ALLOWED_TREES, CARVE_OUTS, APP_ROOT_PARENTS, MOUNT_POINTS
    j = os.path.join
    H = home
    mounts = read_mounts()
    MOUNT_POINTS = [_n(m) for m, _ in mounts]

    exact = {"/", "/home", "/root", "/tmp", "/var", "/var/tmp", "/var/log", "/var/crash", "/var/cache",
             "/var/cache/apt", "/var/cache/apt/archives", "/var/lib", "/var/lib/flatpak",
             "/var/lib/flatpak/.removed", "/var/lib/systemd/coredump", "/var/lib/snapd/cache",
             "/usr/lib/modules", "/usr/local/bin", "/media", "/media/" + USER, "/run/media/" + USER, "/mnt",
             "/swapfile", H, TRASH_HOME, LOG_DIR}
    exact.update(MOUNT_POINTS)
    exact.update(USER_DIRS.values())
    exact.update(j(H, v) for v in _USER_DIR_DEFAULTS.values())
    for rel in (".config", ".local", ".local/share", ".local/state", ".local/bin", ".cache", ".var", ".var/app",
                ".local/share/Trash", ".local/share/Trash/files", ".local/share/Trash/info",
                ".local/share/Trash/expunged", ".local/share/applications", ".local/share/flatpak",
                ".config/autostart", ".config/systemd", ".config/systemd/user", ".nvm", ".npm", ".m2", ".gradle",
                ".local/share/JetBrains", ".config/JetBrains", ".local/state/clean_linux"):
        exact.add(j(H, rel))
        if rel.startswith(".config"):
            exact.add(_n(XDG_CONFIG + rel[len(".config"):]))
    PROTECTED_EXACT = {_n(x) for x in exact}

    home_trees = [
        # credential stores and personal databases
        ".ssh", ".gnupg", ".pki", ".password-store", ".local/share/keyrings", ".local/share/kwalletd",
        ".aws", ".azure", ".kube", ".docker", ".config/gcloud", ".config/gh", ".config/github-copilot",
        ".config/docker-secrets-engine", ".config/goa-1.0", ".config/remmina", ".local/share/remmina",
        ".config/evolution", ".local/share/evolution", ".thunderbird", ".local/share/shotwell",
        ".local/share/gnome-photos", "app-backups",       # app-backups: what the uninstaller saved for you
        # agent data
        ".claude", ".config/Claude", ".codex", ".copilot", ".gemini", ".junie", ".cline", ".cagent",
        ".config/cagent", ".config/Codex", ".config/opencode", ".local/share/opencode",
        ".var/app/ai.opencode.opencode/data", ".var/app/ai.opencode.opencode/config",
        # LM Studio (conversations, credentials, projects ...), with carve-outs below
        ".lmstudio", ".var/app/ai.lmstudio.lm-studio/.lmstudio",
    ]
    trees = []
    for rel in home_trees:
        trees.append(j(H, rel))
        if rel.startswith(".config/"):
            trees.append(XDG_CONFIG + rel[len(".config"):])
    trees += ["/tmp/claude-%d" % UID, "/tmp/.X11-unix", "/tmp/.ICE-unix", "/tmp/.XIM-unix", "/tmp/.font-unix",
              "/run/user/%d" % UID]
    if os.path.isabs(os.environ.get("XDG_RUNTIME_DIR", "")):
        trees.append(os.environ["XDG_RUNTIME_DIR"])
    trees += ["/etc", "/usr", "/boot", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32", "/opt", "/root",
              "/proc", "/sys", "/dev", "/run", "/snap", "/srv", "/var/lib", "/var/cache", "/var/spool",
              "/var/mail", "/var/backups", "/var/opt", "/timeshift", "/lost+found", "/cdrom", "/boot/efi"]
    trees += [j("/home", n) for n in listdir("/home") if j("/home", n) != H]
    trees += container_roots()
    out, seen = [], set()
    for t in trees:
        for v in (_n(t), _n(os.path.realpath(t))):
            if v not in seen and v != "/":
                seen.add(v)
                out.append(v)
    PROTECTED_TREES = out

    allowed = [H, "/tmp", "/var/tmp", "/var/log", "/var/crash", "/var/lib/flatpak/.removed",
               "/var/lib/systemd/coredump", "/var/lib/snapd/cache", "/usr/lib/modules", "/usr/local/bin"]
    for m, fstype in mounts:
        if fstype not in VIRTUAL_FS and m != "/":
            allowed += [j(m, ".Trash-%d" % UID), j(m, ".Trash", str(UID))]
    ALLOWED_TREES = [_n(x) for x in allowed]

    carve = []

    def add(base, depth, pred=None, why=""):
        carve.append((_n(base), depth, pred, why))

    claude = j(H, ".config", "Claude")
    for sub in ("Cache", "Code Cache", "GPUCache", "DawnGraphiteCache", "DawnWebGPUCache", "GPUPersistentCache",
                "Crashpad/completed", "Crashpad/pending"):
        add(j(claude, sub), 1)
    add(j(claude, "claude-code"), 1, _claude_code_removable,
        "bundled Claude Code that is the newest, in use, or not a version folder")
    for lms in lms_roots():
        add(j(lms, "models"), 2)
        add(j(lms, "extensions", "backends"), 1, _lms_backend_removable,
            "LM Studio engine that is the newest, pinned, or cannot be checked")
    for base in ("/var/lib/flatpak/.removed", j(XDG_DATA, "flatpak", ".removed")):
        add(base, 1, _flatpak_removed_unused, "Flatpak deployment that may still be in use")
    add("/var/lib/systemd/coredump", 1, _regular_file, "not a regular file")
    add("/var/lib/snapd/cache", 1, _regular_file, "not a regular file")
    add("/usr/lib/modules", 1, lambda p: _modules_dir_removable(os.path.basename(p)),
        "modules of an installed or running kernel (or kernel state unknown)")
    add("/usr/local/bin", 1, _broken_link, "not a broken link")
    CARVE_OUTS = carve

    APP_ROOT_PARENTS = {_n(H), _n(XDG_CONFIG), _n(XDG_DATA), _n(VAR_APP)}


CRED_RE = re.compile(
    r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$"
    r"|\.(pem|key|p12|pfx|jks|keystore|kdbx|gpg|asc|ovpn|keyring)$"
    r"|(^|[._-])(tokens?|secrets?|credentials?|passwords?|passwd|private|apikey|api[_-]key)([._-]|$)"
    r"|_key(\.|$)"
    r"|^\.?git-credentials$|^\.netrc$|^\.pgpass$|^\.npmrc$|^\.pypirc$|^\.env(\..+)?$|^auth\.json$|wallet"
    r"|^\.claude\.json(\.backup)?$"
    r"|(rootkey|access_?keys?)[^/]*\.csv$"            # AWS key downloads (rootkey.csv, *_accessKeys.csv)
    r"|^(Login Data.*|Cookies(-journal)?|Extension Cookies.*|Safe Browsing Cookies.*|Web Data.*"
    r"|Account Web Data.*|Local State|Secure Preferences|logins(-backup)?\.json|key[34]\.db|cert9\.db"
    r"|cookies\.sqlite.*|signons\.sqlite|formhistory\.sqlite)$", re.I)
# subset used when looking inside a folder that is about to be permanently deleted
CRED_STRONG_RE = re.compile(
    r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$|\.(kdbx|keyring|p12|pfx|jks)$"
    r"|^\.?git-credentials$|^\.netrc$|^\.pgpass$|^auth\.json$|^secure_credentials\.json$|^git-token\.txt$"
    r"|_key\.txt$|^wallet\.dat$|(rootkey|access_?keys?)[^/]*\.csv$|^\.?kube_?config[^/]*$"
    r"|^(Login Data.*|Cookies(-journal)?|Extension Cookies.*|Safe Browsing Cookies.*|Web Data.*"
    r"|Account Web Data.*|Local State|Secure Preferences|logins(-backup)?\.json|key[34]\.db|cert9\.db"
    r"|cookies\.sqlite.*|signons\.sqlite|formhistory\.sqlite)$", re.I)
CRED_DIR_NAMES = {".ssh", ".gnupg", ".pki", ".password-store", "keyrings", "credentials", ".aws", ".kube"}
VCS_DIRS = {".git", ".svn", ".hg"}


def _in_tree(q: str) -> str:
    for t in PROTECTED_TREES:
        if q == t or under(q, t):
            return t
    return ""


def in_protected_tree(p: str) -> bool:
    return bool(_in_tree(_n(p)))


def _carve_match(q: str):
    for base, depth, pred, why in CARVE_OUTS:
        if under(q, base) and len(q[len(base) + 1:].split("/")) == depth:
            return pred, why
    return None


def is_safe(path: str, action: str = "delete") -> Tuple[bool, str]:
    if not path or not os.path.isabs(path):
        return False, "not an absolute path"
    p = _n(path)
    if p.startswith("//"):
        p = "/" + p.lstrip("/")
    try:
        rp = _n(os.path.join(os.path.realpath(os.path.dirname(p)), os.path.basename(p)))
    except Exception:
        return False, "cannot resolve path"
    both = [p] if p == rp else [p, rp]
    for q in both:
        if q in PROTECTED_EXACT:
            return False, "protected location"
        if q in MOUNT_POINTS:
            return False, "a mounted filesystem"
    for q in both:
        parts = [x.lower() for x in q.split("/")]
        if VCS_DIRS & set(parts):
            return False, "inside a version-control folder"
        if CRED_DIR_NAMES & set(parts):
            return False, "inside a credential folder"
        if CRED_RE.search(os.path.basename(q)):
            return False, "looks like a credential or login file"
    for q in both:
        m = _carve_match(q)
        if m:
            pred, why = m
            if pred is not None and not pred(q):
                return False, why
            continue
        t = _in_tree(q)
        if t:
            return False, "inside protected area %s" % short(t)
    for q in both:
        # extra conservative: never remove a folder that contains a protected area or a mount point
        if isdir(q):
            if any(under(t, q) and os.path.lexists(t) for t in PROTECTED_TREES):
                return False, "contains a protected area"
            if any(m == q or under(m, q) for m in MOUNT_POINTS):
                return False, "contains a mounted filesystem"
        if not any(under(q, t) for t in ALLOWED_TREES):
            return False, "outside the areas clean_linux may touch"
        if os.path.dirname(q) == HOME and os.path.basename(q).startswith(".") and not isdir(q):
            return False, "dotfile/config file in your home folder"
        if os.path.dirname(q) in APP_ROOT_PARENTS and action not in ("trash", ACT_APPDEL) \
                and (isdir(q) or not os.path.lexists(q)):
            return False, "top-level app folder (only moving to Trash is allowed)"
    if action != "trash":
        for q in both:
            for lms in lms_roots():
                models = os.path.join(lms, "models")
                if q == models or under(q, models):
                    return False, "LM Studio model (only moving to Trash is allowed)"
    return True, ""


CRED_WALK_BUDGET = 300000


def contains_credentials(path: str, budget: int = 0) -> str:
    """Reason why a folder must not be permanently deleted, or '' when none was found."""
    if not isdir(path):
        return ""
    left = budget or CRED_WALK_BUDGET
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    left -= 1
                    if left < 0:
                        return "too many files to check for credentials"
                    if CRED_STRONG_RE.search(e.name) or e.name in (".ssh", ".gnupg", ".password-store", ".kube", ".aws"):
                        return "contains credential/browser-login files; move it to the Trash instead"
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
        except FileNotFoundError:
            continue
        except OSError:
            return "could not be fully checked for credentials (unreadable folder)"
    return ""


# =============================================================================
# Ignore list & log
# =============================================================================

def load_ignore() -> List[str]:
    pats = []
    try:
        with open(IGNORE_FILE, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                s = line.strip()
                if s and not s.startswith("#"):
                    pats.append(s)
    except OSError:
        pass
    return pats


_GIT_CACHE: Dict[str, Optional[Tuple[Set[str], Set[str]]]] = {}


def _git_index_paths(index_file: str) -> Optional[Tuple[Set[str], Set[str]]]:
    """(tracked files, tracked directories) read straight from a git index (no git command); None = unreadable."""
    try:
        with open(index_file, "rb") as fh:
            data = fh.read(400_000_000)
        if data[:4] != b"DIRC":
            return None
        ver, count = int.from_bytes(data[4:8], "big"), int.from_bytes(data[8:12], "big")
        if ver not in (2, 3, 4):
            return None
        files: Set[str] = set()
        dirs: Set[str] = set()
        pos, prev = 12, b""
        for _ in range(count):
            start = pos
            mode = int.from_bytes(data[pos + 24:pos + 28], "big")
            pos += 60
            flags = int.from_bytes(data[pos:pos + 2], "big")
            pos += 2
            if ver >= 3 and flags & 0x4000:
                pos += 2
            if ver == 4:
                c_ = data[pos]
                pos += 1
                strip = c_ & 127
                while c_ & 128:
                    c_ = data[pos]
                    pos += 1
                    strip = ((strip + 1) << 7) + (c_ & 127)
                nul = data.index(b"\0", pos)
                name = prev[:len(prev) - strip] + data[pos:nul]
                pos = nul + 1
                prev = name
            else:
                nul = data.index(b"\0", pos)
                name = data[pos:nul]
                pos = start + ((nul + 1 - start + 7) // 8) * 8
            text = name.decode("utf-8", "surrogateescape")
            if mode & 0o170000 == 0o040000:                   # sparse-index directory entry
                dirs.add(text.rstrip("/"))
            else:
                files.add(text)
        end = len(data) - 20
        while pos + 8 <= end:                                 # extensions
            sig, size = data[pos:pos + 4], int.from_bytes(data[pos + 4:pos + 8], "big")
            if sig in (b"link",):                             # split index: entries live elsewhere
                return None
            pos += 8 + size
        return files, dirs
    except (OSError, ValueError, IndexError):
        return None


_REPO_CACHE: Dict[str, bool] = {}
BARE_HOME_REPOS = (".dotfiles", ".cfg", ".dots", ".local/share/yadm/repo.git")


def contains_repo(path: str) -> bool:
    """A folder that has a .git (file or folder) at any depth; too big or unreadable to check counts as yes."""
    if path not in _REPO_CACHE:
        found, seen, stack = False, 0, [path]
        while stack and not found:
            try:
                names: Set[str] = set()
                with os.scandir(stack.pop()) as it:
                    for e in it:
                        seen += 1
                        names.add(e.name)
                        if e.name == ".git" or seen > IGNORE_WALK_BUDGET:
                            found = True
                            break
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                if {"HEAD", "objects", "refs"} <= names:      # a bare repository (also ~/.dotfiles, ~/x.git)
                    found = True
            except FileNotFoundError:
                continue
            except OSError:
                found = True
        _REPO_CACHE[path] = found
    return _REPO_CACHE[path]


def _bare_repo_tracked(path: str) -> bool:
    """Tracked by a bare "dotfiles" repository whose work tree is HOME (git --git-dir=~/.dotfiles, yadm)."""
    if not under(path, HOME):
        return False
    for name in BARE_HOME_REPOS:
        gd = os.path.join(HOME, name)
        idx = os.path.join(gd, "index")
        if not (os.path.isfile(os.path.join(gd, "HEAD")) and os.path.isfile(idx)):
            continue
        if idx not in _GIT_CACHE:
            _GIT_CACHE[idx] = _git_index_paths(idx)
        got = _GIT_CACHE[idx]
        if got is None or _in_index(got, os.path.relpath(path, HOME), path):
            return True
    return False


def _in_index(got: Tuple[Set[str], Set[str]], rel: str, path: str) -> bool:
    files, dirs = got
    if rel in files or rel in dirs:
        return True
    parts = rel.split(os.sep)
    if any(os.sep.join(parts[:i]) in dirs for i in range(1, len(parts))):
        return True
    if not isdir(path) or os.path.islink(path):
        return False
    pre = rel + os.sep
    return any(f.startswith(pre) for f in files) or any(d.startswith(pre) for d in dirs)


def clear_git_caches():
    _GIT_CACHE.clear()
    _REPO_CACHE.clear()


def git_tracked(path: str) -> bool:
    """True when path is or holds a git repository, is tracked by one, or when that cannot be told."""
    path = os.path.abspath(path)
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    if real != path and git_tracked(real):      # reached through a symlinked folder (GNU stow dotfiles)
        return True
    if isdir(path) and not os.path.islink(path) and contains_repo(path):
        return True
    if _bare_repo_tracked(path):
        return True
    d = os.path.dirname(path)
    root = ""
    while True:
        if os.path.lexists(os.path.join(d, ".git")):
            root = d
            break
        up = os.path.dirname(d)
        if up == d:
            return False
        d = up
    key = os.path.join(root, ".git")
    if key not in _GIT_CACHE:
        gd = key
        if os.path.isfile(key):                               # worktree / submodule: ".git" is a file
            try:
                with open(key, "r", errors="replace") as fh:
                    first = fh.readline().strip()
                gd = first[len("gitdir:"):].strip() if first.startswith("gitdir:") else ""
                if gd and not os.path.isabs(gd):
                    gd = os.path.normpath(os.path.join(root, gd))
            except OSError:
                gd = ""
        got_idx = _git_index_paths(os.path.join(gd, "index")) if gd else None
        _GIT_CACHE[key] = got_idx
    got = _GIT_CACHE[key]
    return True if got is None else _in_index(got, os.path.relpath(path, root), path)


def is_ignored(path: str, pats: List[str]) -> bool:
    if not pats:
        return False
    p = _n(path)
    low = p.lower()
    for pat in pats:
        if pat.startswith(("/", "~")):
            e = _n(HOME + pat[1:] if pat == "~" or pat.startswith("~/") else os.path.expanduser(pat))
            if any(ch in e for ch in "*?["):
                if fnmatch.fnmatch(p, e):
                    return True
                pe, pp = e.split("/"), p.split("/")      # a parent of something the glob matches is protected too
                if len(pp) < len(pe) and all(fnmatch.fnmatchcase(a, b) for a, b in zip(pp, pe)):
                    return True
            elif p == e or p.startswith(e + "/") or e.startswith(p + "/"):
                return True  # also protects parents of an ignored path
        else:
            if any(ch in pat for ch in "*?["):
                if fnmatch.fnmatch(os.path.basename(p), pat) or fnmatch.fnmatch(p, pat):
                    return True
            elif pat.lower() in low:
                return True
    return False


def ignore_candidates(f) -> List[str]:
    """Specific paths the 'x' command may write to the ignore list. Never a broad parent such as ~/.cache."""
    def broad(p: str) -> bool:
        n = _n(p)
        return (n in PROTECTED_EXACT or n in {_n(XDG_CACHE), _n(XDG_CONFIG), _n(XDG_DATA), _n(XDG_STATE), _n(HOME)}
                or n.count("/") < 3)
    paths = [p for p in f.paths if os.path.isabs(p)]
    if paths:
        return [p for p in paths if not broad(p)]
    if f.location and os.path.isabs(f.location) and not broad(f.location):
        return [f.location]
    return []


IGNORE_WALK_BUDGET = 300_000


def is_protected(path: str, pats: List[str]) -> bool:
    """Ignored itself, or (for a folder) containing anything that an ignore entry matches.
    A folder that is too big to check within the budget counts as protected."""
    if not pats:
        return False
    if is_ignored(path, pats):
        return True
    try:
        if not stat.S_ISDIR(os.lstat(path).st_mode):
            return False
    except OSError:
        return False
    seen = 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    seen += 1
                    if seen > IGNORE_WALK_BUDGET or is_ignored(e.path, pats):
                        return True
                    if e.is_dir(follow_symlinks=False):
                        stack.append(e.path)
        except OSError:
            return True              # cannot look inside: do not touch it
    return False


def add_ignore(entry: str) -> bool:
    try:
        new = not os.path.exists(IGNORE_FILE)
        with open(IGNORE_FILE, "a", encoding="utf-8") as fh:
            if new:
                fh.write("# clean_linux ignore list — one path, glob or keyword per line\n")
            fh.write(entry.replace(HOME, "~", 1) + "\n")
        return True
    except OSError:
        return False


class Log:
    """Opens on first write, so merely importing or scanning creates nothing."""

    def __init__(self):
        self.fh = None
        self.path = ""

    def write(self, kind: str, text: str):
        try:
            if self.fh is None or self.path != LOG_FILE:
                self.close()
                os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
                self.fh = open(LOG_FILE, "a", encoding="utf-8", errors="backslashreplace")
                self.path = LOG_FILE
            self.fh.write("%s %-8s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), kind, text.replace("\n", "\\n")))
            self.fh.flush()
        except OSError:
            pass

    def close(self):
        if self.fh:
            try:
                self.fh.close()
            except OSError:
                pass
        self.fh = None


LOG = Log()

# =============================================================================
# Data model
# =============================================================================

REC, REV, KEEP = "RECOMMENDED", "REVIEW", "KEEP"
REC_STYLE = {REC: ("✔ RECOMMENDED", GREEN), REV: ("? REVIEW     ", YELLOW), KEEP: ("■ KEEP       ", CYAN)}
REC_ORDER = {REC: 0, REV: 1, KEEP: 2}

ACT_DELETE = "delete"        # permanent delete of each path
ACT_TRASH = "trash"          # move each path to the Trash (recoverable)
ACT_CONTENTS = "contents"    # delete everything inside a directory
ACT_CMD = "cmd"              # run commands
ACT_UNIT = "unit"            # disable a user systemd unit, then delete its files
ACT_EMPTY_TRASH = "empty_trash"
ACT_NONE = "none"            # information only
ACT_APPDEL = "appdata"       # permanent delete of a removed app's data; only the uninstaller produces it
PATH_ACTIONS = (ACT_DELETE, ACT_TRASH, ACT_CONTENTS, ACT_UNIT, ACT_APPDEL)


@dataclass
class Finding:
    area: str
    title: str
    rec: str
    reason: str
    paths: List[str] = field(default_factory=list)
    size: int = 0
    action: str = ACT_DELETE
    location: str = ""
    impact: str = ""
    cmds: List[List[str]] = field(default_factory=list)
    sudo: bool = False
    owners: List[str] = field(default_factory=list)   # app ids / names of the owning app
    running: str = ""
    keep_zero: bool = False
    status: str = ""
    freed: int = 0
    note: str = ""
    elevate: str = ""          # "sudo" or "polkit" when sudo=True
    apparent: int = 0          # apparent size, shown for sparse files
    est: bool = False          # size is an estimate
    interactive: bool = False  # may prompt on the terminal
    freeable: bool = False     # size is measured with du_freeable
    mode: str = ""             # "emptydirs" / "brokenlinks": extra re-check at execution
    group: str = ""            # duplicate copies of one app
    copies: int = 0            # how many copies the group has: never remove all of them

    def __post_init__(self):
        if self.sudo and not self.elevate:
            self.elevate = "sudo"
        if self.elevate:
            self.sudo = True
        if self.sudo:
            self.interactive = True

    def where(self) -> str:
        return self.location or (self.paths[0] if self.paths else (" ".join(self.cmds[0]) if self.cmds else ""))


def mk(area: str, title: str, rec: str, reason: str, paths=None, size: Optional[int] = None, **kw) -> Finding:
    paths = list(paths or [])
    f = Finding(area=area, title=title, rec=rec, reason=reason, paths=paths, **kw)
    if size is not None:
        f.size = int(size)
    else:
        f.size = sum((du_freeable if f.freeable else du)(p) for p in paths)
    return f


AREAS = [
    ("trash", "Trash", "Files you already deleted (home Trash + drives)"),
    ("caches", "User Caches", "~/.cache and other regenerable caches"),
    ("logs", "Logs, Journal & Crash Reports", "App logs, rotated /var/log, systemd journal, crash dumps"),
    ("temp", "Temporary Files", "Stale files you own in /tmp and /var/tmp"),
    ("browsers", "Browsers", "Brave, Chrome, Chromium, Edge, Vivaldi, Opera, Firefox (native + Flatpak)"),
    ("appcache", "App Internal Caches", "Electron/Chromium app caches, Flatpak app caches"),
    ("updates", "Old Versions & Update Leftovers", "Old IDE/tool versions, updater payloads, *.old binaries"),
    ("leftovers", "Uninstalled App Leftovers", "Config/data of apps that are no longer installed"),
    ("startup", "Startup Items & Launchers", "Broken autostart entries, user services, menu launchers"),
    ("unused", "Unused Applications", "Flatpak apps you have not used in months"),
    ("editors", "Code Editors", "VS Code family: old extensions, caches, orphan workspace data"),
    ("dev", "Developer Tools & Package Caches", "npm, pip, Maven, Gradle, Sonar, NVM, AI models …"),
    ("projects", "Project Junk", "node_modules, venvs, target/, build/, __pycache__"),
    ("docker", "Docker / Colima", "Colima disk sizes always; images/pods only while it runs. Open it with  c  to remove "
                                  "images, containers, volumes, pods"),
    ("wine", "Wine & Bottles", "Wine prefix, Bottles templates/runners, Wine caches"),
    ("hogs", "Hidden Space Hogs", "Huge files hidden inside app data and dot-folders"),
    ("downloads", "Downloads Folder", "Installed .debs, used installers, partial and old downloads"),
    ("large", "Large Files", "Big files in your home folder"),
    ("dupes", "Duplicate Files", "Identical files stored more than once"),
    ("duppkgs", "Duplicate Packages", "Same app installed twice, installers of installed packages, two drivers/JDKs"),
    ("clutter", "Clutter", ".DS_Store, ._ files, Thumbs.db, lock files, broken links, empty folders, old screenshots"),
    ("packages", "APT Packages & Kernels", "apt cache, autoremove, removed-package configs, old kernels/headers"),
    ("flatpak", "Flatpak", "Unused runtimes, removed deployments, data of uninstalled apps"),
    ("snap", "Snap", "Disabled snap revisions, snapd cache"),
    ("shaders", "GPU Shader Caches", "NVIDIA GLCache, Mesa shader caches (native + Flatpak)"),
    ("snapshots", "Backups & Snapshots", "Timeshift status (info only)"),
    ("maint", "Maintenance Tasks", "Font cache, menu database, search index, DNS, RAM caches, TRIM, startup apps"),
]
AREA_TITLE = {k: t for k, t, _ in AREAS}
AREA_DESC = {k: d for k, _, d in AREAS}
WALK_AREAS = {"projects", "clutter", "large", "dupes"}
# Specific scanners run first and "claim" paths so generic scanners don't double count.
SCAN_ORDER = ["trash", "snapshots", "packages", "flatpak", "snap", "duppkgs", "browsers", "editors", "docker", "wine",
              "dev", "updates", "shaders", "hogs", "logs", "temp", "appcache", "caches", "leftovers",
              "startup", "downloads", "projects", "clutter", "large", "dupes", "unused", "maint"]

# =============================================================================
# Pure helpers: kernels, dpkg, trash dirs
# =============================================================================

DpkgRow = Tuple[str, str, str, str]          # status, package, version, architecture
IMAGE_RE = re.compile(r"^linux-image-(?:unsigned-)?(\d+\.\d+\.\d+-\d+-[a-z0-9]+)$")
HEADERS_RE = re.compile(r"^linux(?:-[a-z0-9.]+)*?-headers-(\d+\.\d+\.\d+-\d+)(-[a-z0-9]+)?$")


def parse_dpkg(text: str) -> List[DpkgRow]:
    rows = []
    for line in text.splitlines():
        c_ = line.split("\t")
        if len(c_) >= 2 and len(c_[0].strip()) >= 2:
            rows.append((c_[0][:2], c_[1].strip(), c_[2].strip() if len(c_) > 2 else "",
                         c_[3].strip() if len(c_) > 3 else ""))
    return rows


def _installed(st: str) -> bool:
    return st in ("ii", "hi")


def _present(st: str) -> bool:
    """Any state with files possibly on disk (not 'not installed' / 'config files only')."""
    return st[1] not in ("n", "c")


def image_versions(rows: List[DpkgRow], present: bool = False) -> Set[str]:
    out = set()
    for st, name, _, _ in rows:
        m = IMAGE_RE.match(name)
        if m and (_present(st) if present else _installed(st)):
            out.add(m.group(1))
    return out


def kver_key(v: str):
    m = re.match(r"^(\d+)\.(\d+)\.(\d+)-(\d+)(?:-(.*))?$", v or "")
    if not m:
        return parse_version(v), 0, v or ""
    return tuple(int(x) for x in m.groups()[:3]), int(m.group(4)), m.group(5) or ""


def _kbase(v: str) -> str:
    m = re.match(r"^(\d+\.\d+\.\d+-\d+)", v)
    return m.group(1) if m else v


def select_kernels(installed: List[str], running: str, keep_fallback: int = 1) -> Tuple[List[str], List[str]]:
    vers = sorted(set(installed), key=kver_key, reverse=True)
    if len(vers) <= 2:
        return vers, []
    keep_fallback = max(0, keep_fallback)
    if running in vers:
        keep = {running, vers[0]}
        keep.update([v for v in vers if v not in keep][:keep_fallback])
    else:
        keep = set(vers[:1 + keep_fallback])
    return [v for v in vers if v in keep], [v for v in reversed(vers) if v not in keep]


def pkgs_for_versions(rows: List[DpkgRow], versions: List[str]) -> List[str]:
    """Installed kernel packages belonging to the given versions (never meta or kept ones)."""
    remove = set(versions)
    kept = image_versions(rows, present=True) - remove
    kept_bases = {_kbase(v) for v in kept}
    out = set()
    for st, name, _, _ in rows:
        if not _installed(st) or not name.startswith("linux-"):
            continue
        if any(name.endswith("-" + k) for k in kept):
            continue
        for v in remove:
            b = _kbase(v)
            common = b not in kept_bases and re.match(
                r"^linux(-[a-z0-9.]+)*-(headers|tools)-%s$" % re.escape(b), name)
            if name.endswith("-" + v) or common:
                out.add(name)
    return sorted(out)


def orphan_headers(rows: List[DpkgRow], running: str = "") -> List[str]:
    """Installed header packages whose kernel image is not installed."""
    images = image_versions(rows, present=True)
    if not images:
        return []
    bases = {_kbase(v) for v in images}
    out = []
    for st, name, _, _ in rows:
        m = HEADERS_RE.match(name)
        if not _installed(st) or not m:
            continue
        base, flavour = m.group(1), m.group(2)
        if running and base == _kbase(running):
            continue
        orphan = (base + flavour) not in images if flavour else base not in bases
        if orphan:
            out.append(name)
    return sorted(out)


def config_only_packages(rows: List[DpkgRow], native: str = "") -> List[Tuple[str, str]]:
    """(apt name, status) of removed packages that still have config files (rc, ic ...)."""
    count: Dict[str, int] = defaultdict(int)
    for _, name, _, _ in rows:
        count[name] += 1
    out = []
    for st, name, _, arch in rows:
        if st[1] != "c":
            continue
        # qualify with the architecture when another arch of the same name could be hit instead
        if arch and (count[name] > 1 or (native and arch not in (native, "all"))):
            out.append(("%s:%s" % (name, arch), st))
        else:
            out.append((name, st))
    return sorted(out)


DPKG_INFO = "/var/lib/dpkg/info"
SYSTEMD_UNIT_DIRS = ("/lib/systemd/system", "/usr/lib/systemd/system", "/etc/systemd/system")


KERNEL_HOOKS_DIR = "/etc/kernel/postrm.d"
KERNEL_HOOKS_OK = {"initramfs-tools", "zz-update-grub", "dkms"}
_V = r"(?:\$\{?version\}?|\d+\.\d+\.\d+-\d+(?:-[a-z0-9]+)?)"
_MODFILE = r"modules\.(?:\\\*\.)?[\w.]+"
# Whole lines of a removal script that are known to be harmless. Anything else: the package is not offered.
POSTRM_OK = [re.compile(x) for x in (
    r"set -e", r"exit 0", r"fi", r"else", r"esac", r"done", r";;",
    r'case "\$1" in', r"(?:(?:remove|purge|upgrade|failed-upgrade|abort-install|abort-upgrade|disappear)\|?)+\)", r"\*\)",
    r"version=[\w.+~-]+", r"image_path=/boot/(?:vmlinu[xz])?-\$version",
    r'if \[ "\$1" !?= "?(?:remove|purge|upgrade)"? \]; then',
    r'if \[ "\$1" = purge \] && \[ -e /usr/share/debconf/confmodule \]; then',
    r'if \[ "\$1" != upgrade \] && command -v linux-update-symlinks >/dev/null; then',
    r'if \[ -d /etc/kernel/postrm\.d \]; then', r"if \[ -f /usr/lib/linux/triggers/\$version \]; then",
    r"if \[ -e /boot/System\.map-" + _V + r" \]; then", r"if \[ -x /usr/sbin/update-initramfs \]; then",
    r'if \[ -x "/usr/bin/deb-systemd-helper" \]; then',
    r"depmod -a -F /boot/System\.map-" + _V + " " + _V + r"(?: 2>/dev/null)?(?: \|\| true)?",
    r"\. /usr/share/debconf/confmodule", r"db_purge",
    r'dpkg-maintscript-helper (?:rm|mv)_conffile (?:[\w./+:~\\-]+ )+-- "\$@"',
    r"linux-update-symlinks remove \$version \$image_path",
    r'echo "\$0 \.\.\. removing pending trigger"', r'echo "postrm called with unknown argument \\`\$1\'" >&2',
    r"rm -f /usr/lib/linux/triggers/\$version", r"rm -f /lib/modules/\$version/\.fresh-install",
    r'DEB_MAINT_PARAMS="\$\*" run-parts --report --exit-on-error --arg=\$version +--arg=\$image_path /etc/kernel/postrm\.d',
    r"for extra_file in (?:" + _MODFILE + r" +)*" + _MODFILE + r"; do",
    r"eval rm -f /lib/modules/\$version/\$extra_file", r"rmdir /lib/modules/\$version(?: \|\| true)?",
    r"(?:/usr/sbin/)?update-initramfs -u", r"rm -Rf(?: #\w+#)+",
)]


def unknown_postrm_line(text: str, pkg: str) -> str:
    """First line of a removal script that is not on the allow-list ('' when every line is known)."""
    lines, buf = [], ""
    for raw in text.splitlines():
        s = raw.strip()
        if not buf and (not s or s.startswith("#")):
            continue
        if s.endswith("\\"):
            buf += s[:-1].strip() + " "
            continue
        lines.append(buf + s)
        buf = ""
    if buf:
        return buf.strip()
    for s in lines:
        if any(x.fullmatch(s) for x in POSTRM_OK):
            if "run-parts" in s and any(h not in KERNEL_HOOKS_OK and
                                        os.access(os.path.join(KERNEL_HOOKS_DIR, h), os.X_OK)
                                        for h in listdir(KERNEL_HOOKS_DIR)):
                return s                             # an unknown kernel hook would run too
            continue
        # a modprobe setting that carries this package's own name or version number
        m = re.fullmatch(r"rm -f /etc/modprobe\.d/([\w-]+(?:[._-][\w-]+)*)\.conf", s)
        num = re.search(r"-(\d+)(?:-open)?$", pkg)
        stems = [pkg] + (["nvidia-" + num.group(1)] if num and pkg.startswith(("nvidia-", "libnvidia-")) else [])
        if m and re.match(r"(?:%s)(?:[_.-]|$)" % "|".join(map(re.escape, stems)), m.group(1)):
            continue
        return s
    return ""


def purge_shared_resources(name: str, info_dir: str = "", unit_dirs=(), user_exists=None) -> List[str]:
    """What purging this removed package would touch that exists NOW (empty list: harmless).

    Maintainer scripts of an 'rc' package still run on purge. systemd units are tracked per unit name and
    users per user name, so a purge can disable the units / delete the user of a newer package that
    reuses them (e.g. nvidia-suspend.service of the active NVIDIA driver). Unreadable script: unknown, so
    it is reported as shared (conservative)."""
    info_dir = info_dir or DPKG_INFO
    unit_dirs = unit_dirs or SYSTEMD_UNIT_DIRS
    if user_exists is None:
        def user_exists(u):
            try:
                pwd.getpwnam(u)
                return True
            except KeyError:
                return False
    if not os.access(info_dir, os.R_OK | os.X_OK):
        return ["the dpkg info folder could not be read"]
    base = glob.escape(name.split(":")[0])
    scripts = glob.glob(os.path.join(info_dir, base + ".postrm")) + \
        glob.glob(os.path.join(info_dir, base + ":*.postrm"))     # Multi-Arch: same packages
    if not scripts:
        return []                    # no removal script at all is normal
    if len(scripts) > 1:
        return ["more than one removal script (several architectures)"]
    try:
        with open(scripts[0], "r", errors="replace") as fh:
            text = fh.read(2000000)
    except OSError:
        return ["its removal script could not be read"]
    unknown = unknown_postrm_line(text, name.split(":")[0])
    found: List[str] = []
    for m in re.finditer(r"deb-systemd-helper\s+(?:purge|disable|unmask)\s+['\"]?([\w@.:\\-]+\.\w+)['\"]?", text):
        unit = m.group(1)
        if any(os.path.lexists(os.path.join(d, unit)) for d in unit_dirs):
            found.append("systemd unit " + unit)
    assigns = dict(re.findall(r"^\s*([A-Za-z_]\w*)=['\"]?([\w.@-]+)['\"]?\s*$", text, re.M))
    for m in re.finditer(r"\b(?:userdel|deluser)\b(?:\s+-\S+)*\s+['\"]?(\$\{?\w+\}?|[\w.@-]+)['\"]?", text):
        tok = m.group(1)
        if tok.startswith("$"):
            tok = assigns.get(tok.strip("${}"), "")
            if not tok:
                found.append("a user it deletes (unknown name)")
                continue
        if user_exists(tok):
            found.append("user " + tok)
    # the allow-list decides; the units and users found above only explain
    return sorted(set(found)) + (["unrecognised script line: %s" % trunc(unknown, 70)] if unknown else [])


def topdir_trash_dirs(topdir: str, uid: int) -> List[str]:
    """Trash folder for a mounted filesystem, per the freedesktop.org Trash spec."""
    shared = os.path.join(topdir, ".Trash")
    try:
        st = os.lstat(shared)
        if stat.S_ISDIR(st.st_mode) and st.st_mode & stat.S_ISVTX:
            return [os.path.join(shared, str(uid))]
    except OSError:
        pass
    return [os.path.join(topdir, ".Trash-%d" % uid)]


def trash_dirs() -> List[str]:
    """Home trash plus existing trash folders on other writable filesystems."""
    out = [TRASH_HOME]
    for mp, fstype in read_mounts():
        if fstype in VIRTUAL_FS or mp == "/":
            continue
        for d in topdir_trash_dirs(mp, UID):
            try:
                st = os.lstat(d)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode) and st.st_uid == UID and d not in out:
                out.append(d)
    return out


# =============================================================================
# Knowledge: system names, tokens, installed-app index
# =============================================================================

TLDS = {"com", "org", "net", "io", "co", "de", "uk", "me", "app", "dev", "ai", "eu", "fr", "us", "ru",
        "cn", "jp", "in", "info", "biz", "tv", "so", "sh", "xyz", "cc", "gg", "to", "ch", "nl", "se",
        "it", "es", "pl", "br", "ca", "au", "fi", "dk", "no", "at", "be", "kr", "tw", "hk", "sg", "ly",
        "im", "is", "la", "md", "gl", "ws", "pro", "one", "tech", "cloud", "group", "edu", "gov", "eu"}
GENERIC_TOKENS = {
    "app", "apps", "mac", "macos", "osx", "desktop", "helper", "helpers", "agent", "inc", "ltd", "llc",
    "gmbh", "www", "the", "launcher", "widget", "widgets", "extension", "extensions", "daemon",
    "service", "services", "plugin", "plugins", "group", "dev", "pro", "lite", "free", "client", "web",
    "tools", "tool", "cli", "software", "studio", "update", "updater", "for", "beta", "browser",
    "installer", "login", "loginitem", "main", "core", "shared", "share", "kit", "framework",
    "library", "data", "cache", "caches", "support", "settings", "preferences", "prefs", "menu", "bar",
    "menubar", "mini", "plus", "new", "old", "test", "demo", "system", "manager", "utility",
    "utilities", "open", "file", "files", "online", "player", "edition", "community", "assistant",
    "storage", "sync", "notification", "notifications", "intents", "intent",
    "xpc", "launch", "auto", "start", "startup", "com", "net", "org", "default", "local", "user",
    "users", "global", "config", "private", "public", "sdk", "api", "engine", "runtime", "native",
    "messaging", "host", "share", "finder", "sidebar", "today", "quicklook", "preview", "thumbnail",
}

BID_RE = re.compile(r"^[a-z0-9][a-z0-9_-]*(\.[a-z0-9_-]+)+$")
HEXISH_RE = re.compile(r"^[0-9a-f-]{8,}$")


def name_tokens(s: str) -> Set[str]:
    out: Set[str] = set()
    if not s:
        return out
    low = s.lower()
    joined = re.sub(r"[^a-z0-9]", "", low)
    if len(joined) >= 3:
        out.add(joined)
        nd = re.sub(r"\d+$", "", joined)
        if len(nd) >= 3:
            out.add(nd)
    parts = re.findall(r"[A-Z]+(?=[A-Z][a-z])|[A-Z]?[a-z]+|[A-Z]+|\d+", s) + re.split(r"[^a-z0-9]+", low)
    for p in parts:
        p = re.sub(r"\d+$", "", p.lower())
        if len(p) >= 3 and p not in GENERIC_TOKENS:
            out.add(p)
    return {t for t in out if t and t not in GENERIC_TOKENS}


SYSTEM_NAMES = [
    "dconf", "gtk-2.0", "gtk-3.0", "gtk-4.0", "pulse", "ibus", "autostart", "systemd", "environment.d", "menus",
    "mimeapps.list", "user-dirs.dirs", "user-dirs.locale", "gnome-*", "nautilus", "evolution", "goa-1.0",
    "keyrings", "trash", "applications", "icons", "fonts", "themes", "backgrounds", "sounds", "mime",
    "recently-used.xbel", "gvfs-metadata", "tracker3", "dbus-1", "xorg", "session_migration-*",
    "desktop-directories", "flatpak", "kservices5", "kio", "kactivitymanagerd", "icc", "ice", "folks",
    "grilo-plugins", "gegl-0.4", "nano", "man", "zorin-*", "update-notifier", "enchant", "gsconnect", "touchegg",
    "tiling-assistant", "xdg-terminals.list", "qtproject.conf", "kglobalshortcutsrc", "kactivitymanagerdrc",
    "okularrc", "fontconfig", "event-sound-cache*", "p10k-*", "gitstatus",
]


def is_system(name: str) -> bool:
    low = (name or "").lower()
    return any(fnmatch.fnmatch(low, pat) for pat in SYSTEM_NAMES)


def query_dpkg() -> Optional[List[DpkgRow]]:
    rc, out, _ = run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Architecture}\\n"], 60)
    rows = parse_dpkg(out) if rc == 0 else []
    return rows or None


def flatpak_list_apps() -> Optional[Dict[str, dict]]:
    """{app id: {"name": str, "inst": {"user", "system"}}}; {} without flatpak, None on failure."""
    if not shutil.which("flatpak"):
        return {}
    rc, out, _ = run(["flatpak", "list", "--app", "--columns=application,name,installation"], 60)
    if rc != 0:
        return None
    res: Dict[str, dict] = {}
    for line in out.splitlines():
        parts = line.split("\t")
        if not parts[0].strip() or "." not in parts[0]:
            continue
        rec = res.setdefault(parts[0].strip(), {"name": "", "inst": set()})
        if len(parts) >= 3:
            rec["name"] = parts[1].strip()
            rec["inst"].add(parts[2].strip())
        elif len(parts) == 2:
            rec["inst"].add(parts[1].strip())
    return res


DESKTOP_DIRS_SYSTEM = ["/usr/share/applications", "/usr/local/share/applications",
                       "/var/lib/flatpak/exports/share/applications"]


def desktop_dirs() -> List[str]:
    return DESKTOP_DIRS_SYSTEM + [os.path.join(XDG_DATA, "applications"),
                                  os.path.join(XDG_DATA, "flatpak", "exports", "share", "applications")]


def command_dirs() -> List[str]:
    j = os.path.join
    dirs = [d for d in os.environ.get("PATH", "").split(":") if d]
    dirs += ["/usr/local/bin", "/usr/bin", "/bin", "/usr/sbin", "/usr/games", j(HOME, ".local", "bin"),
             j(HOME, "bin"), j(HOME, ".cargo", "bin"), j(HOME, "go", "bin")]
    dirs += glob.glob(j(glob.escape(HOME), ".nvm", "versions", "node", "*", "bin"))
    dirs += glob.glob("/opt/*/bin")
    return list(dict.fromkeys(dirs))


class AppIndex:
    """Everything installed: dpkg packages, commands, flatpaks, .desktop files, program folders."""

    def __init__(self, dpkg: Optional[List[DpkgRow]], flatpak: Optional[Dict[str, dict]]):
        self.bids: Set[str] = set()
        self.vendors: Set[str] = set()
        self.vendor_tokens: Set[str] = set()
        self.app_tokens: Set[str] = set()
        self.cli: Set[str] = set()
        self.names: Dict[str, str] = {}
        self.degraded = dpkg is None or flatpak is None
        for st, pkg, _, _ in dpkg or []:
            if _installed(st):
                pkg = pkg.split(":")[0]
                self.cli.add(pkg.lower())
                self.app_tokens |= name_tokens(pkg)
        for d in command_dirs():
            for n in listdir(d):
                self.cli.add(n.lower())
                self.app_tokens |= name_tokens(n)
        for app_id, rec in (flatpak or {}).items():
            self.names[app_id.lower()] = rec["name"] or app_id
            self._add_bid(app_id)
            self.app_tokens |= name_tokens(app_id.rsplit(".", 1)[-1]) | name_tokens(rec["name"])
        for d in desktop_dirs():
            for n in listdir(d):
                if n.endswith(".desktop"):
                    self._add_desktop(os.path.join(d, n), n[:-8])
        for d in ("/opt", "/usr/lib", "/usr/share", "/usr/libexec", "/etc"):
            for n in listdir(d):
                self.app_tokens |= name_tokens(n)
        for n in listdir(os.path.join(XDG_CONFIG, "systemd", "user")):
            self.app_tokens |= name_tokens(n.rsplit(".", 1)[0])
        self.long_tokens = [t for t in self.app_tokens if len(t) >= 5]

    def _add_desktop(self, path: str, file_id: str):
        info = read_desktop_file(path)
        if BID_RE.match(file_id.lower()):
            self._add_bid(file_id)
        else:
            self.app_tokens |= name_tokens(file_id)
        self.app_tokens |= name_tokens(info.get("Name", "")) | name_tokens(info.get("StartupWMClass", ""))
        words = info.get("Exec", "").split()
        if words:
            exe = os.path.basename(words[0].strip("\"'")).lower()
            if exe and exe not in ("env", "flatpak", "sh", "bash"):
                self.cli.add(exe)
                self.app_tokens |= name_tokens(exe)

    def _add_bid(self, bid: str):
        low = bid.lower().strip()
        if not low:
            return
        self.bids.add(low)
        comps = low.split(".")
        if len(comps) >= 2:
            self.vendors.add(".".join(comps[:2]))
            for x in comps[:2]:
                if x not in TLDS and x not in GENERIC_TOKENS and len(x) >= 3:
                    self.vendor_tokens.add(x)
        for x in comps[2:]:
            if not HEXISH_RE.match(x):
                self.app_tokens |= name_tokens(x)

    def _app_token_match(self, t: str) -> bool:
        if t in self.app_tokens:
            return True
        if len(t) >= 5:
            for a in self.long_tokens:
                if t in a or a in t:
                    return True
        return False

    def owner(self, ident: str) -> str:
        """Return 'system', 'installed', 'vendor' (same vendor still installed) or 'orphan'."""
        if self.degraded:
            return "installed"
        s = (ident or "").strip()
        s = re.sub(r"\.(desktop|sqlite3?)$", "", s, flags=re.I)
        low = s.lower()
        if not low:
            return "installed"
        if is_system(low):
            return "system"
        if low in self.cli:
            return "installed"
        if BID_RE.match(low):
            for b in self.bids:
                if low == b or low.startswith(b + ".") or b.startswith(low + "."):
                    return "installed"
            comps = [x for x in low.split(".") if x]
            sig = [x for x in comps if x not in TLDS and not HEXISH_RE.match(x)]
            for x in (sig[1:] if len(sig) > 1 else sig):
                for t in name_tokens(x):
                    if self._app_token_match(t):
                        return "installed"
            if ".".join(comps[:2]) in self.vendors:
                return "vendor"
            for x in sig:
                if x in self.vendor_tokens:
                    return "vendor"
            return "orphan"
        toks = name_tokens(s)
        if not toks:
            return "installed"  # can't judge → assume it is in use
        for t in toks:
            if self._app_token_match(t):
                return "installed"
        for t in toks:
            if t in self.vendor_tokens:
                return "vendor"
        return "orphan"


# =============================================================================
# Running programs
# =============================================================================

BUSY_NAMES = {"apt", "apt-get", "dpkg", "unattended-upgr", "aptd", "packagekitd", "synaptic", "update-manager"}


# resident daemons: they only count while the apt/dpkg lock is really held
IDLE_DAEMONS = {"packagekitd", "aptd"}
APT_LOCKS = ["/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/cache/apt/archives/lock",
             "/var/lib/apt/lists/lock"]


def apt_lock_held(proc_root: Optional[str] = None) -> Optional[bool]:
    """Whether someone holds an apt/dpkg lock, read from /proc/locks (no sudo); None when it cannot be told."""
    try:
        with open(os.path.join(proc_root or PROC_ROOT, "locks"), "r", errors="replace") as fh:
            text = fh.read()
    except OSError:
        return None
    inodes: Set[int] = set()
    for p in APT_LOCKS:
        try:
            inodes.add(os.stat(p).st_ino)
        except FileNotFoundError:
            continue
        except OSError:
            return None
    if not inodes:
        return None
    # inode only: btrfs reports another device here than stat() does, and a false "held" is harmless
    return any(int(m.group(1)) in inodes
               for m in re.finditer(r"\s[0-9a-f]{2,}:[0-9a-f]{2,}:(\d+)\s", text))


@dataclass
class RunState:
    names: Set[str] = field(default_factory=set)
    exes: Set[str] = field(default_factory=set)
    cwds: Set[str] = field(default_factory=set)
    flatpak_ids: Set[str] = field(default_factory=set)
    flatpak_commits: Set[str] = field(default_factory=set)
    busy: Set[str] = field(default_factory=set)      # running package managers


def running_apps(proc_root: Optional[str] = None, flatpak_ps: Optional[str] = None) -> RunState:
    proc_root = proc_root or PROC_ROOT
    rs = RunState()
    for pid in listdir(proc_root):
        if not pid.isdigit():
            continue
        d = os.path.join(proc_root, pid)
        try:
            uid = os.stat(d).st_uid
        except OSError:
            continue
        if uid not in (UID, 0):
            continue
        comm, argv = "", []
        try:
            with open(os.path.join(d, "comm"), "r", errors="replace") as fh:
                comm = fh.read().strip().lower()
        except OSError:
            pass
        try:
            with open(os.path.join(d, "cmdline"), "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
        except OSError:
            pass
        found = {comm}
        if argv:
            found.add(os.path.basename(argv[0]).lower())
        if uid == UID:
            for link, bucket in (("exe", rs.exes), ("cwd", rs.cwds)):
                try:
                    t = os.readlink(os.path.join(d, link)).replace(" (deleted)", "")
                except OSError:
                    continue
                bucket.add(_n(t))
                if link == "exe":
                    found.add(os.path.basename(t).lower())
        found.discard("")
        rs.names |= found
        # The resident shutdown helper only waits for a signal; it is not installing anything.
        idle_helper = any("unattended-upgrade-shutdown" in a for a in argv)
        rs.busy |= {n for n in found & BUSY_NAMES if not (idle_helper and n == "unattended-upgr")}
    if rs.busy & IDLE_DAEMONS and apt_lock_held(proc_root) is not True:
        rs.busy -= IDLE_DAEMONS      # idle (or unknown): apt's own lock still stops a clash
    if flatpak_ps is None:
        flatpak_ps = ""
        if shutil.which("flatpak"):
            rc, out, _ = run(["flatpak", "ps", "--columns=application"], 30)
            flatpak_ps = out if rc == 0 else ""
    rs.flatpak_ids = {w.strip().lower() for w in flatpak_ps.split() if "." in w}
    rs.flatpak_commits = set(re.findall(r"\b[0-9a-f]{12,64}\b", flatpak_ps))
    return rs


def pkg_busy(state: RunState) -> str:
    return ", ".join(sorted(state.busy))


# =============================================================================
# Home folder walk (shared by Projects, Clutter, Large files, Duplicates)
# =============================================================================

PACKAGE_EXTS = (".AppImage",)
PARTIAL_EXTS = (".crdownload", ".part", ".partial", ".download", ".opdownload", ".!qb", ".!ut", ".bc!")
OFFICE_EXTS = (".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".rtf")
GRADLE_FILES = {"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"}
JS_BUILD_DIRS = {".next", ".nuxt", ".parcel-cache", ".turbo", ".svelte-kit", ".angular", ".expo", ".docusaurus"}
PY_TOOL_CACHES = {".pytest_cache", ".mypy_cache", ".ruff_cache", ".hypothesis", ".pytype"}
NON_CONTENT = (".DS_Store", ".directory", "Thumbs.db", "desktop.ini")
PROJECT_MARKERS = {"package.json", "pom.xml", "Cargo.toml", "pyproject.toml", "setup.py", "go.mod", "Gemfile",
                   "composer.json", ".project", ".classpath", ".idea", "Makefile", "CMakeLists.txt",
                   "requirements.txt", "build.xml", "Package.swift", "Podfile", "pubspec.yaml", "mix.exs",
                   "deno.json", "tsconfig.json", ".metadata", "build.sbt", "Pipfile", "manage.py"} | GRADLE_FILES
CODE_ARTIFACTS = (".jar", ".class", ".dll", ".so", ".dylib", ".node", ".pyc", ".whl", ".o", ".a", ".war",
                  ".ear", ".aar", ".lib", ".exe", ".pdb", ".wasm", ".jmod")
PROJECT_EXT_MARKERS = (".xcodeproj", ".xcworkspace", ".iml", ".sln", ".csproj", ".code-workspace")


def _is_lock_link(path: str) -> bool:
    """Browser/editor lock symlinks point at 'host-pid' text on purpose; they are not broken links."""
    name = os.path.basename(path)
    if name.startswith(("Singleton", ".#")):
        return True
    try:
        target = os.readlink(path)
    except OSError:
        return True
    return "/" not in target and bool(re.search(r"[-+.]\d+$", target)) and name in ("lock", ".parentlock")


class HomeWalk:
    def __init__(self, large_mb: int, dupe_mb: float):
        self.large_threshold = int(large_mb * 1e6)
        self.dupe_min = int(max(0.01, dupe_mb) * 1e6)
        self.ds_store: List[str] = []
        self.appledouble: List[str] = []
        self.thumbs: List[str] = []
        self.office_tmp: List[str] = []
        self.partial: List[str] = []
        self.broken: List[Tuple[str, bool]] = []
        self.empty_dirs: List[str] = []
        self.large: List[Tuple[int, str]] = []
        self.buckets: Dict[int, List[str]] = defaultdict(list)
        self.junk: List[Tuple[str, str, str, float]] = []   # kind, path, project_dir, stale_days
        self._dupes: Optional[List[List[str]]] = None
        self.unreadable = 0
        self.skip_top = {TRASH_HOME}
        self._walk()

    def _walk(self):
        try:
            root_dev = os.lstat(HOME).st_dev
        except OSError:
            return
        stack: List[Tuple[str, bool, bool, int]] = [(HOME, False, False, 0)]
        while stack:
            d, in_repo, in_proj, depth = stack.pop()
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except PermissionError:
                self.unreadable += 1
                continue
            except OSError:
                continue
            names = {e.name for e in entries}
            repo = in_repo or (".git" in names)
            project = in_proj or bool(names & PROJECT_MARKERS) or any(x.endswith(PROJECT_EXT_MARKERS) for x in names)
            real = [e for e in entries if e.name not in NON_CONTENT]
            if (not real and depth >= 2 and not repo and not project and _n(d) not in PROTECTED_EXACT
                    and os.path.dirname(d) not in USER_DIRS.values()):     # apps create these on purpose
                self.empty_dirs.append(d)
            newest = 0.0
            stats = []
            for e in entries:
                if CRED_RE.search(e.name):
                    continue  # never list, size or hash anything that looks like a credential
                try:
                    st = e.stat(follow_symlinks=False)
                except OSError:
                    continue
                stats.append((e, st))
            junk_here: List[Tuple[str, str]] = []
            for e, st in stats:
                n = e.name
                p = e.path
                if stat.S_ISLNK(st.st_mode):
                    if _broken_link(p) and not _is_lock_link(p):
                        self.broken.append((p, repo))
                    continue
                if stat.S_ISDIR(st.st_mode):
                    if depth == 0 and (n.startswith(".") or p in self.skip_top):
                        continue
                    if n in VCS_DIRS or n.lower() in CRED_DIR_NAMES or in_protected_tree(p):
                        continue
                    if st.st_dev != root_dev:
                        continue
                    kind = self._junk_kind(n, p, names)
                    if kind:
                        junk_here.append((kind, p))
                        continue
                    if st.st_mtime > newest:
                        newest = st.st_mtime
                    stack.append((p, repo, project, depth + 1))
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if st.st_mtime > newest:
                    newest = st.st_mtime
                if n == ".DS_Store":
                    self.ds_store.append(p)
                    continue
                low = n.lower()
                if n.startswith("._") and (n[2:] in names or n == "._.DS_Store"):
                    self.appledouble.append(p)
                    continue
                if n in ("Thumbs.db", "ehthumbs.db"):
                    self.thumbs.append(p)
                    continue
                if ((n.startswith("~$") and low.endswith(OFFICE_EXTS)) or
                        (n.startswith(".~lock.") and n.endswith("#"))) and NOW - st.st_mtime > DAY:
                    self.office_tmp.append(p)
                    continue
                if low.endswith(PARTIAL_EXTS) and NOW - st.st_mtime > 2 * DAY:
                    self.partial.append(p)
                    continue
                blocks = st.st_blocks * 512
                if blocks == 0:
                    continue
                if blocks >= self.large_threshold:
                    self.large.append((blocks, p))
                if st.st_size >= self.dupe_min and not repo and not project and not low.endswith(CODE_ARTIFACTS):
                    self.buckets[st.st_size].append(p)
            if junk_here:
                gi = os.path.join(d, ".git", "index")
                if os.path.exists(gi):
                    newest = max(newest, mtime(gi))
                stale = (NOW - newest) / DAY if newest else 9999.0
                for kind, p in junk_here:
                    self.junk.append((kind, p, d, stale))

    @staticmethod
    def _junk_kind(n: str, p: str, names: Set[str]) -> str:
        if n == "node_modules" and ("package.json" in names or "package-lock.json" in names):
            return "node_modules"
        if n == "__pycache__":
            return "pycache"
        if n in PY_TOOL_CACHES:
            return "pytool"
        if n in (".venv", "venv", "env", ".env", "virtualenv") and os.path.isfile(os.path.join(p, "pyvenv.cfg")):
            return "venv"
        if n == "target" and names & {"pom.xml", "Cargo.toml", "build.sbt"}:
            return "build"
        if n == "build" and names & (GRADLE_FILES | {"CMakeLists.txt"}):
            return "build"
        if n == ".gradle" and names & GRADLE_FILES:
            return "build"
        if n in ("bin", "obj") and any(x.endswith(".csproj") for x in names):
            return "build"
        if n == ".dart_tool" and "pubspec.yaml" in names:
            return "build"
        if n in JS_BUILD_DIRS and "package.json" in names:
            return "build"
        if n == ".tox" and names & {"tox.ini", "setup.py", "pyproject.toml"}:
            return "venv"
        return ""

    def dupes(self) -> List[List[str]]:
        if self._dupes is not None:
            return self._dupes
        groups: List[List[str]] = []
        for size, paths in self.buckets.items():
            if len(paths) < 2:
                continue
            uniq: Dict[Tuple[int, int], str] = {}
            for p in paths:
                try:
                    st = os.stat(p)
                except OSError:
                    continue
                uniq.setdefault((st.st_dev, st.st_ino), p)  # hard links are not duplicates
            if len(uniq) < 2:
                continue
            by_part: Dict[str, List[str]] = defaultdict(list)
            for p in uniq.values():
                h = _partial_hash(p, size)
                if h:
                    by_part[h].append(p)
            for ps in by_part.values():
                if len(ps) < 2:
                    continue
                by_full: Dict[str, List[str]] = defaultdict(list)
                for p in ps:
                    h = _full_hash(p)
                    if h:
                        by_full[h].append(p)
                groups.extend(g for g in by_full.values() if len(g) > 1)
        self._dupes = groups
        return groups


def _partial_hash(p: str, size: int) -> str:
    try:
        h = hashlib.sha1()
        with open(p, "rb") as fh:
            h.update(fh.read(65536))
            if size > 131072:
                fh.seek(-65536, os.SEEK_END)
                h.update(fh.read(65536))
        return h.hexdigest()
    except OSError:
        return ""


def _full_hash(p: str) -> str:
    try:
        h = hashlib.sha1()
        with open(p, "rb") as fh:
            while True:
                b = fh.read(1 << 20)
                if not b:
                    break
                h.update(b)
        return h.hexdigest()
    except OSError:
        return ""


# =============================================================================
# Scan context
# =============================================================================


class Ctx:
    def __init__(self, opts):
        global CTX_KERNEL
        self.opts = opts
        self.ignore = load_ignore()
        self.claimed: List[str] = []
        self.warnings: List[str] = []
        self.guard_log: List[str] = []   # paths the guard dropped; written to the log only when executing
        self.unreadable = 0
        self._walk: Optional[HomeWalk] = None
        du_clear()
        reset_probe_caches()
        build_guard(HOME)
        self.proc = running_apps()
        self.run_norm = {alnum(n): n for n in self.proc.names if alnum(n)}
        self.dpkg = query_dpkg()
        self.flatpak = flatpak_list_apps()
        self.kernel_state = self._kernel_state()
        CTX_KERNEL = None
        if self.kernel_state and self.kernel_state["installed"]:
            CTX_KERNEL = (self.kernel_state["running"], set(self.kernel_state["installed"]))
        self.apps = AppIndex(self.dpkg, self.flatpak)
        if self.apps.degraded:
            self.warnings.append("The package list could not be read (dpkg/flatpak), so nothing is treated "
                                 "as an uninstalled app's leftover.")

    def _kernel_state(self) -> Optional[dict]:
        if self.dpkg is None:
            return None
        rc, out, _ = run(["uname", "-r"], 10)
        running = out.strip() if rc == 0 else ""
        if not running:
            return None
        return {"running": running, "installed": sorted(image_versions(self.dpkg, present=True), key=kver_key)}

    def refresh_running(self):
        reset_probe_caches()
        self.proc = running_apps()
        self.run_norm = {alnum(n): n for n in self.proc.names if alnum(n)}

    def claim(self, *paths: str):
        for p in paths:
            if p:
                self.claimed.append(_n(p))

    def is_claimed(self, p: str) -> bool:
        p = _n(p)
        for cpath in self.claimed:
            if p == cpath or p.startswith(cpath + "/") or cpath.startswith(p + "/"):
                return True
        return False

    def covered(self, p: str) -> bool:
        """p is (inside) something another area already reports."""
        p = _n(p)
        return any(p == c_ or p.startswith(c_ + "/") for c_ in self.claimed)

    def pretty(self, ident: str) -> str:
        apps = getattr(self, "apps", None)
        return getattr(apps, "names", {}).get(ident.lower(), ident)

    def running(self, *idents: str) -> str:
        names = self.proc.names
        for ident in idents:
            if not ident:
                continue
            low = ident.lower()
            if low in self.proc.flatpak_ids or low in names or low[:15] in names:
                return self.pretty(ident)
            if "." in low:
                last = low.rsplit(".", 1)[-1]
                if len(last) >= 5 and last not in GENERIC_TOKENS and last in names:
                    return self.pretty(ident)
            nm = alnum(ident)
            if len(nm) >= 3 and nm in self.run_norm:
                return self.pretty(ident)
        return ""

    def walk(self) -> HomeWalk:
        if self._walk is None:
            self._walk = HomeWalk(self.opts.large_mb, self.opts.dupe_mb)
            self.unreadable += self._walk.unreadable
        return self._walk

# =============================================================================
# Scanners
# =============================================================================

def _gl(*parts: str) -> List[str]:
    """glob below HOME-derived folders without treating their names as patterns."""
    return sorted(glob.glob(os.path.join(glob.escape(parts[0]), *parts[1:])))


def _lex(paths) -> List[str]:
    return [p for p in paths if os.path.lexists(p)]


# ---------------------------------------------------------------- Trash


def _deleted_at(trash: str, name: str) -> float:
    """When an item was trashed (DeletionDate of its .trashinfo); falls back to the file's own date."""
    try:
        with open(os.path.join(trash, "info", name + ".trashinfo"), "r", errors="replace") as fh:
            m = re.search(r"^DeletionDate=(\S+)", fh.read(10000), re.M)
        return time.mktime(time.strptime(m.group(1)[:19], "%Y-%m-%dT%H:%M:%S"))
    except (OSError, AttributeError, ValueError, OverflowError):
        return mtime(os.path.join(trash, "files", name))


def scan_trash(ctx: Ctx) -> List[Finding]:
    dirs = [d for d in trash_dirs() if isdir(d)]
    ctx.claim(TRASH_HOME, *dirs)
    counts = [len(listdir(os.path.join(d, "files"))) + len(listdir(os.path.join(d, "expunged"))) for d in dirs]
    used = [d for d, n in zip(dirs, counts) if n]
    if not used:
        return []
    other = len([d for d in used if d != TRASH_HOME])
    desc = "%d item(s) you already deleted" % sum(counts)
    if other:
        desc += " (+ Trash on %d other drive(s))" % other
    newest, repos = [], 0
    for d in used:
        for n in listdir(os.path.join(d, "files")):
            newest.append((_deleted_at(d, n), n))
            repos += _trash_repo(os.path.join(d, "files", n))
    newest.sort(reverse=True)
    if newest:
        desc += ". Most recently deleted: %s" % trunc(", ".join(n for _, n in newest[:5]), 150)
    if repos:
        desc += ". %d item(s) holding a git repository are kept" % repos
    # REVIEW, not RECOMMENDED: other cleanups (and you) put things here on purpose; emptying is permanent
    return [mk("trash", "Empty the Trash", REV, desc + ".", paths=used, action=ACT_EMPTY_TRASH, keep_zero=True,
               impact="Permanent: items in the Trash cannot be recovered afterwards. Look at the Trash first.")]


# ---------------------------------------------------------------- Caches

CACHE_SKIP = ("clean_linux", "gnome-keyring", "keyring", "kwallet", "claude-cli-nodejs", "codex", "gitstatus",
              "ibus", "ibus-table", "tracker3", "p10k-*", "event-sound-cache*", "evolution")


def scan_caches(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    small: List[str] = []
    for n in listdir(XDG_CACHE):
        p = os.path.join(XDG_CACHE, n)
        if ctx.is_claimed(p) or not isdir(p) or any(fnmatch.fnmatch(n, pat) for pat in CACHE_SKIP):
            continue
        after = "The app may be a little slower the first time."
        if n != "thumbnails" and ctx.apps.owner(n) == "orphan":
            f = mk("caches", "Cache: %s (app not installed)" % n, REC,
                   "Cache of an app that is no longer installed.", paths=[p], owners=[n], impact=after)
        else:
            f = mk("caches", "Cache: %s" % n, REC, "Cache files the app re-creates automatically.",
                   paths=children(p), location=p, owners=[n], impact=after)
        if n == "thumbnails":
            f.reason = "Thumbnail previews of pictures/videos (incl. `fail/` records)."
            f.impact = "Thumbnails are regenerated when you browse folders."
        if f.size >= 5e6 or (f.paths and ctx.running(*f.owners)):
            out.append(f)
        elif f.size > 0:
            small += f.paths
    if small:
        out.append(mk("caches", "Other small caches", REC, "Cache files the apps re-create automatically.",
                      paths=small, location=XDG_CACHE, impact="Re-created when needed."))
    return out


# ---------------------------------------------------------------- Logs

ROTATED_RE = re.compile(r"(\.(gz|bz2|xz|zip|old|bak)|\.\d+(\.(gz|bz2|xz))?)$")


def _user_log_dirs() -> List[Tuple[str, str, str]]:
    """(app name, log folder, running-check id)."""
    res = []
    for d in _gl(XDG_STATE, "*", "log*"):
        app = os.path.basename(os.path.dirname(d))
        res.append((app, d, app))
    for d in _gl(XDG_CONFIG, "*", "logs"):
        app = os.path.basename(os.path.dirname(d))
        res.append((app, d, app))
    for d in _gl(VAR_APP, "*", "data", "*", "logs"):
        app = d[len(VAR_APP) + 1:].split(os.sep)[0]
        res.append((app, d, app))
    return res


# agents keep their own history; their logs are left alone wherever they are
AGENT_NAMES = {"claude", "claude-cli-nodejs", "codex", "opencode", "copilot", "github-copilot", "gemini",
               "junie", "cline", "cagent"}


def _old(p: str, days: float) -> bool:
    return newest_mtime(p, depth=2) <= NOW - days * DAY


def scan_logs(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    mine = {LOG_DIR, j(XDG_STATE, "clean_linux")}
    ctx.claim(*mine)
    after = "Past log messages are gone; apps keep writing new ones."
    groups: Dict[Tuple[str, str], List[str]] = defaultdict(list)
    for app, d, ident in _user_log_dirs():
        if d in mine or os.path.dirname(d) in mine or not isdir(d) or app.lower() in AGENT_NAMES:
            continue
        groups[(app, ident)] += [x for x in children(d) if _old(x, 2) and not ctx.is_claimed(x)
                                 and not in_protected_tree(x)]
    xorg = [p for p in _gl(XDG_DATA, "xorg", "*.log.old") + _gl(XDG_DATA, "xorg", "Xorg.*.log")
            if os.path.isfile(p) and age_days(p) > 1]
    xse = j(HOME, ".xsession-errors.old")
    if os.path.isfile(xse):
        xorg.append(xse)
    groups[("X session", "")] += xorg
    small: List[str] = []
    for (app, ident), paths in sorted(groups.items()):
        if not paths:
            continue
        f = mk("logs", "Logs: %s" % app, REC, "Log files older than two days; only useful for troubleshooting.",
               paths=paths, owners=[ident] if ident else [], impact=after)
        ctx.claim(*paths)
        if f.size >= 10e6 or (ident and ctx.running(ident)):
            out.append(f)
        else:
            small += paths
    if small:
        out.append(mk("logs", "App logs (small)", REC, "Old log files of apps and background services.",
                      paths=small, impact=after))
    # rotated system logs
    rot: List[str] = []
    for dirpath, dirnames, filenames in os.walk("/var/log"):
        if dirpath.count(os.sep) - "/var/log".count(os.sep) >= 2:
            dirnames[:] = []
        rot += [j(dirpath, fn) for fn in filenames if ROTATED_RE.search(fn) and _regular_file(j(dirpath, fn))]
    if rot and sum(du(p) for p in rot) > 1e6:
        out.append(mk("logs", "Rotated/archived system logs (/var/log)", REC,
                      "Compressed and numbered old copies of system logs.", paths=rot, location="/var/log",
                      sudo=True, impact="Older log history is gone; current logs are untouched."))
    out += _journal_finding(ctx)
    # crash reports
    crash = [j("/var/crash", n) for n in listdir("/var/crash") if n.endswith((".crash", ".upload", ".uploaded"))]
    crash = [p for p in crash if _regular_file(p)]
    why = "Crash dumps; only useful when reporting a bug."
    own = [p for p in crash if os.lstat(p).st_uid == UID]
    for title, paths, sudo in (("Crash reports (yours)", own, False),
                               ("Crash reports (system)", [p for p in crash if p not in own], True),
                               ("Core dumps", [j("/var/lib/systemd/coredump", n)
                                               for n in listdir("/var/lib/systemd/coredump")], True)):
        paths = [p for p in paths if _regular_file(p)]
        if paths:
            out.append(mk("logs", title, REC, why, paths=paths, sudo=sudo, keep_zero=True))
    return out


def _journal_finding(ctx: Ctx) -> List[Finding]:
    rc, o, _ = run(["journalctl", "--disk-usage"], 30)
    m = re.search(r"take up\s+([\d.]+)\s*([KMGT]?)", o)
    if rc != 0 or not m or not os.path.isdir("/var/log/journal"):
        return []
    used = int(float(m.group(1)) * 1024 ** " KMGT".index(m.group(2) or " "))
    mb = max(1, ctx.opts.journal_mb)
    target = mb * 1024 * 1024
    if used <= target:
        return []
    return [mk("logs", "Systemd journal (keep %d MB)" % mb, REC,
               "System log database; older entries beyond %d MB are removed." % mb, size=used - target, est=True,
               action=ACT_CMD, sudo=True, cmds=[["journalctl", "--vacuum-size=%dM" % mb]],
               location="/var/log/journal",
               impact="You can no longer read log entries older than the kept size.")]


# ---------------------------------------------------------------- Temp

TEMP_SKIP_PREFIX = ("com.apple.", "tmux-", "ssh-", "vscode-", ".X", "screen", "TemporaryItems",
                    "Cleanup At Startup", "powerlog", "itunescloudd", "launchd", "claude", "zsh",
                    "node-compile-cache", "codex", "gemini", "boost_interprocess", "KSOutOfProcessFetcher",
                    "systemd-private-", ".ICE", ".XIM", ".font-unix", "gdm", "pulse-", "dbus-",
                    "snap-private-tmp", "flatpak-", "lima", "colima", "tracker", "mozilla", "brave",
                    ".org.chromium", "lmstudio", "jetbrains", "idea", "pyright", "hsperfdata_", "clean_linux")

def _has_socket(p: str) -> bool:
    if not isdir(p):
        return False
    try:
        with os.scandir(p) as it:
            for e in it:
                try:
                    m = e.stat(follow_symlinks=False).st_mode
                    if stat.S_ISSOCK(m) or stat.S_ISFIFO(m):
                        return True
                except OSError:
                    continue
    except OSError:
        return False
    return False


def _stale_temp(d: str, min_days: float) -> List[str]:
    out = []
    for p in children(d):
        n = os.path.basename(p)
        if n.startswith(TEMP_SKIP_PREFIX) or n.endswith((".sock", ".socket", ".lock", ".pid")):
            continue
        try:
            st = os.lstat(p)
        except OSError:
            continue
        if stat.S_ISSOCK(st.st_mode) or stat.S_ISFIFO(st.st_mode) or st.st_uid != UID:
            continue
        if _has_socket(p) or newest_mtime(p, depth=2) > NOW - min_days * DAY:
            continue
        out.append(p)
    return out


def scan_temp(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    for d in ("/tmp", "/var/tmp"):
        paths = [p for p in _stale_temp(d, 3) if not ctx.is_claimed(p)]
        if paths:
            out.append(mk("temp", "Stale files in %s (yours)" % d, REC,
                          "Temporary files you own that nothing touched for 3+ days.", paths=paths, location=d,
                          impact="Temporary files are not expected to survive anyway."))
    return out


# ---------------------------------------------------------------- Browsers

# display name, profile folder relative to ~/.config (and ~/.cache), flatpak id, command names
CHROMIUM_BROWSERS = [
    ("Brave", "BraveSoftware/Brave-Browser", "com.brave.Browser", ["brave", "brave-browser"]),
    ("Brave Beta", "BraveSoftware/Brave-Browser-Beta", "com.brave.Browser", ["brave-browser-beta", "brave-beta"]),
    ("Brave Nightly", "BraveSoftware/Brave-Browser-Nightly", "com.brave.Browser",
     ["brave-browser-nightly", "brave-nightly"]),
    ("Google Chrome", "google-chrome", "com.google.Chrome", ["google-chrome", "google-chrome-stable"]),
    ("Chromium", "chromium", "org.chromium.Chromium", ["chromium", "chromium-browser"]),
    ("Microsoft Edge", "microsoft-edge", "com.microsoft.Edge", ["microsoft-edge", "microsoft-edge-stable"]),
    ("Vivaldi", "vivaldi", "com.vivaldi.Vivaldi", ["vivaldi", "vivaldi-stable"]),
    ("Opera", "opera", "com.opera.Opera", ["opera", "opera-stable"]),
]
CHROMIUM_PROFILE_CACHES = ["Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
                           "DawnWebGPUCache", "GraphiteDawnCache", "GrShaderCache", "ShaderCache",
                           "Service Worker/CacheStorage", "Service Worker/ScriptCache",
                           "Application Cache", "Media Cache"]
CHROMIUM_PROFILE_CACHES += ["GPUPersistentCache"]
CHROMIUM_ROOT_CACHES = ["GrShaderCache", "ShaderCache", "GraphiteDawnCache", "component_crx_cache",
                        "extensions_crx_cache", "Crashpad/completed", "Crashpad/pending",
                        "BrowserMetrics", "Snapshots", "SwReporter", "Webstore Downloads"]
CHROMIUM_AI = ["OptGuideOnDeviceModel", "optimization_guide_model_store", "OnDeviceHeadSuggestModel",
               "screen_ai", "OptGuideOnDeviceClassifierModel"]
CHROMIUM_ROOT_CACHES += ["Crash Reports/completed", "Crash Reports/pending", "GPUPersistentCache",
                         "DawnGraphiteCache", "DawnWebGPUCache"]
FIREFOX_PROFILE_CACHES = ["cache2", "startupCache", "shader-cache", "OfflineCache", "thumbnails",
                          "crashes", "minidumps", "datareporting/archived", "saved-telemetry-pings"]

BROWSER_AFTER = "Sites load a little slower the first time. Logins, history, bookmarks and passwords are NOT touched."


def _browser_installed(ctx: Ctx, cmds: List[str]) -> bool:
    return ctx.apps.degraded or any(c_ in ctx.apps.cli or shutil.which(c_) for c_ in cmds)


def _chromium_cache_paths(profile: str, cache: str) -> List[str]:
    cpaths: List[str] = children(cache) if isdir(cache) else []
    for prof in listdir(profile):
        pp = os.path.join(profile, prof)
        if not isdir(pp) or not (os.path.isfile(os.path.join(pp, "Preferences"))
                                 or prof == "Default" or prof.startswith("Profile ")):
            continue
        for sub in CHROMIUM_PROFILE_CACHES:
            if isdir(os.path.join(pp, sub)):
                cpaths += children(os.path.join(pp, sub))
    for sub in CHROMIUM_ROOT_CACHES:
        p = os.path.join(profile, sub)
        if isdir(p):
            cpaths += children(p)
    return cpaths


def _firefox_profiles(root: str) -> List[str]:
    found = [os.path.join(root, n) for n in listdir(root) if os.path.isfile(os.path.join(root, n, "prefs.js"))]
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False)
        cp.read(os.path.join(root, "profiles.ini"), encoding="utf-8")
        for sec in cp.sections():
            rel = cp[sec].get("path", "")
            if sec.lower().startswith("profile") and rel and not os.path.isabs(rel) and ".." not in rel:
                p = os.path.join(root, rel)
                if isdir(p) and p not in found:
                    found.append(p)
    except (configparser.Error, OSError, UnicodeError):
        pass
    return found


def _firefox_cache_paths(roots: List[str], caches: List[str]) -> List[str]:
    cpaths: List[str] = []
    for base in [p for r in roots for p in _firefox_profiles(r)] + \
                [os.path.join(c_, n) for c_ in caches for n in listdir(c_)]:
        for sub in FIREFOX_PROFILE_CACHES:
            if isdir(os.path.join(base, sub)):
                cpaths += children(os.path.join(base, sub))
    for r in roots:
        cpaths += children(os.path.join(r, "Crash Reports"), exclude=("InstallTime", "events"))
    return cpaths


def _leftover_browser(ctx: Ctx, name: str, cpaths: List[str], roots: List[str], location: str) -> List[Finding]:
    out = []
    # something still writes to this profile (History, Cookies ...): it is not a leftover
    used = any(isdir(os.path.join(r, sub)) and newest_mtime(os.path.join(r, sub), depth=1) > NOW - 30 * DAY
               for r in roots for sub in ("Default", "."))
    if cpaths:
        out.append(mk("browsers", "%s — %s" % (name, "cache of a profile in use by another program" if used
                                                  else "(not installed) leftover cache"),
                      REV if used else REC,   # an unknown program may be running on it right now
                      "Cache folders of a %s that is %s." % (name, "not found as an installed app, but its profile "
                                                             "was used in the last 30 days" if used
                                                             else "not installed any more"),
                      paths=cpaths, location=location, impact="Only cache files are removed; the profile stays."))
    note = " (Brave runs as a Flatpak with its own profile in ~/.var/app)" \
        if name.startswith("Brave") and "com.brave.Browser" in (ctx.flatpak or {}) else ""
    if used:
        out.append(mk("browsers", "%s — profile in use by another program" % name, KEEP,
                      "%s is not installed natively%s, yet its profile (History, Cookies ...) was written in the "
                      "last 30 days, so some program still uses it. It holds bookmarks, history, saved passwords "
                      "and cookies. clean_linux will not remove it; find out what uses it before touching it."
                      % (name, note), paths=roots, action=ACT_NONE, location=roots[0],
                      impact="Nothing is changed."))
        return out
    out.append(mk("browsers", "%s — leftover profile (browser not installed)" % name, KEEP,
                  "%s is not installed natively%s. This old profile still holds bookmarks, history, saved "
                  "passwords and cookies, so clean_linux will not remove it." % (name, note),
                  paths=roots, action=ACT_NONE, location=roots[0],
                  impact="To remove it yourself: export anything you need, then move the folder to the Trash "
                         "in Files."))
    return out


def scan_browsers(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    flat = ctx.flatpak or {}
    for name, rel, fid, cmds in CHROMIUM_BROWSERS:
        native = (j(XDG_CONFIG, rel), j(XDG_CACHE, rel))
        fp = (j(VAR_APP, fid, "config", rel), j(VAR_APP, fid, "cache", rel))
        for is_fp, (profile, cache) in ((False, native), (True, fp)):
            if not (isdir(profile) or isdir(cache)):
                continue
            if is_fp and fid not in flat:
                continue      # uninstalled Flatpak data belongs to the Flatpak area
            ctx.claim(profile, cache)
            cpaths = _chromium_cache_paths(profile, cache)
            if not is_fp and not _browser_installed(ctx, cmds):
                if isdir(profile):
                    out += _leftover_browser(ctx, name, cpaths, [profile], profile)
                elif cpaths:
                    out.append(mk("browsers", "%s (not installed) — leftover cache" % name, REC,
                                  "Cache of a browser that is not installed.", paths=cpaths, location=cache))
                continue
            label = name + (" (Flatpak)" if is_fp else "")
            owners = ([fid] if is_fp else []) + cmds
            if cpaths:
                out.append(mk("browsers", "%s — browsing cache" % label, REC,
                              "Temporary copies of websites, scripts, images and GPU shaders, crash dumps and "
                              "update leftovers. Rebuilt automatically as you browse.",
                              paths=cpaths, location=profile, owners=owners, impact=BROWSER_AFTER))
            mpaths = _lex(j(profile, m) for m in CHROMIUM_AI)
            if mpaths:
                out.append(mk("browsers", "%s — on-device AI / optimization models" % label, REV,
                              "Machine-learning models downloaded by the browser. Downloaded again only if a "
                              "feature needs them.", paths=mpaths, location=profile, owners=owners,
                              impact="The browser may download them again."))
    fid = "org.mozilla.firefox"
    nroots = [j(HOME, ".mozilla", "firefox"), j(XDG_CONFIG, ".mozilla", "firefox")]
    ncache = [j(XDG_CACHE, "mozilla", "firefox")]
    froots = [j(VAR_APP, fid, ".mozilla", "firefox"), j(VAR_APP, fid, "config", "mozilla", "firefox")]
    fcache = [j(VAR_APP, fid, "cache", "mozilla", "firefox")]
    for is_fp, roots, caches in ((False, nroots, ncache), (True, froots, fcache)):
        have = [r for r in roots if isdir(r)]
        if not have and not any(isdir(c_) for c_ in caches):
            continue
        if is_fp and fid not in flat:
            continue
        ctx.claim(*roots + caches)
        cpaths = _firefox_cache_paths(have, caches)
        if not is_fp and not _browser_installed(ctx, ["firefox", "firefox-esr"]):
            tops = [p for p in (j(HOME, ".mozilla"), j(XDG_CONFIG, ".mozilla")) if isdir(p)]
            ctx.claim(*tops)
            if tops:
                out += _leftover_browser(ctx, "Firefox", cpaths, tops, tops[0])
            continue
        if cpaths:
            out.append(mk("browsers", "Firefox%s — browsing cache & crash reports" % (" (Flatpak)" if is_fp else ""),
                          REC, "Web cache, startup/shader caches, thumbnails and crash reports.", paths=cpaths,
                          location=(have or caches)[0], owners=([fid] if is_fp else []) + ["firefox"],
                          impact=BROWSER_AFTER))
    return out


# ---------------------------------------------------------------- App internal caches

VERSIONISH = re.compile(r"^v?\d+(\.\d+)+([._+-][A-Za-z0-9._+-]*)?$")
WALK_SKIP = {"node_modules", ".git", "Cache", "Code Cache", "IndexedDB", "Local Storage", "Session Storage",
             "databases", "extensions", "Extensions", "vm_bundles", "Partitions", "GPUCache", "blob_storage"}

GENERIC_CACHE_NAMES = {"Cache", "Caches", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache",
                       "DawnWebGPUCache", "GraphiteDawnCache", "GrShaderCache", "ShaderCache",
                       "GPUPersistentCache", "CachedData", "Crashpad", "logs", "Logs",
                       "component_crx_cache", "extensions_crx_cache", "Service Worker"}
APP_WALK_SKIP = WALK_SKIP - {"Partitions", "Cache", "Code Cache", "GPUCache"} | {
    "claude-code", "git-worktrees", "scratch-workspaces", "local-agent-mode-sessions", "Backups",
    "backups", "Projects", "projects", "Documents", "Library", "plugins", "Plugins", "bundles",
    "resources", "Resources", "lib", "bin", "app", "runtime", "jbr", "packages", "versions"}
APP_WALK_SKIP = APP_WALK_SKIP | {".git"}


def _app_cache_paths(base: str, maxdepth: int = 4) -> List[str]:
    res: List[str] = []
    for dirpath, dirnames, _ in os.walk(base):
        depth = dirpath[len(base):].count(os.sep)
        keep = []
        for d in dirnames:
            p = os.path.join(dirpath, d)
            if os.path.islink(p) or d.endswith((".asar",)):
                continue
            if d in ("Crashpad", "Crash Reports"):
                res += children(os.path.join(p, "completed")) + children(os.path.join(p, "pending"))
            elif d in GENERIC_CACHE_NAMES:
                if d == "Service Worker":
                    res += children(os.path.join(p, "CacheStorage")) + children(os.path.join(p, "ScriptCache"))
                elif d in ("logs", "Logs"):
                    res += children(p, min_age_days=2)
                else:
                    res += children(p)
            elif d not in APP_WALK_SKIP:
                keep.append(d)
        dirnames[:] = keep if depth < maxdepth else []
    return res


CLAUDE_OWNERS = ["claude-desktop", "Claude", "com.anthropic.Claude"]


def scan_appcache(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    after = "The app may start a little slower once. Your data and settings are not touched."
    small: List[str] = []
    claude = j(XDG_CONFIG, "Claude")
    for base in (XDG_CONFIG, XDG_DATA):
        for n in listdir(base):
            p = j(base, n)
            if not isdir(p) or ctx.covered(p):
                continue
            is_claude = p == claude
            if not is_claude and (in_protected_tree(p) or ctx.apps.owner(n) in ("system", "orphan")):
                continue
            paths = [x for x in _app_cache_paths(p) if not ctx.is_claimed(x)]
            if is_claude:
                paths = [x for x in paths if is_safe(x)[0]]
            if not paths:
                continue
            f = mk("appcache", "Claude — internal caches" if is_claude else
                   "%s — internal caches, crash dumps & old logs" % n, REC,
                   "Chromium/Electron caches, GPU shader caches, crash dumps and old logs the app recreates "
                   "by itself.", paths=paths, location=p, owners=CLAUDE_OWNERS if is_claude else [n],
                   impact=after)
            if is_claude or f.size >= 1e6 or ctx.running(n):
                out.append(f)
            else:
                small += paths
    # Flatpak sandbox caches
    for app_id in listdir(VAR_APP):
        top = j(VAR_APP, app_id)
        if app_id not in (ctx.flatpak or {}) or not isdir(top) or ctx.covered(top):
            continue
        cand: List[str] = []
        cache = j(top, "cache")
        if isdir(cache):
            for x in children(cache):
                if os.path.basename(x) == "tmp" and isdir(x):
                    cand += children(x, min_age_days=2)
                else:
                    cand.append(x)
        cand += _app_cache_paths(j(top, "config"), maxdepth=4)
        paths = []
        for x in cand:
            if ctx.is_claimed(x) or _has_socket(x):
                continue
            try:
                m = os.lstat(x).st_mode
            except OSError:
                continue
            if not (stat.S_ISSOCK(m) or stat.S_ISFIFO(m)):
                paths.append(x)
        if not paths:
            continue
        name = ctx.pretty(app_id)
        f = mk("appcache", "%s (Flatpak) — app caches" % name, REC,
               "Cache folders inside this app's sandbox; re-created when needed.", paths=paths, location=top,
               owners=[app_id], freeable=True, impact=after)
        if f.size >= 1e6 or ctx.running(app_id):
            out.append(f)
        else:
            small += paths
    if small:
        out.append(mk("appcache", "Other apps — small caches", REC, "Small caches of various apps.", paths=small,
                      impact=after))
    return out

# ---------------------------------------------------------------- Code editors

# display, config folder under ~/.config, dot folder, flatpak id, command
EDITORS = [
    ("VS Code", "Code", ".vscode", "com.visualstudio.code", "code"),
    ("VS Code Insiders", "Code - Insiders", ".vscode-insiders", "com.visualstudio.code.insiders", "code-insiders"),
    ("VSCodium", "VSCodium", ".vscode-oss", "com.vscodium.codium", "codium"),
    ("Cursor", "Cursor", ".cursor", "", "cursor"),
    ("Windsurf", "Windsurf", ".windsurf", "", "windsurf"),
    ("Antigravity", "Antigravity", ".antigravity", "", "antigravity"),
    ("Kiro", "Kiro", ".kiro", "", "kiro"),
    ("Trae", "Trae", ".trae", "", "trae"),
]
EDITOR_CACHES = ["Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache",
                 "GraphiteDawnCache", "GrShaderCache", "ShaderCache", "CachedProfilesData",
                 "Service Worker/CacheStorage", "Service Worker/ScriptCache", "Crashpad/completed",
                 "Crashpad/pending"]


def _ext_manifest(extdir: str) -> Tuple[Optional[Set[str]], Set[str]]:
    data = read_json(os.path.join(extdir, "extensions.json"))
    if not isinstance(data, list) or not data:
        return None, set()
    dirs: Set[str] = set()
    ids: Set[str] = set()
    for e in data:
        if not isinstance(e, dict):
            continue
        ident = (e.get("identifier") or {}).get("id")
        if ident:
            ids.add(str(ident).lower())
        rel = e.get("relativeLocation")
        if not rel:
            loc = e.get("location")
            if isinstance(loc, dict):
                rel = os.path.basename(str(loc.get("path") or loc.get("fsPath") or "").rstrip("/"))
            elif isinstance(loc, str):
                rel = os.path.basename(loc.rstrip("/"))
        if rel:
            dirs.add(str(rel))
    return (dirs or None), ids


def _builtin_ext_ids(command: str, fid: str) -> Set[str]:
    out: Set[str] = set()
    bases = ["/usr/share/%s/resources/app/extensions" % command, "/opt/%s/resources/app/extensions" % command]
    if fid:
        for inst in ("/var/lib/flatpak", os.path.join(XDG_DATA, "flatpak")):
            bases += glob.glob(os.path.join(inst, "app", fid, "current", "active", "files", "*",
                                            "resources", "app", "extensions"))
    for base in bases:
        for n in listdir(base):
            pj = read_json(os.path.join(base, n, "package.json"))
            if isinstance(pj, dict) and pj.get("name"):
                out.add(("%s.%s" % (pj.get("publisher", "vscode"), pj["name"])).lower())
    return out


def scan_editors(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    for name, sup_name, dot, fid, command in EDITORS:
        sups = [j(XDG_CONFIG, sup_name)] + ([j(VAR_APP, fid, "config", sup_name)] if fid else [])
        extdir = j(HOME, dot, "extensions")
        sups = [s for s in sups if isdir(s)]
        if not sups and not isdir(extdir):
            continue
        owners = ([fid] if fid else []) + [sup_name, name, command]
        installed_ids: Set[str] = set()
        if isdir(extdir):
            ctx.claim(extdir)
            dirs, installed_ids = _ext_manifest(extdir)
            obsolete = read_json(j(extdir, ".obsolete"))
            obsolete = obsolete if isinstance(obsolete, dict) else {}
            left = []
            entries = [n for n in listdir(extdir) if not n.startswith(".") and isdir(j(extdir, n))]
            if dirs is not None:
                left = [n for n in entries if n not in dirs or n in obsolete]
            else:
                groups: Dict[str, List[str]] = defaultdict(list)
                for n in entries:
                    m = re.match(r"^(.+?)-(\d+\.\d+\.\d+[^/]*)$", n)
                    if m:
                        groups[m.group(1) + re.sub(r"^[\d.]+", "", m.group(2))].append(n)
                for g in groups.values():
                    if len(g) > 1:
                        g.sort(key=parse_version, reverse=True)
                        left += g[1:]
                left += [n for n in entries if n in obsolete and n not in left]
            lp = [j(extdir, n) for n in left if age_days(j(extdir, n)) >= 1]
            if lp:
                out.append(mk("editors", "%s — old / uninstalled extension versions (%d)" % (name, len(lp)), REC,
                              "Extension folders that %s no longer uses (replaced by newer versions or "
                              "uninstalled)." % name, paths=lp, location=extdir, owners=owners))
        for sup in sups:
            ctx.claim(sup)
            vsix = j(sup, "CachedExtensionVSIXs")
            if isdir(vsix):
                out.append(mk("editors", "%s — cached extension installers (VSIX)" % name, REC,
                              "Copies of downloaded extension packages; only used to re-install.",
                              paths=children(vsix), location=vsix, owners=owners,
                              impact="Re-installing an extension downloads it again."))
            cp: List[str] = []
            for sub in EDITOR_CACHES:
                cp += children(j(sup, sub))
            cp += children(j(sup, "logs"), min_age_days=1)
            if cp:
                out.append(mk("editors", "%s — caches, crash dumps & old logs" % name, REC,
                              "Chromium/Electron caches and old session logs of the editor.", paths=cp,
                              location=sup, owners=owners,
                              impact="Rebuilt automatically; nothing about your settings changes."))
            cd = j(sup, "CachedData")
            builds = sorted([p for p in children(cd) if isdir(p)], key=mtime, reverse=True)
            if len(builds) > 1:
                out.append(mk("editors", "%s — engine caches of previous versions" % name, REC,
                              "Compiled-code caches of %d older releases (newest is kept)." % (len(builds) - 1),
                              paths=builds[1:], location=cd, owners=owners))
            ws = j(sup, "User", "workspaceStorage")
            orphans = []
            for d in children(ws):
                data = read_json(j(d, "workspace.json"))
                if not isinstance(data, dict):
                    continue
                uri = data.get("folder") or data.get("workspace")
                if not isinstance(uri, str) or not uri.startswith("file://"):
                    continue
                path = urllib.parse.unquote(urllib.parse.urlparse(uri).path)
                if path and not path.startswith(("/media/", "/mnt/", "/run/media/")) and not os.path.exists(path):
                    orphans.append(d)
            if orphans:
                out.append(mk("editors", "%s — state of %d deleted/moved projects" % (name, len(orphans)), REC,
                              "Workspace state (open tabs, search history, extension data) for project folders "
                              "that no longer exist on disk.", paths=orphans, location=ws, owners=owners))
            builtin = _builtin_ext_ids(command, fid)
            if installed_ids and builtin:
                for d in children(j(sup, "User", "globalStorage")):
                    n = os.path.basename(d).lower()
                    if not isdir(d) or "." not in n or n in installed_ids or n in builtin:
                        continue
                    if n.startswith(("vscode.", "ms-vscode.", "github.copilot")) or du(d) < 200_000:
                        continue
                    out.append(mk("editors", "%s — data of removed extension '%s'" % (name, os.path.basename(d)),
                                  REV, "Saved data of an extension that is no longer installed (may contain its "
                                  "history, e.g. AI chat tasks).", paths=[d], owners=owners, action=ACT_TRASH))
    return out


# ---------------------------------------------------------------- Developer tools

def _keep_newest_versions(parent: str, keep: int = 1, pattern=None) -> List[str]:
    vers = [p for p in children(parent) if isdir(p) and (pattern is None or re.match(pattern, os.path.basename(p)))]
    if len(vers) <= keep:
        return []
    vers.sort(key=lambda p: (parse_version(os.path.basename(p)), mtime(p)), reverse=True)
    return vers[keep:]


JB_OWNERS = ["com.jetbrains.intellij", "idea", "IntelliJ IDEA", "pycharm", "webstorm", "goland", "clion"]
JB_DIR_RE = re.compile(r"^([A-Za-z]+?)(\d{4}\.\d+)$")
LMS_OWNERS = ["ai.lmstudio.lm-studio", "lm-studio", "lmstudio"]


def scan_dev(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    H = HOME
    j = os.path.join
    C = XDG_CACHE

    def add(title, paths, rec, reason, impact="", owners=None, action=ACT_DELETE, min_size=100_000,
            cmds=None, size=None):
        paths = [p for p in paths if os.path.lexists(p) and not ctx.is_claimed(p)]
        if not paths and not cmds:
            return
        if cmds:
            f = mk("dev", title, rec, reason, size=size or 0, impact=impact, owners=owners or [],
                   action=ACT_CMD, cmds=cmds, keep_zero=True)
            out.append(f)
            return
        f = mk("dev", title, rec, reason, paths=paths, impact=impact, owners=owners or [], action=action)
        for p in paths:
            ctx.claim(p)
        if f.size >= min_size:
            out.append(f)

    redl = "Downloaded again automatically when a project needs it."
    slow = "Kept as REVIEW: rebuilding needs internet and can take long."
    # JavaScript
    add("npm cache", [j(H, ".npm", "_cacache")], REC, "Downloaded npm package tarballs.", redl, owners=["npm"])
    add("npm logs", [j(H, ".npm", "_logs")], REC, "Debug logs from npm runs.")
    add("npx cache", [j(H, ".npm", "_npx")], REC, "Packages fetched by npx.", redl, owners=["npx"])
    add("Yarn cache", [j(C, "yarn"), j(H, ".yarn", "berry", "cache")], REC, "Downloaded Yarn packages.", redl)
    pnpm_store = [p for p in (j(XDG_DATA, "pnpm", "store"), j(H, ".pnpm-store")) if isdir(p)]
    if pnpm_store and shutil.which("pnpm"):
        add("pnpm store — unreferenced packages", [], REC, "Packages no project references any more.",
            cmds=[["pnpm", "store", "prune"]])
        ctx.claim(*pnpm_store)
    elif pnpm_store:
        add("pnpm store", pnpm_store, REV, "Content-addressed package store.", redl)
    add("Bun cache", [j(H, ".bun", "install", "cache")], REC, "Downloaded Bun packages.", redl)
    add("Deno cache", [j(C, "deno")], REC, "Downloaded Deno modules.", redl)
    add("node-gyp / Electron caches", [j(C, "node-gyp"), j(C, "electron"), j(C, "electron-builder"),
                                       j(H, ".electron-gyp")], REC,
        "Downloaded headers and binaries for native builds.", redl)
    add("NVM download cache", [j(H, ".nvm", ".cache")], REC, "Node.js installer tarballs already installed.")
    # Python
    add("pip cache", [j(C, "pip")], REC, "Downloaded Python wheels.", redl, owners=["pip", "pip3"])
    add("pipenv cache", [j(C, "pipenv")], REC, "Downloaded packages for pipenv.", redl)
    add("Poetry cache", [j(C, "pypoetry", "cache"), j(C, "pypoetry", "artifacts")], REC,
        "Downloaded packages for Poetry.", redl)
    add("Poetry virtualenvs", [j(C, "pypoetry", "virtualenvs")], REV,
        "Virtual environments Poetry created for your projects.", "Recreate with `poetry install`.")
    add("uv cache", [j(C, "uv")], REC, "uv's package cache.", redl, owners=["uv"])
    add("pipx download cache", [j(XDG_DATA, "pipx", ".cache")], REC, "Temporary environments of pipx run.", redl)
    if shutil.which("conda"):
        add("Conda package cache & tarballs", [], REC, "Unused package tarballs and caches.",
            cmds=[["conda", "clean", "--all", "-y"]])
    # Go / Rust / PHP
    if isdir(j(C, "go-build")):
        if shutil.which("go"):
            add("Go build cache", [], REC, "Compiled Go packages.", cmds=[["go", "clean", "-cache"]],
                size=du(j(C, "go-build")))
            ctx.claim(j(C, "go-build"))
        else:
            add("Go build cache", [j(C, "go-build")], REC, "Compiled Go packages.")
    add("Go module cache", [j(H, "go", "pkg", "mod")], REV, "Downloaded Go modules.", redl)
    add("Cargo registry & git caches", [j(H, ".cargo", "registry", "cache"), j(H, ".cargo", "registry", "src"),
                                        j(H, ".cargo", "git", "checkouts")], REC, "Downloaded/extracted crates.",
        redl, owners=["cargo"])
    add("Composer cache", [j(C, "composer")], REC, "Downloaded PHP packages.", redl)
    add("pre-commit cache", [j(C, "pre-commit")], REC, "Hook environments; rebuilt on next run.")
    # Java: everything under ~/.m2 and ~/.gradle is REVIEW
    m2 = j(H, ".m2", "repository")
    if isdir(m2):
        lu = [p for p in glob.glob(j(glob.escape(m2), "**", "*.lastUpdated"), recursive=True) if os.path.isfile(p)]
        add("Maven local repository", [m2], REV, "All downloaded Java dependencies. " + slow,
            "Downloaded again on the next build.")
        if lu:
            out.append(mk("dev", "Maven failed-download markers (*.lastUpdated)", REV,
                          "Markers of failed downloads that can block re-download. " + slow, paths=lu))
    add("Maven wrapper — old distributions", _keep_newest_versions(j(H, ".m2", "wrapper", "dists")), REV,
        "Older Maven versions downloaded by mvnw. " + slow)
    g = j(H, ".gradle")
    old = _keep_newest_versions(j(g, "wrapper", "dists"))
    names = ", ".join(os.path.basename(p).replace("gradle-", "").rsplit("-", 1)[0] for p in old)
    add("Gradle wrapper — old distributions", old, REV,
        "Gradle versions downloaded by gradlew; projects pinned to %s download it again. %s" % (names, slow),
        owners=["gradle"])
    add("Gradle — caches of old Gradle versions", _keep_newest_versions(j(g, "caches"), pattern=r"^\d+\.\d+"), REV,
        "Per-version caches of Gradle releases you no longer use. " + slow, owners=["gradle"])
    add("Gradle build cache", [j(g, "caches", "build-cache-1")], REV, "Cached task outputs. " + slow,
        "Next build is slower.", owners=["gradle"])
    add("Gradle dependency cache", [j(g, "caches", "modules-2")], REV, "Downloaded dependencies. " + slow, redl,
        owners=["gradle"])
    add("Gradle daemon logs (old versions)", _keep_newest_versions(j(g, "daemon")), REV,
        "Logs of old Gradle daemons. " + slow)
    add("Gradle temp files", [j(g, ".tmp")], REV, "Temporary files of Gradle. " + slow, owners=["gradle"])
    # Sonar, DJL, Tabnine
    add("SonarScanner cache", [j(H, ".sonar", "cache")], REC,
        "Analyzer plugins and a bundled JRE downloaded by SonarScanner; downloaded again on the next analysis.",
        owners=["sonar-scanner"])
    add("SonarScanner temp files", [j(H, ".sonar", "_tmp")], REC, "Leftover temporary files.")
    add("SonarLint/SonarQube for IDE storage", [j(H, ".sonarlint", "storage")], REV,
        "Rules & issues synced from SonarQube/SonarCloud; re-synced when connected mode is used.")
    add("DJL model/tokenizer cache", children(j(H, ".djl.ai")), REC,
        "Model/tokenizer download cache of DJL.", redl)
    add("Tabnine — old versions", _keep_newest_versions(j(H, ".tabnine"), pattern=r"^\d+(\.\d+)+$"), REC,
        "Older Tabnine engine versions (newest is kept).", owners=["tabnine", "TabNine"])
    # Android
    add("Android build caches", [j(H, ".android", "cache"), j(H, ".android", "build-cache")], REC, "Build caches.")
    add("Android emulator images (AVDs)", [j(H, ".android", "avd")], REV, "Virtual devices you created.")
    add("Android SDK system images", [j(H, "Android", "Sdk", "system-images")], REV,
        "Emulator OS images; re-download in SDK Manager.")
    add("Test-automation browsers (Playwright / Puppeteer / Selenium)",
        [j(C, "ms-playwright"), j(C, "puppeteer"), j(C, "selenium")], REV, "Browsers downloaded for tests.",
        "Re-installed by the test tool when needed.")
    # AI models
    for title, p in (("Hugging Face", j(C, "huggingface")), ("PyTorch", j(C, "torch")), ("Whisper", j(C, "whisper")),
                     ("Ollama", j(H, ".ollama", "models")), ("LM Studio downloads", j(C, "lm-studio"))):
        add("AI model cache: %s" % title, [p], REV, "Downloaded machine-learning models, often several GB.",
            "Downloaded again when a model is used.")
    for lms in lms_roots():
        models = j(lms, "models")
        for pub in listdir(models):
            for model in listdir(j(models, pub)):
                p = j(models, pub, model)
                if not isdir(p) or ctx.is_claimed(p):
                    continue
                files = sum(len(f_) for _, _, f_ in os.walk(p))
                out.append(mk("dev", "LM Studio model: %s" % model, REV,
                              "A model you downloaded in LM Studio (%d files)." % files, paths=[p],
                              action=ACT_TRASH, owners=LMS_OWNERS, freeable=True,
                              impact="Moved to Trash (empty it to free the space). Download it again from LM "
                                     "Studio's Discover tab if needed."))
        backends = j(lms, "extensions", "backends")
        engines = [p for p in children(backends) if isdir(p) and os.path.basename(p) != "vendor"]
        olds = [p for p in engines if _lms_backend_removable(p)]
        if olds:
            kept = ", ".join(os.path.basename(p).replace("llama.cpp-linux-x86_64-", "")
                             for p in engines if p not in olds)
            out.append(mk("dev", "LM Studio — old inference engines", REV,
                          "Older llama.cpp engine builds; LM Studio uses %s." % kept, paths=olds,
                          location=backends, owners=LMS_OWNERS, freeable=True,
                          impact="LM Studio can download an older engine again from its Runtime settings."))
        ctx.claim(lms)
    # Version managers
    nvm = j(H, ".nvm", "versions", "node")
    if isdir(nvm):
        keep: Set[str] = set()
        nb = shutil.which("node")
        if nb and under(os.path.realpath(nb), nvm):
            keep.add(os.path.realpath(nb)[len(nvm) + 1:].split("/")[0])
        try:
            alias = open(j(H, ".nvm", "alias", "default")).read().strip()
        except OSError:
            alias = ""
        vers = sorted([os.path.basename(p) for p in children(nvm) if isdir(p)], key=parse_version, reverse=True)
        if vers:
            keep.add(vers[0])
        if alias:
            a = alias.lstrip("v")
            for v in vers:
                if v.lstrip("v") == a or v.lstrip("v").startswith(a + "."):
                    keep.add(v)
                    break
        add("NVM — inactive Node.js versions", [j(nvm, v) for v in vers if v not in keep], REV,
            "Node.js versions that are neither active, default nor newest (%s kept)." % ", ".join(sorted(keep)),
            "Reinstall with `nvm install <version>` if a project needs it.")
    pyenv = j(H, ".pyenv", "versions")
    if isdir(pyenv):
        try:
            cur = {x.strip() for x in open(j(H, ".pyenv", "version")).read().split()}
        except OSError:
            cur = set()
        add("pyenv — Python versions not set as global", [p for p in children(pyenv) if os.path.basename(p) not in cur],
            REV, "Python versions installed with pyenv but not your global version.",
            "Projects with a .python-version file may need them.")
    # JetBrains current version caches
    groups_jb: Dict[str, List[str]] = defaultdict(list)
    for p in children(j(C, "JetBrains")):
        m = JB_DIR_RE.match(os.path.basename(p))
        if m:
            groups_jb[m.group(1)].append(p)
    cur_jb = [max(ps, key=lambda p: parse_version(os.path.basename(p))) for ps in groups_jb.values()]
    if cur_jb:
        add("JetBrains IDE caches & indexes (current version)", cur_jb, REV,
            "Project indexes and compiler caches — same as File ▸ Invalidate Caches.",
            "First start afterwards re-indexes your projects (slow for a few minutes).", owners=JB_OWNERS)
    # Jenkins
    jen = j(H, ".jenkins")
    if isdir(jen):
        jowners = ["jenkins"]
        add("Jenkins plugin backups (*.bak)", _gl(jen, "plugins", "*.bak"), REC,
            "Previous plugin versions kept only to allow a downgrade.", owners=jowners)
        add("Jenkins update-center cache", [j(jen, "updates")], REC, "Plugin metadata; re-downloaded by Jenkins.",
            owners=jowners)
        add("Jenkins caches", [j(jen, "caches")], REC, "Git/SCM caches; rebuilt by the next build.", owners=jowners)
        add("Jenkins rotated logs", [p for p in glob.glob(j(glob.escape(jen), "logs", "**", "*"), recursive=True)
                                     if re.search(r"\.log\.\d+$", p) and os.path.isfile(p)], REC,
            "Old rotated logs.", owners=jowners)
        add("Jenkins job workspaces", [j(jen, "workspace")], REV,
            "Checked-out sources & build outputs; recreated by the next build of each job.", owners=jowners)
    return out


# ---------------------------------------------------------------- Old versions & update leftovers

def _current_link_versions(roots: List[str], skip: Set[str], maxdepth: int = 4) \
        -> List[Tuple[str, str, List[str]]]:
    """Find 'current'/'latest' symlinks → older sibling version folders (newer staged ones are kept)."""
    res = []
    seen: Set[str] = set()
    for root in roots:
        if not isdir(root):
            continue
        budget = 25000
        for dirpath, dirnames, filenames in os.walk(root):
            budget -= 1
            if budget <= 0:
                break
            depth = dirpath[len(root):].count(os.sep)
            for n in list(dirnames) + list(filenames):
                if n.lower() not in ("current", "latest", "active"):
                    continue
                p = os.path.join(dirpath, n)
                if not os.path.islink(p):
                    continue
                tgt = os.path.realpath(p)
                if not isdir(tgt):
                    continue
                P = os.path.dirname(tgt)
                if P in seen or not under(P, root):
                    continue
                seen.add(P)
                tv = parse_version(os.path.basename(tgt))
                olds = []
                for s in listdir(P):
                    sp = os.path.join(P, s)
                    if sp == tgt or not isdir(sp) or not VERSIONISH.match(s):
                        continue
                    if not tv or parse_version(s) >= tv:
                        continue  # unknown or newer (probably a staged update) — keep
                    olds.append(sp)
                if olds:
                    res.append((P, tgt, olds))
            dirnames[:] = [d for d in dirnames if d not in WALK_SKIP and os.path.join(dirpath, d) not in skip
                           and not os.path.islink(os.path.join(dirpath, d))] if depth < maxdepth else []
    return res


def _jetbrains_in_use() -> Set[str]:
    infos = glob.glob("/opt/*/product-info.json") + \
        glob.glob(os.path.join(glob.escape(XDG_DATA), "JetBrains", "Toolbox", "apps", "**", "product-info.json"),
                  recursive=True)
    names = set()
    for f in infos:
        data = read_json(f)
        if isinstance(data, dict) and data.get("dataDirectoryName"):
            names.add(str(data["dataDirectoryName"]))
    return names


def _jetbrains_old(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    in_use = _jetbrains_in_use()
    bases = {"data": j(XDG_DATA, "JetBrains"), "cache": j(XDG_CACHE, "JetBrains"),
             "config": j(XDG_CONFIG, "JetBrains")}
    per_base: Dict[str, Dict[str, List[str]]] = {}
    newest: Dict[str, str] = {}
    for kind, base in bases.items():
        groups: Dict[str, List[str]] = defaultdict(list)
        for p in children(base):
            m = JB_DIR_RE.match(os.path.basename(p))
            if m and isdir(p):
                groups[m.group(1)].append(p)
        for prod, ps in groups.items():
            ps.sort(key=lambda p: parse_version(os.path.basename(p)), reverse=True)
            ver = os.path.basename(ps[0])[len(prod):]
            if parse_version(ver) > parse_version(newest.get(prod, "0")):
                newest[prod] = ver
        per_base[kind] = groups
    for kind, groups in per_base.items():
        for prod, ps in groups.items():
            for old in ps[1:]:
                name = os.path.basename(old)
                ver = name[len(prod):]
                if name in in_use or ctx.is_claimed(old):
                    continue
                ctx.claim(old)
                new = newest.get(prod, "?")
                if kind == "data":
                    stale = newest_mtime(old, depth=2) <= NOW - 7 * DAY
                    out.append(mk("updates", "Old %s %s — plugins" % (prod, ver), REC if stale else REV,
                                  "Plugins of %s %s; you now use %s, which has its own plugin copies."
                                  % (prod, ver, new), paths=[old], owners=JB_OWNERS,
                                  impact="If you ever run %s again, it re-downloads its plugins." % ver))
                elif kind == "cache":
                    out.append(mk("updates", "Old %s %s — caches & logs" % (prod, ver), REC,
                                  "Caches of an older version; %s is in use." % new, paths=[old],
                                  owners=JB_OWNERS, impact="Rebuilt if you run that version again."))
                else:
                    out.append(mk("updates", "Old %s %s — settings" % (prod, ver), REV,
                                  "Settings of an older version; already imported into %s when it first "
                                  "started." % new, paths=[old], owners=JB_OWNERS, action=ACT_TRASH,
                                  impact="You lose the option to re-import settings from that version."))
    bundles = j(XDG_DATA, "JetBrains", "Daemon", "bundles")
    bk = j(bundles, "current.backup")
    if isdir(bk) and os.path.exists(j(bundles, "current")) and \
            os.path.realpath(j(bundles, "current")) != os.path.realpath(bk):
        ctx.claim(bk)
        out.append(mk("updates", "JetBrains background service — backup of previous version", REC,
                      "Backup copy kept after the JetBrains background service updated itself.", paths=[bk],
                      owners=["jetbrainsd"]))
    return out


DOT_VERSION_SKIP = {".cache", ".nvm", ".npm", ".m2", ".gradle", ".cargo", ".rustup", ".git", ".var", ".local",
                    ".config", ".wine", ".oh-my-zsh"}


def _dot_dirs() -> List[str]:
    return [p for p in children(HOME) if os.path.basename(p).startswith(".") and isdir(p)]


def scan_updates(ctx: Ctx) -> List[Finding]:
    out = _jetbrains_old(ctx)
    j = os.path.join
    # Versions behind a 'current' symlink (CLI tools and agents)
    roots = [XDG_DATA, j(HOME, ".local", "lib"), XDG_CONFIG]
    roots += [p for p in _dot_dirs() if os.path.basename(p) not in DOT_VERSION_SKIP and not in_protected_tree(p)]
    roots.append(j(HOME, ".codex", "packages"))       # protected: reported as information only
    skip = {j(XDG_DATA, x) for x in ("flatpak", "Trash", "containers", "docker", "lima")}
    skip |= {j(XDG_CONFIG, "Claude", "claude-code")}
    for P, tgt, olds in _current_link_versions(roots, skip):
        olds = [o for o in olds if not ctx.is_claimed(o)]
        if not olds:
            continue
        ctx.claim(*olds)
        safe = [o for o in olds if is_safe(o)[0]]
        if safe:
            out.append(mk("updates", "Old versions in %s" % short(P), REC,
                          "Previous versions kept after an auto-update. Active version %s is kept."
                          % os.path.basename(tgt), paths=safe, location=P))
        for o in olds:
            if o in safe:
                continue
            ver = os.path.basename(o)
            m = re.match(r"^v?\d+(\.\d+)+", ver)
            top = o[len(HOME) + 1:].split(os.sep)[0] if under(o, HOME) else P
            codex = under(o, j(HOME, ".codex"))
            out.append(mk("updates", "%s — old release %s (inside ~/%s)"
                          % ("Codex CLI" if codex else top.lstrip("."), m.group(0) if m else ver, top), KEEP,
                          "An older %srelease kept after an update; the active one is %s. That folder holds "
                          "data clean_linux never modifies." % ("Codex " if codex else "", os.path.basename(tgt)),
                          paths=[o], action=ACT_NONE, location=o,
                          impact="Remove it yourself if you want the space: `rm -rf %s`" % shlex.quote(o)))
    # Claude desktop's bundled Claude Code
    cc = j(HOME, ".config", "Claude", "claude-code")
    vers = [v for v in listdir(cc) if CLAUDE_VER_RE.match(v) and isdir(j(cc, v))]
    olds = [j(cc, v) for v in vers if _claude_code_removable(j(cc, v)) and not ctx.is_claimed(j(cc, v))]
    if olds:
        ctx.claim(*olds)
        top = max(vers, key=parse_version)
        out.append(mk("updates", "Claude desktop — bundled Claude Code, old versions", REC,
                      "Older copy left after Claude updated its bundled Claude Code (%s is in use)." % top,
                      paths=olds, location=cc, impact="None; Claude keeps using %s." % top))
    # Self-update backups of single binaries
    lbin = j(HOME, ".local", "bin")
    backups = []
    for n in listdir(lbin):
        m = re.match(r"^(.+?)(\.\d+)?\.old$", n)
        p = j(lbin, n)
        if m and _regular_file(p) and os.path.exists(j(lbin, m.group(1))) and p not in proc_links():
            backups.append((m.group(1), p))
    if backups:
        ctx.claim(*[p for _, p in backups])
        names = ", ".join(sorted({n for n, _ in backups}))
        out.append(mk("updates", "Self-update backups in ~/.local/bin", REC,
                      "Previous binaries kept by self-updating tools.", paths=[p for _, p in backups],
                      location=lbin, impact="The current %s is unaffected." % names))
    # Updater payloads
    pay = _gl(XDG_CACHE, "*-updater") + _gl(XDG_CACHE, "*.ShipIt") + _gl(XDG_CONFIG, "*", "Squirrel*") + \
        _gl(VAR_APP, "*", "cache", "*-updater")
    pay = sorted({p for p in pay if os.path.lexists(p) and not ctx.is_claimed(p)})
    if pay:
        ctx.claim(*pay)
        out.append(mk("updates", "Downloaded update installers (Squirrel, electron-updater …)", REC,
                      "Installer payloads apps downloaded to update themselves; already applied or "
                      "re-downloaded on the next update check.", paths=pay,
                      owners=[re.sub(r"(-updater|\.ShipIt)$", "", os.path.basename(p)) for p in pay]))
    # Archives already unpacked inside dot-folders
    for top in _dot_dirs():
        dot = os.path.basename(top)
        if dot in (".cache", ".local", ".config", ".var", ".git") or in_protected_tree(top) or CRED_RE.search(dot):
            continue
        found = []
        for d in [top] + [p for p in children(top) if isdir(p)]:
            for p in children(d):
                m = re.match(r"^(.+?)(\.zip|\.tar\.gz|\.tgz|\.tar\.xz)$", os.path.basename(p))
                if m and _regular_file(p) and os.path.exists(j(d, m.group(1))) and du(p) >= 10e6 \
                        and not ctx.is_claimed(p):
                    found.append(p)
        if found:
            ctx.claim(*found)
            out.append(mk("updates", "Downloaded archives already unpacked (~/%s)" % dot, REC,
                          "The unpacked copy sits next to each archive.", paths=found, location=top,
                          owners=[dot.lstrip(".")], action=ACT_TRASH,
                          impact="Moved to Trash (empty it to free the space)."))
    # Older AppImage versions
    images: Dict[Tuple[str, str], List[Tuple[Tuple[int, ...], str]]] = defaultdict(list)
    for d in (j(HOME, "Applications"), lbin, USER_DIRS["DOWNLOADS"]):
        for p in children(d):
            m = re.match(r"^(.+?)[-_ ]v?(\d+(?:\.\d+)+)([-_.].*)?\.AppImage$", os.path.basename(p))
            if m and _regular_file(p) and not ctx.is_claimed(p):
                images[(d, m.group(1) + (m.group(3) or ""))].append((parse_version(m.group(2)), p))
    olds = [p for g in images.values() for _, p in sorted(g, reverse=True)[1:]]
    if olds:
        ctx.claim(*olds)
        out.append(mk("updates", "Older AppImage versions", REV, "A newer version of each is next to it.",
                      paths=olds, action=ACT_TRASH, impact="Moved to Trash."))
    # Homebrew on Linux
    if shutil.which("brew"):
        benv = {"HOMEBREW_NO_AUTO_UPDATE": "1", "HOMEBREW_NO_ENV_HINTS": "1", "HOMEBREW_NO_INSTALL_CLEANUP": "1"}
        rc, o, e = run(["brew", "cleanup", "-n", "--prune=all", "-s"], 300, env=benv)
        txt = o + e
        m = re.search(r"free approximately\s+([\d.]+\s*[KMGT]?B)", txt)
        n = len(re.findall(r"^Would remove", txt, re.M))
        if m or n:
            out.append(mk("updates", "Homebrew: old versions & downloads (%d items)" % n, REC,
                          "Outdated formula versions and downloaded bottles.",
                          size=parse_size(m.group(1)) if m else 0, action=ACT_CMD, keep_zero=True,
                          cmds=[["brew", "cleanup", "--prune=all", "-s"]]))
        rc, o, e = run(["brew", "autoremove", "-n"], 180, env=benv)
        names = [l.strip() for l in o.splitlines() if l.strip() and not l.startswith("==>")]
        if names:
            out.append(mk("updates", "Homebrew: %d unused dependencies" % len(names), REV,
                          "Formulae installed only as dependencies that nothing needs now: %s"
                          % trunc(", ".join(names), 160), size=0, action=ACT_CMD, keep_zero=True,
                          cmds=[["brew", "autoremove"]]))
    return out

# ---------------------------------------------------------------- Leftovers

SKIP_DOTDIRS = {".Trash", ".ssh", ".gnupg", ".config", ".local", ".cache", ".zsh_sessions", ".oh-my-zsh", ".npm",
                ".nvm", ".m2", ".gradle", ".docker", ".kube", ".aws", ".azure", ".gcloud", ".vscode",
                ".vscode-insiders", ".cursor", ".git", ".claude", ".codex", ".gemini", ".colima", ".cargo",
                ".rustup", ".pyenv", ".rbenv", ".sdkman", ".bun", ".deno", ".android", ".pub-cache", ".ollama",
                ".lmstudio", ".jenkins", ".sonarlint", ".terminfo", ".ipython", ".jupyter", ".conda", ".yarn",
                ".pnpm-store", ".matplotlib", ".password-store", ".Secret", ".secret", ".secrets", ".vim",
                ".emacs.d", ".tmux", ".zsh", ".bash_sessions", ".cups", ".swiftpm", ".dotnet", ".nuget",
                ".minikube", ".helm", ".terraform.d", ".pulumi", ".antigravity", ".antigravity-ide",
                ".continue", ".copilot", ".qwen", ".opencode", ".kilocode", ".cline", ".junie",
                ".clean_mac_ignore", ".wdm", ".node-gyp", ".electron-gyp", ".cocoapods", ".fastlane",
                ".bundle", ".gem", ".rvm", ".asdf", ".mise", ".volta", ".fnm", ".jdks", ".sts4"}
SKIP_DOTDIRS |= {".local", ".config", ".cache", ".var", ".pki", ".mozilla", ".nv", ".java", ".gnome", ".themes",
                 ".icons", ".fonts", ".fontconfig", ".wine", ".stacher", ".djl.ai", ".sonar", ".tabnine", ".kind",
                 ".eclipse", ".swt", ".studiolink", ".lmstudio", ".junie", ".cline", ".cagent", ".copilot",
                 ".dbus", ".gvfs", ".vnc", ".steam", ".wget-hsts"}

def _has_credentials(p: str) -> bool:
    count = 0
    for dirpath, dirnames, filenames in os.walk(p):
        if dirpath[len(p):].count(os.sep) >= 2:
            dirnames[:] = []
        for fn in filenames:
            count += 1
            if CRED_RE.search(fn):
                return True
            if count > 300:
                return False
    return False


# Folders that no app name matches but that installed libraries and tools use (libvirt, jgit inside IDEs,
# GStreamer, and opentui, which opencode unpacks).
LEFTOVER_IN_USE = {"libvirt", "jgit", "gstreamer-1.0", "opentui"}


def scan_leftovers(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    cands = [(os.path.join(XDG_CONFIG, n), n, "app settings") for n in listdir(XDG_CONFIG)]
    cands += [(os.path.join(XDG_DATA, n), n, "app data") for n in listdir(XDG_DATA)]
    cands += [(p, os.path.basename(p), "tool data folder") for p in _dot_dirs()
              if os.path.basename(p) not in SKIP_DOTDIRS]
    for p, n, kind in cands:
        if not isdir(p) or ctx.is_claimed(p) or is_ignored(p, ctx.ignore) or in_protected_tree(p) \
                or p in PROTECTED_EXACT or n.lstrip(".").lower() in LEFTOVER_IN_USE:
            continue
        owner = ctx.apps.owner(n.lstrip("."))
        if owner not in ("orphan", "vendor"):
            continue
        if newest_mtime(p, depth=2) > NOW - 30 * DAY or _has_credentials(p):
            continue
        why = ("No installed app or package matches '%s'." % n) if owner == "orphan" else \
            ("The vendor still has other apps installed, but none that matches '%s'." % n)
        out.append(mk("leftovers", "%s — %s" % (short(p) if kind == "tool data folder" else n, kind), REV,
                      why + " Not modified for %d days." % int((NOW - newest_mtime(p, depth=2)) / DAY),
                      paths=[p], action=ACT_TRASH, impact="Moved to Trash (recoverable)."))
    return out


# ---------------------------------------------------------------- Startup items & launchers


def _command_exists(cmd: str) -> bool:
    """False only when the program certainly does not exist."""
    if "/" in cmd:
        if not os.path.isabs(cmd) or cmd.startswith(("/media/", "/mnt/", "/run/media/", "/app/")):
            return True
        try:
            os.stat(cmd)
        except (FileNotFoundError, NotADirectoryError):
            return False
        except OSError:
            return True
        return True
    return bool(shutil.which(cmd)) or any(os.path.exists(os.path.join(d, cmd)) for d in command_dirs())


def _split_exec(line: str) -> Optional[List[str]]:
    try:
        words = shlex.split(line)
    except ValueError:
        return None
    return [w for w in words if not re.fullmatch(r"%[a-zA-Z]|@@[uf]?", w)]


def exec_broken(line: str, flatpak: Optional[Dict[str, dict]]) -> bool:
    words = _split_exec(line or "")
    if not words:
        return False
    if os.path.basename(words[0]) == "env":
        words = words[1:]
        while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
            words = words[1:]
        if not words or words[0].startswith("-"):
            return False
    if os.path.basename(words[0]) == "flatpak" and "run" in words[1:]:
        if flatpak is None:
            return False
        for w in words[words.index("run") + 1:]:
            if not w.startswith("-") and re.match(r"^[\w-]+(\.[\w-]+){2,}$", w):
                return w not in flatpak
        return False
    return not _command_exists(words[0])


def _service_broken(path: str) -> bool:
    starts: List[str] = []
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                m = re.match(r"^\s*ExecStart\s*=(.*)$", line)
                if not m:
                    continue
                v = m.group(1).strip()
                if not v:
                    starts = []
                    continue
                if v.endswith("\\") and not v.split()[0].strip("@-:+!"):
                    return False
                starts.append(v.lstrip("@-:+!").replace("%h", HOME))
    except OSError:
        return False
    if not starts:
        return False
    for s in starts:
        words = _split_exec(s.rstrip("\\"))
        if not words or "%" in words[0] or "$" in words[0] or _command_exists(words[0]):
            return False
    return True


def scan_startup(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    auto = j(XDG_CONFIG, "autostart")
    for n in listdir(auto):
        p = j(auto, n)
        if not n.endswith(".desktop") or not os.path.isfile(p):
            continue
        info = read_desktop_file(p)
        if not info or info.get("Hidden", "").strip().lower() == "true":
            continue
        tryexec = info.get("TryExec", "").strip()
        if exec_broken(info.get("Exec", ""), ctx.flatpak) or (tryexec and not _command_exists(tryexec)):
            out.append(mk("startup", "Broken autostart entry: %s" % n, REC,
                          "It starts a program that no longer exists.", paths=[p], keep_zero=True,
                          impact="Nothing that currently works is changed."))
    units = j(XDG_CONFIG, "systemd", "user")
    for n in listdir(units):
        p = j(units, n)
        if not n.endswith(".service") or n.endswith("@.service") or not _regular_file(p) or isdir(p + ".d"):
            continue
        if not re.match(r"(?:colima|lima|docker|containerd|kube|kind)", n) and _service_broken(p):
            timer = j(units, n[:-8] + ".timer")
            out.append(mk("startup", "Broken user service: %s" % n, REC, "Its program no longer exists.",
                          paths=[p] + ([timer] if _regular_file(timer) else []), action=ACT_UNIT, keep_zero=True,
                          impact="The unit is disabled and its files are removed."))
    if shutil.which("systemctl"):
        rc, o, _ = run(["systemctl", "--user", "list-units", "--failed", "--plain", "--no-legend"], 20)
        if rc == 0 and o.strip():
            out.append(mk("startup", "Clear failed user services", REV,
                          "Failed units: %s" % trunc(", ".join(l.split()[0] for l in o.splitlines() if l.strip()),
                                                     160), size=0, action=ACT_CMD, keep_zero=True,
                          cmds=[["systemctl", "--user", "reset-failed"]],
                          impact="Only the failed marker is cleared."))
    sysdir = "/etc/systemd/system"
    for n in listdir(sysdir):
        p = j(sysdir, n)
        if n.endswith(".service") and not n.endswith("@.service") and _regular_file(p) and _service_broken(p):
            out.append(mk("startup", "Broken system service: %s" % n, REV,
                          "Its program no longer exists. To remove it yourself: sudo systemctl disable --now %s; "
                          "sudo rm %s" % (shlex.quote(n), shlex.quote(p)), paths=[p], action=ACT_NONE,
                          keep_zero=True))
    apps = j(XDG_DATA, "applications")
    for p in sorted(glob.glob(j(glob.escape(apps), "**", "*.desktop"), recursive=True)):
        if not _regular_file(p):
            continue
        info = read_desktop_file(p)
        line = info.get("Exec", "")
        if not line:
            continue
        if under(p, j(apps, "wine")):
            m = re.search(r'WINEPREFIX=(?:"([^"]*)"|\'([^\']*)\'|(\S+))', line)
            prefix = next((g for g in m.groups() if g), "") if m else j(HOME, ".wine")
            broken = bool(prefix) and not os.path.exists(prefix.replace("\\\\ ", " ").replace("\\ ", " ")) \
                and not prefix.startswith(("/media/", "/mnt/", "/run/media/"))
        else:
            broken = exec_broken(line, ctx.flatpak)
        if broken:
            out.append(mk("startup", "Broken app launcher: %s" % info.get("Name", os.path.basename(p)), REC,
                          "Menu entry whose program or app is no longer installed.", paths=[p], keep_zero=True,
                          mode="launcher", impact="The dead entry disappears from the app menu."))
    return out


# ---------------------------------------------------------------- Unused applications


def app_state(path: str) -> Dict[str, float]:
    """{desktop id: last-seen epoch} from GNOME Shell's application_state file."""
    res: Dict[str, float] = {}
    try:
        for el in ET.parse(path).getroot().iter("application"):
            try:
                res[el.get("id", "")] = float(el.get("last-seen", "0"))
            except ValueError:
                continue
    except (OSError, ET.ParseError):
        pass
    return res


def _flatpak_base(inst: str) -> str:
    return "/var/lib/flatpak" if inst == "system" else os.path.join(XDG_DATA, "flatpak")


def scan_unused(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    limit = ctx.opts.unused_days
    state = app_state(os.path.join(XDG_DATA, "gnome-shell", "application_state"))
    for app_id, rec in sorted((ctx.flatpak or {}).items()):
        if ctx.running(app_id):
            continue
        data = os.path.join(VAR_APP, app_id)
        last = max(state.get(app_id + ".desktop", 0.0), newest_mtime(data, depth=3, limit=5000)
                   if isdir(data) else 0.0)
        if not last or NOW - last < limit * DAY:
            continue          # no evidence of use at all is not evidence of disuse
        for inst in sorted(rec["inst"]):
            if inst not in ("user", "system"):
                continue
            top = os.path.join(_flatpak_base(inst), "app", app_id)
            try:
                installed = os.lstat(os.path.join(top, "current", "active")).st_mtime
            except OSError:
                continue
            if NOW - installed < limit * DAY:
                continue
            out.append(mk("unused", ctx.pretty(app_id), REV,
                          "Not used for %d days (based on its data folder and GNOME usage records). Installed "
                          "files: up to %s, partly shared with Flatpak's repository (removing the app frees "
                          "less)." % (int((NOW - last) / DAY), human(du(top))), paths=[top], size=du(top), est=True,
                          action=ACT_CMD, cmds=[["flatpak", "uninstall", "--" + inst, app_id]], owners=[app_id],
                          interactive=True, sudo=inst == "system", elevate="polkit" if inst == "system" else "",
                          impact="Its settings in ~/.var/app/%s are kept; clean_linux then lists them under "
                                 "Flatpak leftovers." % app_id))
    return out


# ---------------------------------------------------------------- Project junk

def scan_projects(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    w = ctx.walk()
    pyc, pytool = [], []
    for kind, p, proj, stale in w.junk:
        if ctx.is_claimed(p):
            continue
        sp = short(proj)
        if kind == "node_modules":
            out.append(mk("projects", "node_modules — %s" % sp, REC if stale >= 30 else REV,
                          "Installed JS dependencies; project untouched for %d days." % stale, paths=[p],
                          impact="Run npm/yarn/pnpm install to get them back."))
        elif kind == "venv":
            out.append(mk("projects", "Python environment — %s" % short(p), REV,
                          "Virtual environment; project untouched for %d days." % stale, paths=[p],
                          impact="Recreate it and reinstall requirements when you work on it again."))
        elif kind == "build":
            out.append(mk("projects", "Build output %s — %s" % (os.path.basename(p), sp),
                          REC if stale >= 14 else REV,
                          "Compiled output/caches regenerated by the next build; project untouched "
                          "for %d days." % stale, paths=[p]))
        elif kind == "pycache":
            pyc.append(p)
        elif kind == "pytool":
            pytool.append(p)
    if pyc:
        out.append(mk("projects", "Python bytecode caches (__pycache__) — %d folders" % len(pyc), REC,
                      "Compiled .pyc files; Python recreates them automatically.", paths=pyc))
    if pytool:
        out.append(mk("projects", "pytest/mypy/ruff caches — %d folders" % len(pytool), REC,
                      "Tool caches; recreated on the next run.", paths=pytool))
    return out


# ---------------------------------------------------------------- Docker / Colima

def _docker_info(out: List[Finding], profile: str, sock: str):
    """Read-only queries against one running Colima VM."""
    def info(title, why, size=0, **kw):
        out.append(mk("docker", title, KEEP, why, size=size, action=ACT_NONE, keep_zero=True, **kw))

    if shutil.which("docker"):
        rc, o, _ = run(["docker", "--host", "unix://" + sock, "system", "df", "--format",
                        "{{.Type}}|{{.Size}}|{{.Reclaimable}}"], 90)
        rows = [l.split("|") for l in o.splitlines() if l.count("|") == 2] if rc == 0 else []
        for kind, size, reclaim in rows:
            info("Docker %s (colima %s)" % (kind.lower(), profile),
                 "%s used, %s not in use. Information only." % (size, reclaim), size=parse_size(reclaim.split(" ")[0]))
        if not rows:
            info("Docker in colima %s could not be queried" % profile, "`docker system df` gave no answer.")
    if shutil.which("kubectl"):
        counts = []
        for what, extra in (("nodes", []), ("pods", ["-A"]), ("persistentvolumes", [])):
            rc, o, _ = run(["kubectl", "--context", _colima_context(profile), "get", what] + extra +
                           ["--no-headers", "--request-timeout=10s"], 30)
            if rc != 0:
                break
            counts.append("%d %s" % (len([l for l in o.splitlines() if l.strip()]), what))
        if counts:
            info("Kubernetes (colima %s)" % profile, ", ".join(counts) + ". Information only.")


COLIMA_OWNERS = ["colima", "limactl", "qemu-system-x86_64"]


def scan_docker(ctx: Ctx) -> List[Finding]:
    """Colima's disk sizes are listed whether or not Colima runs (they are just files). Docker/Kubernetes are queried
    only while Colima runs. The sizes are information; removals happen only in the interactive drill-in
    (colima_drill), never from here."""
    out: List[Finding] = []
    j = os.path.join
    ctx.claim(*(container_roots() + [j(HOME, ".docker")]))

    def info(title, why, paths=None, **kw):
        out.append(mk("docker", title, KEEP, why, paths=paths, action=ACT_NONE, keep_zero=True, **kw))

    running = colima_running()
    desktop = j(HOME, ".docker", "desktop", "vms")
    if isdir(desktop):
        info("Docker Desktop virtual machine", "Docker Desktop's disk. Manage it in Docker Desktop.",
             paths=[desktop])
    if shutil.which("dockerd"):
        info("Native Docker engine installed (not queried)",
             "clean_linux reads Docker only through a running Colima VM.", size=0)
    root = next((r for r in colima_dirs() if isdir(r)), "")
    if root:
        lima = j(root, "_lima")
        disk = j(lima, "_disks", "colima", "datadisk")
        if os.path.isfile(disk):
            info("Colima container data disk (all images, containers, volumes)",
                 "Virtual disk holding all your container data (last modified %s). Size is information; clean_linux "
                 "never deletes it. To free space, open Colima with  c  and remove images, containers, volumes or "
                 "pods yourself." % time.strftime("%Y-%m-%d", time.localtime(mtime(disk))), paths=[disk],
                 apparent=apparent_size(disk))
        vm = _lex([j(lima, "colima", "basedisk"), j(lima, "colima", "diffdisk")])
        if vm:
            info("Colima VM system disk", "The VM's own disk; your settings are in colima.yaml. Information only.",
                 paths=vm)
        logs = [p for p in sorted(set(_gl(lima, "colima", "*.log"))) if _regular_file(p) and du(p) > 1e6]
        if logs:
            info("Colima / Lima logs", "VM log files. Information only.", paths=logs, location=j(lima, "colima"))
    for profile, sock in sorted(running.items()):
        _docker_info(out, profile, sock)
    if out and not running:
        info("Colima is stopped: images, containers, volumes and pods are not listed",
             "Only the disk sizes above are shown. Start Colima and re-scan (R) to list and remove its images, "
             "containers, volumes and pods.", size=0)
    return out


# ---------------------------------------------------------------- Docker / Colima drill-in (interactive removals)
# The only place in clean_linux that removes images, containers, volumes or pods. Reachable only from the Docker /
# Colima area menu (key  c ), at a terminal, never with -y, never from --clean or Smart Clean. Every batch is listed
# and needs a typed "yes"; nothing is ever forced; Colima is never started, stopped or deleted.

DOCKER_ID_RE = re.compile(r"^[0-9a-f]{12,64}$")
IMAGE_ID_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
IMAGE_REF_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/:-]{0,254}$")
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,254}$")
KUBE_NS_RE = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
KUBE_POD_RE = re.compile(r"^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?$")
SYSTEM_NAMESPACES = {"kube-system", "kube-public", "kube-node-lease", "local-path-storage", "ingress-nginx",
                     "cert-manager", "metallb-system", "default-system"}
KIND_WARNING = "part of a kind Kubernetes cluster: removing it destroys the cluster"
VOLUME_WARNING = "may hold database data, cannot be undone"
_MUTATION_ARMED = False       # True only between the typed "yes" and the end of that batch


def _is_system_ns(ns: str) -> bool:
    return ns in SYSTEM_NAMESPACES or ns.startswith("kube-")


@dataclass
class DItem:
    kind: str                 # image | container | volume | pod
    ident: str                # exactly what is passed to the command ("" when the name is not safe to pass)
    label: str
    detail: str = ""
    size: int = 0
    ns: str = ""
    blocked: str = ""         # why it cannot be selected ("" = selectable)
    note: str = ""            # warning shown next to the item and in the plan


def _dk(sock: str, *args: str) -> List[str]:
    return ["docker", "--host", "unix://" + sock] + list(args)


def _int(x) -> int:
    try:
        return int(str(x).strip())
    except ValueError:
        return 0


def docker_inventory(sock: str) -> Optional[Dict[str, List[DItem]]]:
    """Images, containers and volumes of one running Colima VM (read-only `docker system df -v`)."""
    rc, o, _ = run(_dk(sock, "system", "df", "-v", "--format", "{{json .}}"), 120)
    if rc != 0:
        return None
    try:
        data = json.loads(o)
    except ValueError:
        return None
    if not isinstance(data, dict):
        return None
    images: List[DItem] = []
    names: Dict[str, str] = {}
    tags_of: Dict[str, int] = {}
    for r in data.get("Images") or []:
        tags_of[str(r.get("ID", ""))] = tags_of.get(str(r.get("ID", "")), 0) + 1
    for r in data.get("Images") or []:
        iid, repo, tag = str(r.get("ID", "")), str(r.get("Repository", "")), str(r.get("Tag", ""))
        dangling = repo in ("", "<none>") or tag in ("", "<none>")
        label = "%s:%s" % (repo, tag) if not dangling else "<untagged> " + iid.replace("sha256:", "")[:12]
        names.setdefault(iid, label)
        ident = iid if dangling else label
        ok = bool(IMAGE_ID_RE.match(ident) or (IMAGE_REF_RE.match(ident) and ".." not in ident and "//" not in ident))
        users = _int(r.get("Containers"))
        blocked = ""
        if not ok:
            blocked = "name has unusual characters: remove it yourself"
        elif users > 0:
            blocked = "in use by %d container(s)" % users
        note = ""
        if tags_of.get(iid, 0) > 1 and not dangling:
            note = "image has %d tags: this removes only the tag %s" % (tags_of[iid], label)
        images.append(DItem("image", ident if ok else "", label, "%s  %s" % (iid.replace("sha256:", "")[:12],
                            "in use" if users else "not in use"), parse_size(str(r.get("Size", ""))), "", blocked, note))
    containers: List[DItem] = []
    for r in data.get("Containers") or []:
        cid, nm = str(r.get("ID", "")), str(r.get("Names", "")).split(",")[0]
        image = names.get(str(r.get("Image", "")), str(r.get("Image", "")))
        state, labels = str(r.get("State", "")).lower(), str(r.get("Labels", "") or "")
        kind_node = "io.x-k8s.kind.cluster=" in labels or image.startswith("kindest/node")
        blocked, note = "", ""
        if kind_node:
            blocked = note = KIND_WARNING
        elif state != "exited" and state != "created" and state != "dead":
            blocked = "%s: stop it yourself first" % (state or "not stopped")
        elif not (DOCKER_ID_RE.match(cid) and DOCKER_NAME_RE.match(nm)):
            blocked = "name has unusual characters: remove it yourself"
        containers.append(DItem("container", cid if DOCKER_ID_RE.match(cid) else "", nm or cid[:12],
                                "%s  %s" % (image, str(r.get("Status", ""))), parse_size(str(r.get("Size", ""))),
                                "", blocked, note))
    volumes: List[DItem] = []
    for r in data.get("Volumes") or []:
        nm, links = str(r.get("Name", "")), _int(r.get("Links"))
        blocked = ""
        if not DOCKER_NAME_RE.match(nm):
            blocked = "name has unusual characters: remove it yourself"
        elif links > 0:
            blocked = "in use by %d container(s)" % links
        volumes.append(DItem("volume", nm if not blocked.startswith("name") else "", nm if len(nm) < 50 else nm[:12] + "…",
                             "in use" if links else "not in use", parse_size(str(r.get("Size", ""))), "", blocked,
                             VOLUME_WARNING))
    return {"image": images, "container": containers, "volume": volumes}


def kube_pods(profile: str) -> Tuple[str, List[DItem], str]:
    """(context, pods, note) from the CURRENT kubectl context (a local kind / colima cluster only); quiet on failure."""
    if not shutil.which("kubectl"):
        return "", [], ""
    rc, o, _ = run(["kubectl", "config", "current-context"], 10)
    cur = o.strip() if rc == 0 else ""
    cands: List[str] = []
    note = ""
    if cur and LOCAL_KUBE_CTX_RE.match(cur):
        cands.append(cur)
    elif cur:
        note = "kubectl context %s is not a local kind/colima cluster: its pods are not listed" % cur
    if _colima_context(profile) not in cands:
        cands.append(_colima_context(profile))
    for ctx_name in cands:
        rc, o, _ = run(["kubectl", "--context", ctx_name, "get", "pods", "-A", "-o", "json",
                        "--request-timeout=8s"], 20)
        if rc != 0:
            continue
        try:
            items = json.loads(o).get("items") or []
        except (ValueError, AttributeError):
            continue
        pods: List[DItem] = []
        for it in items:
            md = it.get("metadata") or {}
            ns, nm = str(md.get("namespace", "")), str(md.get("name", ""))
            owners = [str(x.get("kind", "")) for x in md.get("ownerReferences") or []]
            phase = str((it.get("status") or {}).get("phase", ""))
            blocked, pnote = "", ""
            if _is_system_ns(ns):
                blocked = "system namespace: not selectable"
            elif not (KUBE_NS_RE.match(ns) and KUBE_POD_RE.match(nm)):
                blocked = "name has unusual characters: remove it yourself"
            if owners:
                pnote = "owned by %s: it is recreated automatically" % "/".join(owners)
            else:
                pnote = "no owner: once deleted it is gone for good"
            pods.append(DItem("pod", nm if not blocked.startswith("name") else "", "%s/%s" % (ns, nm),
                              "%s%s" % (phase, "  (terminating)" if md.get("deletionTimestamp") else ""), 0, ns,
                              blocked, pnote))
        return ctx_name, pods, note
    return "", [], note


def _mutation_ok(argv: List[str], sock: str, kctx: str) -> bool:
    """The only commands that may change anything: one image / container / volume / pod, never with a flag."""
    if sock not in colima_running().values():
        return False
    a = list(argv)
    if a[:3] == ["docker", "--host", "unix://" + sock]:
        r = a[3:]
        if len(r) == 2 and r[0] == "rmi":
            return bool(IMAGE_ID_RE.match(r[1]) or (IMAGE_REF_RE.match(r[1]) and ".." not in r[1] and "//" not in r[1]))
        if len(r) == 2 and r[0] == "rm":
            return bool(DOCKER_ID_RE.match(r[1]))
        if len(r) == 3 and r[:2] == ["volume", "rm"]:
            return bool(DOCKER_NAME_RE.match(r[2]))
        return False
    if a[:3] == ["kubectl", "--context", kctx] and LOCAL_KUBE_CTX_RE.match(kctx):
        r = a[3:]
        return (len(r) == 5 and r[:2] == ["delete", "pod"] and r[3] == "-n" and bool(KUBE_POD_RE.match(r[2]))
                and bool(KUBE_NS_RE.match(r[4])) and not _is_system_ns(r[4]))
    return False


def _run_mutation(argv: List[str], sock: str, kctx: str) -> Tuple[int, str, str]:
    """Run one validated removal. Refused unless armed by a typed yes at a terminal; run() itself never allows it."""
    if not _MUTATION_ARMED or not (sys.stdin.isatty() and sys.stdout.isatty()):
        raise ScanPurityError("removal refused: needs the confirmed interactive Colima menu")
    if not _mutation_ok(argv, sock, kctx):
        raise ScanPurityError("command not allowed in the Colima menu: %s" % " ".join(argv))
    try:
        p = subprocess.run(argv, capture_output=True, text=True, timeout=180, errors="replace",
                           stdin=subprocess.DEVNULL)
        return p.returncode, p.stdout or "", p.stderr or ""
    except FileNotFoundError:
        return 127, "", "command not found: %s" % argv[0]
    except subprocess.TimeoutExpired:
        return 124, "", "timed out"
    except OSError as e:
        return 1, "", str(e)


def _item_cmd(it: DItem, sock: str, kctx: str) -> List[str]:
    if it.kind == "image":
        return _dk(sock, "rmi", it.ident)
    if it.kind == "container":
        return _dk(sock, "rm", it.ident)
    if it.kind == "volume":
        return _dk(sock, "volume", "rm", it.ident)
    return ["kubectl", "--context", kctx, "delete", "pod", it.ident, "-n", it.ns]


def _docker_total(sock: str) -> Optional[int]:
    rc, o, _ = run(_dk(sock, "system", "df", "--format", "{{.Type}}|{{.Size}}|{{.Reclaimable}}"), 90)
    rows = [l.split("|") for l in o.splitlines() if l.count("|") == 2] if rc == 0 else []
    return sum(parse_size(r[1]) for r in rows) if rows else None


def _fresh(kind: str, it: DItem, sock: str, profile: str) -> Optional[DItem]:
    """The same item as it is right now (None = gone or unreadable)."""
    if kind == "pod":
        _, pods, _ = kube_pods(profile)
        return next((p for p in pods if p.ident == it.ident and p.ns == it.ns), None)
    inv = docker_inventory(sock)
    return next((x for x in (inv or {}).get(kind, []) if x.ident == it.ident), None)


def colima_remove(items: List[DItem], sock: str, kctx: str, profile: str, dry: bool) -> int:
    """List exactly what will be removed, ask for a typed yes, then remove one by one. Returns how many were removed."""
    global _MUTATION_ARMED
    todo = []
    for it in items:
        if it.blocked or not it.ident:
            print(c("  Not removable: %s — %s" % (it.label, it.blocked or "unsafe name"), YELLOW))
        else:
            todo.append(it)
    if not todo:
        return 0
    total = sum(i.size for i in todo)
    print()
    print(c("  This %s:" % ("would be removed (DRY-RUN: nothing runs)" if dry else "will be removed"), BOLD))
    for i in todo:
        print("   %-9s %-44s %10s" % (i.kind, trunc(i.label, 44), human(i.size) if i.size else "—"))
        print(c("             " + shlex.join(_item_cmd(i, sock, kctx)), DIM))
        if i.note:
            print(c("             ! " + i.note, YELLOW))
    if total:
        print("  Together about %s." % human(total))
    if any(i.kind == "volume" for i in todo):
        print(c("  ! Volumes %s." % VOLUME_WARNING, RED))
    if any(i.kind == "pod" for i in todo):
        print(c("  ! Pods owned by a Deployment / ReplicaSet / StatefulSet are recreated; pods without an owner "
                "are gone for good.", YELLOW))
    print(c("  Nothing is forced: Docker refuses anything still in use, and that item is skipped.", DIM))
    if dry:
        for i in todo:
            LOG.write("DRYRUN", "colima: would run %s" % shlex.join(_item_cmd(i, sock, kctx)))
        return 0
    answer = prompt("\n  Type yes to remove these %d item(s) (Enter cancels): " % len(todo))
    if answer.strip().lower() != "yes":
        print(c("  Cancelled — nothing was removed.", GREEN))
        LOG.write("COLIMA", "cancelled batch of %d item(s)" % len(todo))
        return 0
    before = _docker_total(sock)
    done = 0
    _MUTATION_ARMED = True
    try:
        for i in todo:
            fresh = _fresh(i.kind, i, sock, profile)
            if fresh is None:
                print(c("  skipped %s: it no longer exists" % i.label, YELLOW))
                LOG.write("COLIMA", "skipped %s %s: gone" % (i.kind, i.label))
                continue
            if fresh.blocked or not fresh.ident:
                print(c("  skipped %s: %s" % (i.label, fresh.blocked or "unsafe name"), YELLOW))
                LOG.write("COLIMA", "skipped %s %s: %s" % (i.kind, i.label, fresh.blocked))
                continue
            cmd = _item_cmd(fresh, sock, kctx)
            rc, out, err = _run_mutation(cmd, sock, kctx)
            if rc == 0:
                done += 1
                print(c("  removed %s %s" % (i.kind, i.label), GREEN))
                LOG.write("COLIMA", "removed %s %s (%s) via %s" % (i.kind, i.label, human(fresh.size), shlex.join(cmd)))
            else:
                why = (err or out).strip().splitlines()[0] if (err or out).strip() else "rc=%d" % rc
                print(c("  refused %s: %s" % (i.label, trunc(why, 90)), YELLOW))
                LOG.write("COLIMA", "failed %s %s rc=%d: %s" % (i.kind, i.label, rc, why))
    finally:
        _MUTATION_ARMED = False
    after = _docker_total(sock)
    print()
    if before is not None and after is not None:
        print(c("  Removed %d of %d item(s). Docker usage before %s, after %s: freed about %s inside Colima." % (
            done, len(todo), human(before), human(after), human(max(0, before - after))), BOLD))
        LOG.write("COLIMA", "batch done: %d/%d removed, docker system df %s -> %s" % (
            done, len(todo), human(before), human(after)))
        if done:
            print(c("  The Colima disk file on your computer may not shrink until the VM trims it.", DIM))
    else:
        print(c("  Removed %d of %d item(s)." % (done, len(todo)), BOLD))
        LOG.write("COLIMA", "batch done: %d/%d removed" % (done, len(todo)))
    return done


def colima_drill(ctx: Ctx, state: Dict[str, bool]) -> bool:
    """The  c  menu of the Docker / Colima area. Returns True when something was removed."""
    if ctx.opts.yes or not (sys.stdin.isatty() and sys.stdout.isatty()):
        print(c("  The Colima menu removes things only at a terminal, one confirmed batch at a time "
                "(never with -y or in a script).", YELLOW))
        return False
    running = colima_running()
    if not running or not shutil.which("docker"):
        print(c("  Colima is not running. Start Colima and re-scan; clean_linux never starts it.", YELLOW))
        return False
    profile = sorted(running)[0]
    if len(running) > 1:
        names = sorted(running)
        pick = prompt("  Which Colima profile? %s (Enter cancels) " % ", ".join(names))
        if pick not in names:
            return False
        profile = pick
    sock = running[profile]
    removed = False
    while True:
        inv = docker_inventory(sock)
        if inv is None:
            print(c("  Docker in colima %s did not answer; nothing to show." % profile, YELLOW))
            return removed
        kctx, pods, knote = kube_pods(profile)
        rows: List[DItem] = []
        print()
        print(c("── Inside Colima (%s) ── read-only until you confirm a removal" % profile, BOLD, CYAN))
        if kctx:
            print(c("  kubectl context: %s" % kctx, DIM))
        elif knote:
            print(c("  " + knote, DIM))
        for title, kind, lst in (("IMAGES", "image", inv["image"]), ("CONTAINERS", "container", inv["container"]),
                                 ("VOLUMES", "volume", inv["volume"]), ("PODS", "pod", pods)):
            if kind == "pod" and not kctx:
                continue
            print()
            print(c("  %s (%d)" % (title, len(lst)), BOLD))
            if not lst:
                print(c("     none", DIM))
            for it in sorted(lst, key=lambda x: (bool(x.blocked), -x.size)):
                rows.append(it)
                n = len(rows)
                tail = c("  [not selectable: %s]" % it.blocked, DIM) if it.blocked else (
                    c("  ! %s" % it.note, YELLOW) if it.kind != "image" or it.note else "")
                print("  %3d  %-40s %-34s %10s%s" % (n, trunc(it.label, 40), trunc(it.detail, 34),
                                                      human(it.size) if it.size else "—", tail))
        print()
        print("  %s remove by number (e.g. 1,3-5)   %s refresh   %s dry-run%s   %s back" % (
            c("N", BOLD), c("r", BOLD), c("d", BOLD), c(" (ON)", YELLOW) if state["dry"] else "", c("b", BOLD)))
        ch = prompt("\n  colima> ").lower()
        if ch in ("", "b", "back", "q"):
            return removed
        if ch == "r":
            continue
        if ch == "d":
            state["dry"] = not state["dry"]
            print(c("  Dry-run is now %s." % ("ON — only prints the commands" if state["dry"] else "OFF"), YELLOW))
            continue
        sel = parse_selection(ch, len(rows))
        if not sel:
            print(c("  Type item numbers from the list, e.g.  2  or  1,3-5.", YELLOW))
            continue
        if colima_remove([rows[i - 1] for i in sel], sock, kctx, profile, state["dry"]):
            removed = True
        prompt("\n  Press Enter to continue… ")


# ---------------------------------------------------------------- Wine & Bottles

BOTTLES_ID = "com.usebottles.bottles"


def scan_wine(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    owners = [BOTTLES_ID]
    for B in (j(VAR_APP, BOTTLES_ID, "data", "bottles"), j(XDG_DATA, "bottles")):
        if not isdir(B):
            continue
        tpl = children(j(B, "templates"))
        if tpl:
            out.append(mk("wine", "Bottles — bottle templates", REV,
                          "A pre-built copy of a fresh bottle that Bottles uses to create new bottles faster.",
                          paths=tpl, location=j(B, "templates"), owners=owners,
                          impact="The next new bottle takes a few minutes longer to create; existing bottles are "
                                 "not affected."))
        tmp = children(j(B, "temp"))
        if tmp:
            out.append(mk("wine", "Bottles — temp downloads", REC, "Temporary files of component downloads.",
                          paths=tmp, location=j(B, "temp"), owners=owners))
        crash = j(B, "crash.log")
        if _regular_file(crash) and os.path.getsize(crash) > 100_000:
            out.append(mk("wine", "Bottles — crash log", REC, "Crash log of Bottles.", paths=[crash], owners=owners))
        configs, readable = "", True
        for b in children(j(B, "bottles")):
            if isdir(b):
                try:
                    with open(j(b, "bottle.yml"), "r", encoding="utf-8", errors="replace") as fh:
                        configs += fh.read()
                except OSError:
                    readable = False
        unused: List[str] = []
        for kind in ("runners", "dxvk", "vkd3d", "nvapi", "latencyflex"):
            vers = [p for p in children(j(B, kind)) if isdir(p)]
            if len(vers) > 1 and readable:
                newest = max(vers, key=lambda p: (parse_version(os.path.basename(p)), mtime(p)))
                unused += [p for p in vers if p != newest and os.path.basename(p) not in configs]
        if unused:
            out.append(mk("wine", "Bottles — unused runners/components", REV,
                          "No bottle refers to these versions and a newer one is installed.", paths=unused,
                          location=B, owners=owners, impact="Bottles can download them again."))
        ctx.claim(B)
    caches = [p for p in (j(XDG_CACHE, "wine"), j(XDG_CACHE, "winetricks")) if isdir(p)]
    if caches:
        ctx.claim(*caches)
        out.append(mk("wine", "Wine downloads (Gecko/Mono installers)", REC, "Installers Wine downloads again if needed.",
                      paths=caches, owners=["wine", "winetricks"]))
    prefix = j(HOME, ".wine")
    if isdir(prefix):
        ctx.claim(prefix)
        if du(prefix) >= 500e6:
            out.append(mk("wine", "Wine prefix ~/.wine (Windows programs and their settings)", KEEP,
                          "Holds Windows programs you installed with Wine.", paths=[prefix], action=ACT_TRASH,
                          owners=["wine", "wine64", "wineserver", "wine64-preloader"],
                          impact="Moved to Trash; installed Windows programs are gone."))
    return out

# ---------------------------------------------------------------- Hidden space hogs

HOG_MIN = 500_000_000  # single files at least this big inside app data get reported
HOG_KINDS = [
    (re.compile(r"(^rootfs|^disk$|^datadisk$|\.(img|raw|qcow2|vmdk|vdi|hdd|sparseimage))$", re.I),
     "virtual-machine disk", "Disk image of a virtual machine the app runs in the background."),
    (re.compile(r"\.(safetensors|gguf|ggml|onnx|pt|pth|ckpt|mlmodel|npz)$", re.I),
     "AI model", "A downloaded machine-learning model; the app downloads it again if needed."),
    (re.compile(r"\.(zst|zip|xz|gz|tgz|tar|7z|deb|rpm|appimage)$", re.I),
     "compressed download", "An archive or installer the app downloaded."),
    (re.compile(r"\.(mov|mp4|m4v|mkv|webm)$", re.I), "video", "A large video stored inside app data."),
]
# program parts: never offered
HOG_PROGRAM_RE = re.compile(r"\.so(\.\d+)*$|\.(asar|jar|exe|dll|bin)$", re.I)


def _hog_kind(name: str) -> Tuple[str, str]:
    # archives first: "rootfs.img.zst" is a download, not the disk itself
    if HOG_KINDS[2][0].search(name):
        return HOG_KINDS[2][1], HOG_KINDS[2][2]
    for rx, kind, why in HOG_KINDS:
        if rx.search(name):
            return kind, why
    return "large file", "A very large file stored inside app data."


def scan_hogs(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    cvm = j(XDG_CONFIG, "Claude", "vm_bundles")
    if isdir(cvm) and not ctx.is_claimed(cvm):
        ctx.claim(cvm)
        out.append(mk("hogs", "Claude desktop — VM for agent & code features", REV,
                      "Virtual machine the Claude app downloads to run code in a sandbox.", paths=[cvm],
                      action=ACT_TRASH, owners=CLAUDE_OWNERS, impact="Claude downloads it again when needed."))
    skip = {j(XDG_DATA, "flatpak"), "/var/lib/flatpak", TRASH_HOME}
    roots = [XDG_CONFIG, XDG_DATA, VAR_APP] + [
        p for p in _dot_dirs() if os.path.basename(p) not in (".cache", ".var", ".local", ".config")
        and not CRED_RE.search(os.path.basename(p)) and not in_protected_tree(p) and not _has_credentials(p)]
    seen: Set[Tuple[int, int]] = set()
    for root in roots:
        try:
            dev = os.lstat(root).st_dev
        except OSError:
            continue
        for dirpath, dirnames, filenames in os.walk(root, onerror=lambda e: setattr(ctx, "unreadable",
                                                                                   ctx.unreadable + 1)):
            if ctx.covered(dirpath) or dirpath in skip or in_protected_tree(dirpath):
                dirnames[:] = []
                continue
            dirnames[:] = [d for d in dirnames if not os.path.islink(j(dirpath, d)) and not CRED_RE.search(d)
                           and d.lower() not in CRED_DIR_NAMES and d not in VCS_DIRS]
            for fn in filenames:
                p = j(dirpath, fn)
                try:
                    st = os.lstat(p)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode) or st.st_dev != dev or st.st_blocks * 512 < HOG_MIN:
                    continue
                if CRED_RE.search(fn) or fn.endswith(CODE_ARTIFACTS) or HOG_PROGRAM_RE.search(fn) \
                        or st.st_mode & 0o111 or ctx.covered(p) or (st.st_dev, st.st_ino) in seen:
                    continue
                seen.add((st.st_dev, st.st_ino))
                owner = os.path.basename(root) if os.path.basename(root).startswith(".") and \
                    os.path.dirname(root) == HOME else p[len(root) + 1:].split("/")[0]
                kind, why = _hog_kind(fn)
                if kind == "compressed download":
                    unpacked = re.sub(r"\.[^.]+$", "", p)
                    if unpacked != p and os.path.exists(unpacked):
                        why += " It is already unpacked to '%s'; this copy is only kept for re-installs." % \
                            os.path.basename(unpacked)
                ctx.claim(p)
                out.append(mk("hogs", "%s: %s (%s)" % (owner, kind, fn), REV,
                              why + " Last modified %d days ago." % age_days(p), paths=[p], location=p,
                              action=ACT_TRASH, owners=[owner.lstrip(".")], apparent=st.st_size,
                              impact="Moved to Trash. The app may need to download or rebuild it."))
    try:
        swap = os.stat("/swapfile").st_size
    except OSError:
        swap = 0
    if swap >= 1e9:
        out.append(mk("hogs", "Swap file /swapfile", KEEP,
                      "Linux swap space; resize only with care (`sudo swapoff`, recreate).", paths=["/swapfile"],
                      action=ACT_NONE))
    fp = "/var/lib/flatpak"
    if isdir(fp) and du(fp) >= 1e9:
        out.append(mk("hogs", "Flatpak system installation (/var/lib/flatpak)", KEEP,
                      "Apps and runtimes; the repo shares files with installed apps through hardlinks, so it is "
                      "not a separate copy. Use the Flatpak area to remove unused parts.", paths=[fp],
                      action=ACT_NONE))
    return out


# ---------------------------------------------------------------- Downloads

ARCHIVE_EXTS = (".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".rar", ".7z", ".tar", ".gz", ".bz2", ".xz")


def _mounted_images() -> Set[str]:
    out = set()
    for f in glob.glob("/sys/block/loop*/loop/backing_file"):
        try:
            with open(f, "r", errors="replace") as fh:
                out.add(fh.read().strip())
        except OSError:
            continue
    return out


def deb_installed(file_version: str, status: str, version: str) -> bool:
    """Is the same or a newer version of this package installed? Unsure means no."""
    if not _installed(status) or not version or not file_version:
        return False
    if version == file_version:
        return True
    if "~" in version + file_version:
        return False

    def key(v):
        epoch, _, rest = v.rpartition(":")
        return int(epoch) if epoch.isdigit() else 0, tuple(int(n) for n in re.findall(r"\d+", rest))
    return key(version) > key(file_version)


def _download_finding(ctx: Ctx, p: str, debs: Dict[str, Tuple[str, str]], mounted: Set[str]) -> Optional[Finding]:
    n = os.path.basename(p)
    low = n.lower()
    try:
        st = os.lstat(p)
    except OSError:
        return None
    if stat.S_ISLNK(st.st_mode):
        return None
    is_d = stat.S_ISDIR(st.st_mode)
    age = (NOW - (newest_mtime(p, depth=3) if is_d else st.st_mtime)) / DAY
    old = age >= ctx.opts.old_days

    def f(title, rec, why, impact="Moved to Trash; download it again if needed."):
        if is_d and has_cluster_config(p):
            return mk("downloads", title, KEEP, why + " Holds Colima / Kubernetes settings (colima.yaml or "
                      "kubeconfig): information only.", paths=[p], action=ACT_NONE, keep_zero=True)
        if is_d and contains_credentials(p):
            rec = REV if rec == REC else rec
            why += " Contains key/login files (for example kubeconfig or credentials): look inside first."
            impact = "Moved to Trash, where it stays until the Trash is emptied (permanent). " + impact
        return mk("downloads", title, rec, why, paths=[p], action=ACT_TRASH, impact=impact)

    if low.endswith(PARTIAL_EXTS):
        return f("Incomplete download: %s" % n, REC, "A download that never finished (%d days old)." % age) \
            if age > 1 else None
    if not is_d and low.endswith(".deb"):
        rc, o, _ = run(["dpkg-deb", "-f", p, "Package", "Version"], 60)
        info = dict(re.findall(r"^(Package|Version):\s*(\S+)", o, re.M)) if rc == 0 else {}
        pkg = info.get("Package", "")
        if pkg and deb_installed(info.get("Version", ""), *debs.get(pkg, ("", ""))):
            return None              # reported (and claimed) by Duplicate Packages
        return f("Installer not installed: %s" % n, REV,
                 "%s is not installed from this file (%d days old)." % (pkg or "This package", age))
    if not is_d and low.endswith(".appimage"):
        return f("AppImage in Downloads: %s" % n, REV,
                 "It is the app itself; move it to ~/Applications if you use it, or delete it.")
    if not is_d and low.endswith((".rpm", ".run", ".sh")):
        return f("Installer: %s" % n, REV, "Installer/script not touched for %d days." % age) \
            if old and st.st_size >= 1e6 else None
    if not is_d and low.endswith((".iso", ".img")):
        return f("Disk image: %s" % n, REV, "Not touched for %d days." % age) \
            if old and p not in mounted else None
    if not is_d and low.endswith(ARCHIVE_EXTS):
        stem = n
        for e in ARCHIVE_EXTS:
            if low.endswith(e):
                stem = n[: -len(e)]
                break
        if stem and os.path.exists(os.path.join(os.path.dirname(p), stem)) and age >= 7:
            return f("Already-extracted archive: %s" % n, REC, "Its contents were extracted to '%s'." % stem)
        return f("Old archive: %s" % n, REV, "Not touched for %d days." % age) if old else None
    if not is_d and low.endswith(".torrent") and age > 7:
        return f("Torrent file: %s" % n, REC, "Small .torrent link file; the download itself is elsewhere.")
    return f("Old download: %s" % n, REV, "In Downloads and not touched for %d days." % age) if old else None


CLUSTER_FILE_RE = re.compile(r"^(colima\.ya?ml|\.?kube_?config[^/]*)$", re.I)


def has_cluster_config(path: str, budget: int = 20000) -> bool:
    """A folder holding Colima or Kubernetes settings (too big or unreadable to check counts as yes)."""
    seen, errors = 0, []
    for _, dirnames, filenames in os.walk(path, onerror=errors.append):
        seen += len(dirnames) + len(filenames)
        if seen > budget or any(CLUSTER_FILE_RE.match(n) for n in filenames):
            return True
    return bool(errors)


def scan_downloads(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    dl = USER_DIRS["DOWNLOADS"]
    debs = {name.split(":")[0]: (st, ver) for st, name, ver, _ in (ctx.dpkg or []) if _installed(st)}
    mounted = _mounted_images()
    for p in children(dl, exclude=(".DS_Store", ".localized", ".directory")):
        if CRED_RE.search(os.path.basename(p)) or ctx.is_claimed(p):
            continue
        found = _download_finding(ctx, p, debs, mounted)
        if found:
            ctx.claim(p)
            out.append(found)
    aws = os.path.join(HOME, "aws")
    if os.path.isfile(os.path.join(aws, "install")) and os.path.exists(os.path.join(aws, "dist", "aws")) \
            and os.path.isdir("/usr/local/aws-cli") and not ctx.is_claimed(aws):
        ctx.claim(aws)
        out.append(mk("downloads", "AWS CLI installer folder (already installed)", REC,
                      "The unpacked awscliv2 installer; AWS CLI is installed in /usr/local/aws-cli.", paths=[aws],
                      action=ACT_TRASH, impact="Moved to Trash; `aws` keeps working."))
    return out


# ---------------------------------------------------------------- Large files, duplicates, clutter

FILE_KINDS = [((".mov", ".mp4", ".mkv", ".avi", ".m4v", ".webm"), "video"),
              ((".dmg", ".iso", ".img", ".pkg", ".deb", ".appimage", ".rpm"), "disk image / installer"),
              ((".gguf", ".safetensors"), "AI model"),
              ((".zip", ".rar", ".7z", ".tar", ".gz", ".tgz", ".xz"), "archive"),
              ((".vmdk", ".vdi", ".qcow2", ".utm", ".pvm", ".vmwarevm", ".raw", ".hdd"), "virtual-machine disk"),
              ((".log", ".txt"), "log/text"), ((".ipa", ".apk", ".aab"), "app package"),
              ((".psd", ".tif", ".tiff", ".cr2", ".nef"), "image"), ((".wav", ".aiff", ".flac"), "audio")]

def scan_large(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    items = sorted(ctx.walk().large, reverse=True)
    for sz, p in items[:40]:
        if ctx.is_claimed(p):
            continue
        kind = "file"
        for exts, k in FILE_KINDS:
            if p.lower().endswith(exts):
                kind = k
                break
        out.append(mk("large", "%s (%s)" % (os.path.basename(p), kind), REV,
                      "Large %s, last modified %d days ago. Delete or move to an external drive if you "
                      "don't need it here." % (kind, age_days(p)), paths=[p], size=sz, action=ACT_TRASH,
                      location=p))
    return out


def scan_dupes(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    D = USER_DIRS["DOWNLOADS"]
    for g in ctx.walk().dupes():
        g = [p for p in g if os.path.exists(p)]
        if len(g) < 2:
            continue
        # never keep a copy that another area already offers to remove
        g.sort(key=lambda p: (ctx.covered(p), os.path.basename(p).startswith("."),
                              1 if p.startswith(D + "/") else 0, mtime(p), len(p)))
        keep, rest = g[0], g[1:]
        if ctx.covered(keep):
            continue
        rest = [p for p in rest if not ctx.covered(p)]       # another area already offers these
        if not rest:
            continue
        out.append(mk("dupes", "Duplicate ×%d: %s" % (len(g), os.path.basename(keep)), REV,
                      "Identical content (SHA-1 verified). Keeping %s." % short(keep),
                      paths=rest, action=ACT_TRASH, location=keep))
    out.sort(key=lambda f: f.size, reverse=True)
    return out


SCREENSHOT_RE = re.compile(r"^(Screenshot|Screencast)( from)? ")


def scan_clutter(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    w = ctx.walk()

    def add(title, paths, rec, why, **kw):
        # never remove anything a git repository tracks (or may track: unreadable index counts as tracked)
        paths = [p for p in paths if not ctx.covered(p) and not git_tracked(p)]
        if paths:
            out.append(mk("clutter", "%s (%d)" % (title, len(paths)), rec, why, paths=paths, keep_zero=True, **kw))

    add(".DS_Store files", w.ds_store, REC, "macOS folder view settings; of no use on Linux.")
    add("AppleDouble '._' files", w.appledouble, REC, "Metadata shadow files copied from a Mac.")
    add("Windows thumbnail files (Thumbs.db)", w.thumbs, REC, "Thumbnail databases copied from Windows.")
    add("Office temporary/lock files", w.office_tmp, REC, "~$ and .~lock files left behind by office suites.")
    add("Incomplete downloads elsewhere", w.partial, REC, "Unfinished download files older than 2 days.",
        action=ACT_TRASH)
    bl_out = [p for p, repo in w.broken if not repo]
    bl_repo = [p for p, repo in w.broken if repo]
    for d in (os.path.join(HOME, "bin"), os.path.join(HOME, ".local", "bin"), "/usr/local/bin"):
        bl_out += [p for p in children(d) if _broken_link(p) and p not in bl_out]

    def external(p):
        try:
            return os.readlink(p).startswith(("/media/", "/mnt/", "/run/media/"))
        except OSError:
            return True

    system = [p for p in bl_out if under(p, "/usr/local/bin")]
    mine = [p for p in bl_out if p not in system]
    add("Broken symbolic links", [p for p in mine if not external(p)], REC,
        "Shortcuts pointing to files that no longer exist.", mode="brokenlinks")
    add("Broken links to removable drives", [p for p in mine if external(p)], REV,
        "Their target may come back when the drive is connected.", mode="brokenlinks")
    add("Broken links in /usr/local/bin", system, REC, "Commands whose program was uninstalled.",
        mode="brokenlinks", sudo=True)
    if bl_repo:       # information only: such links are often tracked on purpose (icon themes, dotfiles ...)
        out.append(mk("clutter", "Broken links inside git projects (%d)" % len(bl_repo), KEEP,
                      "Links inside a git project that point nowhere. They are usually intentional (they may only "
                      "resolve after an install script runs) and are often tracked by git. clean_linux never "
                      "removes anything inside a git project from this area. Examples: %s"
                      % ", ".join(short(p) for p in bl_repo[:3]),
                      paths=bl_repo, action=ACT_NONE, size=0, keep_zero=True,
                      impact="Nothing is changed."))
    add("Empty folders", [p for p in w.empty_dirs if not ctx.is_claimed(p)], REV,
        "Folders with nothing inside (outside git projects).", mode="emptydirs")
    pictures = USER_DIRS["PICTURES"]
    shots = [p for d in (os.path.join(pictures, "Screenshots"), pictures) for p in children(d)
             if _regular_file(p) and SCREENSHOT_RE.match(os.path.basename(p)) and age_days(p) >= 30
             and not ctx.is_claimed(p)]
    add("Old screenshots & screen recordings", shots, REV,
        "Screenshots older than 30 days in %s." % short(pictures), action=ACT_TRASH)
    return out


# ---------------------------------------------------------------- APT packages & kernels


def _kernel_size(version: str) -> int:
    base = _kbase(version)
    paths = glob.glob("/boot/*-" + version) + ["/usr/lib/modules/" + version] + glob.glob("/usr/src/*-%s*" % base)
    return sum(du(p) for p in paths if os.path.lexists(p))


def _dir_owners(d: str) -> Optional[Set[str]]:
    """Packages owning a module folder; empty set = unowned; None = unknown."""
    owners: Set[str] = set()
    for q in (d, d.replace("/usr/lib/", "/lib/", 1)):
        rc, o, e = run(["dpkg-query", "-S", q], 30)
        if rc == 0:
            for line in o.splitlines():
                if ": " in line:
                    owners.update(x.strip().split(":")[0] for x in line.rsplit(": ", 1)[0].split(","))
        elif "no path found" not in e:
            return None
    return owners


# clean_linux never passes -y: apt asks its own question before it removes or purges anything
APT_ASK = ["-o", "APT::Get::Assume-Yes=false", "-o", "quiet=0"]


def kernel_in_use(name: str, ks: Optional[dict]) -> str:
    """The kernel version in a package name when that kernel is installed or running (or that is unknown)."""
    m = re.search(r"\d+\.\d+\.\d+-\d+(?:-[a-z0-9]+)*", name)
    if not m:
        return ""
    v = m.group(0)
    if not ks or not ks.get("running"):
        return v
    # compare the ABI base only: flavours can contain hyphens (-generic-64k), and holding too much is safe
    live = {_kbase(x) for x in (ks.get("installed") or [])} | {_kbase(ks["running"])}
    return v if _kbase(v) in live else ""


def postrm_version(name: str, info_dir: str = "") -> str:
    """The `version=` a removal script sets for itself ('' when there is none or it cannot be read)."""
    base = glob.escape(name.split(":")[0])
    d = info_dir or DPKG_INFO
    for p in glob.glob(os.path.join(d, base + ".postrm")) + glob.glob(os.path.join(d, base + ":*.postrm")):
        try:
            with open(p, "r", errors="replace") as fh:
                m = re.search(r"^\s*version=(\S+)", fh.read(2000000), re.M)
        except OSError:
            continue
        if m:
            return m.group(1)
    return ""


def scan_packages(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    rows = ctx.dpkg
    if rows is None:
        return out
    ks = ctx.kernel_state
    apt = {"sudo": True, "action": ACT_CMD}
    rc, o, _ = run(["dpkg", "--print-architecture"], 10)
    native = o.strip() if rc == 0 else ""
    if ks and ks["installed"] and ks["running"]:
        running = ks["running"]
        keep, remove = select_kernels(ks["installed"], running, ctx.opts.keep_kernels)
        remove = [v for v in remove if v != running]
        pkgs = pkgs_for_versions(rows, remove) if remove else []
        if pkgs:
            newest = max(ks["installed"], key=kver_key)
            fallback = [v for v in keep if v not in (running, newest)]
            out.append(mk("packages", "Old kernels (keep %s)" % ", ".join(keep), REC,
                          "Kernels you no longer boot. Kept: %s (running), %s (newest), %s (fallback)."
                          % (running, newest, ", ".join(fallback) or "none"),
                          size=sum(_kernel_size(v) for v in remove), est=True,
                          cmds=[["apt-get", "purge"] + APT_ASK + pkgs], location="/boot",
                          impact="You can no longer pick these kernels in the boot menu.", **apt))
        orphans = orphan_headers(rows, running)
        if orphans:
            vers = sorted({HEADERS_RE.match(n).group(1) for n in orphans})
            size = sum(du("/usr/src/" + n) for n in orphans if isdir("/usr/src/" + n))
            out.append(mk("packages", "Kernel headers without a kernel (%s)" % ", ".join(vers), REV,
                          "Headers for kernel %s, which is no longer installed. Packages marked as manually "
                          "installed are kept by autoremove." % ", ".join(vers), size=size, est=True,
                          cmds=[["apt-get", "purge"] + APT_ASK + orphans], location="/usr/src",
                          impact="Nothing changes for your installed kernels; DKMS (NVIDIA) builds use the headers "
                                 "of installed kernels.", **apt))
    rc, o, _ = run(["apt-get", "-s", "autoremove"], 120)
    unused = re.findall(r"^Remv (\S+)", o, re.M) if rc == 0 else []
    if unused:
        out.append(mk("packages", "Unused dependencies (apt autoremove) — %d" % len(unused), REC,
                      "Installed as dependencies and no longer needed: %s" % trunc(", ".join(unused), 160),
                      size=0, keep_zero=True, cmds=[["apt-get", "autoremove", "--purge"] + APT_ASK],
                      impact="apt shows its own list before removing.", **apt))
    removed = config_only_packages(rows, native)
    shared = [(n, purge_shared_resources(n)) for n, _ in removed]
    shared = [(n, w) for n, w in shared if w]
    held = {n for n, _ in shared}
    for n, _ in removed:
        v = kernel_in_use(n.split(":")[0], ks) or kernel_in_use(postrm_version(n), ks)
        if v and n not in held:
            shared.append((n, ["kernel %s is installed or running" % v]))
    if shared:
        sh_names = {n for n, _ in shared}
        removed = [(n, st) for n, st in removed if n not in sh_names]
        out.append(mk("packages", "Settings left by removed packages that are not safe to purge (%d)"
                      % len(shared), KEEP,
                      "Purging these would also run their removal script, which touches (or may touch) things "
                      "in use now: %s. clean_linux does not offer to purge them; leave "
                      "them, or run `sudo apt purge <name>` yourself only after checking the script in "
                      "/var/lib/dpkg/info/<name>.postrm."
                      % trunc("; ".join("%s (%s)" % (n, ", ".join(w)) for n, w in shared), 600),
                      size=0, action=ACT_NONE, keep_zero=True,
                      impact="Nothing is changed. The leftover files are small configuration files."))
    if removed:
        names = [n for n, _ in removed]
        half = [n for n, st in removed if st == "ic"]
        why = ("Packages that were removed but left config files behind (old kernels, drivers, tools). Purging "
               "removes those leftovers. %s" % trunc(", ".join(names), 160))
        if half:
            why += " %d are in a half-removed state (marked install, only config files present); purging " \
                   "resolves that." % len(half)
        size = 0
        installed_versions = set(ks["installed"]) if ks else set()
        vers = {m.group(1) for n in names for m in
                [re.match(r"^linux-.*?(\d+\.\d+\.\d+-\d+(?:-[a-z0-9]+)+)(:\w+)?$", n)] if m}
        for v in vers - installed_versions:
            size += du("/usr/lib/modules/" + v)
        out.append(mk("packages", "Settings left by removed packages (%d)" % len(removed), REC, why, size=size,
                      est=True, keep_zero=True, cmds=[["apt-get", "purge"] + APT_ASK + names],
                      impact="Leftover configuration files are removed; the packages' removal scripts also rebuild the "
                             "boot files (update-initramfs / update-grub).", **apt))
    if ks and ks["running"] and ks["installed"]:
        stray = []
        for v in listdir("/usr/lib/modules"):
            d = "/usr/lib/modules/" + v
            if not isdir(d) or not _modules_dir_removable(v) or os.path.exists("/boot/vmlinuz-" + v):
                continue
            owners = _dir_owners(d)
            if owners is None or owners:     # owned (e.g. by an 'rc' package): the purge above handles it
                continue
            stray.append(d)
        if stray:
            out.append(mk("packages", "Leftover kernel module folders (%d)" % len(stray), REV,
                          "Module index files of a kernel that is no longer installed.", paths=stray,
                          location="/usr/lib/modules", sudo=True,
                          impact="Nothing uses them without their kernel."))
    debs = glob.glob("/var/cache/apt/archives/*.deb")
    if debs:
        out.append(mk("packages", "Downloaded package files (apt cache)", REC, "Package files already installed.",
                      size=sum(du(p) for p in debs), paths=debs, cmds=[["apt-get", "clean"]],
                      location="/var/cache/apt/archives", impact="apt downloads packages again when needed.", **apt))
    rc, o, _ = run(["apt", "list", "--installed"], 120, env={"LANG": "C", "LC_ALL": "C"})
    local = [l.split("/")[0] for l in o.splitlines() if "[installed,local]" in l] if rc == 0 else []
    if local:
        out.append(mk("packages", "Packages no longer offered by any repository (%d)" % len(local), KEEP,
                      "These came from an older release or a manual .deb. 'local' does NOT mean unneeded: the list "
                      "can include apps and dependencies you use. clean_linux never removes them: %s"
                      % ", ".join(local), size=0, action=ACT_NONE, keep_zero=True,
                      impact="Review with `apt list --installed | grep local` and remove individual packages with "
                             "`sudo apt remove <name>` only if you are sure."))
    return out

# ---------------------------------------------------------------- Duplicate packages

DEB_APP_DIRS = ["/usr/share/applications", "/usr/local/share/applications"]
JDK_GLOBS = ["/usr/lib/jvm/*", "/opt/*jdk*", "/opt/*jre*", "~/.jdks/*", "~/.sdkman/candidates/java/*"]
# Flatpak app id -> .deb package names of the same application (when the names do not already match)
FLATPAK_DEB_NAMES = {
    "com.brave.Browser": ["brave-browser"], "com.spotify.Client": ["spotify-client"],
    "com.google.Chrome": ["google-chrome-stable"], "org.chromium.Chromium": ["chromium", "chromium-browser"],
    "com.visualstudio.code": ["code"], "com.discordapp.Discord": ["discord"], "com.slack.Slack": ["slack-desktop"],
    "io.dbeaver.DBeaverCommunity": ["dbeaver-ce"], "com.getpostman.Postman": ["postman"],
    "org.onlyoffice.desktopeditors": ["onlyoffice-desktopeditors"], "org.mozilla.firefox": ["firefox"],
    "org.libreoffice.LibreOffice": ["libreoffice-core"], "org.videolan.VLC": ["vlc"], "com.adobe.Reader": ["acroread"],
}
GENERIC_APP_NAMES = {"client", "desktop", "app", "application", "editor", "viewer", "browser", "studio"}
CONTAINER_PKG_RE = re.compile(r"^(docker|containerd|colima|lima|kube|kind|nvidia|linux-)")


def _simulate_remove(pkg: str, verb: str = "remove") -> Tuple[Optional[Set[str]], bool]:
    """(packages `apt-get remove pkg` would remove, whether it would install anything); None = unknown."""
    rc, o, _ = run(["apt-get", "-s", verb, pkg], 120, env={"LANG": "C", "LC_ALL": "C"})
    if rc != 0:
        return None, False
    return ({n.split(":")[0] for n in re.findall(r"^(?:Remv|Purg) (\S+)", o, re.M)},
            bool(re.search(r"^Inst ", o, re.M)))


def _deb_apps(flatpak: Dict[str, dict], installed: Set[str]) -> Dict[str, Dict[str, str]]:
    """{flatpak app id: {.deb package of the same app: its menu file or ''}}."""
    files = [p for d in DEB_APP_DIRS for p in _gl(d, "*.desktop")]
    owner: Dict[str, str] = {}
    if files:
        _, o, _ = run(["dpkg-query", "-S"] + files, 60)        # exit 1 just means some file is unowned
        for line in o.splitlines():
            pkgs, sep, path = line.partition(": ")
            if sep:
                owner[path.strip()] = pkgs.split(",")[0].split(":")[0]
    found: Dict[str, Dict[str, str]] = {}
    for app in flatpak:
        last = app.split(".")[-1].lower()
        for p, pkg in owner.items():
            stem = os.path.basename(p)[:-len(".desktop")].lower()
            same = pkg in FLATPAK_DEB_NAMES.get(app, []) or stem == app.lower() or \
                (last not in GENERIC_APP_NAMES and (stem == last or pkg == last)
                 and flatpak[app]["name"] != ""
                 and read_desktop_file(p).get("Name", "").lower() == flatpak[app]["name"].lower())
            if same and pkg in installed and read_desktop_file(p).get("NoDisplay", "").lower() != "true":
                found.setdefault(app, {})[pkg] = p
        for pkg in FLATPAK_DEB_NAMES.get(app, []):
            if pkg in installed:
                found.setdefault(app, {}).setdefault(pkg, "")
    return found


def _dup_deb(pkg: str, app: str, menu: str, copies: int) -> Finding:
    title = "%s: .deb copy (also installed as Flatpak %s)" % (pkg, app)
    rc, o, _ = run(["dpkg-query", "-W", "-f=${Installed-Size}", pkg], 20)
    size = int(o) * 1024 if rc == 0 and o.strip().isdigit() else 0
    removed, installs = _simulate_remove(pkg)
    blocked = ""
    if CONTAINER_PKG_RE.match(pkg):
        blocked = "it is a system/container package"
    elif removed is None:
        blocked = "apt could not simulate the removal"
    elif removed != {pkg} or installs:
        blocked = "removing it would also change: %s" % trunc(", ".join(sorted(removed - {pkg})) or "other packages",
                                                             200)
    if blocked:
        return mk("duppkgs", title, KEEP, "The same app is installed twice. Information only: %s." % blocked,
                  size=size, action=ACT_NONE, keep_zero=True, location=menu)
    return mk("duppkgs", title, REV, "The same app is installed twice. apt simulation: removes only %s. Choose "
              "which copy you keep." % pkg, size=size, est=True, action=ACT_CMD, sudo=True, keep_zero=True,
              cmds=[["apt-get", "remove"] + APT_ASK + [pkg]], location=menu, owners=[pkg],
              group="app:" + app, copies=copies,
              impact="apt removes the .deb copy and asks first; the Flatpak copy stays. Settings are not purged.")


def _dup_flatpak(app: str, inst: str, group: str, copies: int, other: str) -> Finding:
    where = os.path.join(_flatpak_base(inst), "app", app)
    root = inst == "system"
    return mk("duppkgs", "%s: Flatpak %s copy (also installed as %s)" % (app, inst, other), REV,
              "The same app is installed twice. Choose which copy you keep.", size=du(where), est=True,
              action=ACT_CMD, cmds=[["flatpak", "uninstall", "--" + inst, app]], interactive=True, sudo=root,
              elevate="polkit" if root else "", location=where, owners=[app], keep_zero=True, group=group,
              copies=copies, impact="Flatpak asks before removing. Your data in ~/.var/app/%s is kept." % app)


def _jdks() -> Dict[str, List[str]]:
    """{real JDK folder: symlinks that lead to it}."""
    found: Dict[str, List[str]] = {}
    for pat in JDK_GLOBS:
        for p in sorted(glob.glob(HOME + pat[1:] if pat.startswith("~") else pat)):
            real = os.path.realpath(p)
            if os.path.isfile(os.path.join(real, "bin", "javac")):
                links = found.setdefault(real, [])
                if os.path.islink(p) and p not in links:
                    links.append(p)
    return found


def _nvidia_loaded() -> str:
    try:
        with open(os.path.join(PROC_ROOT, "driver", "nvidia", "version"), "r", errors="replace") as fh:
            m = re.search(r"\b(\d{3}\.\d+(?:\.\d+)?)\b", fh.readline())
        return m.group(1) if m else ""
    except OSError:
        return ""


def scan_duppkgs(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    rows = ctx.dpkg or []
    debs = {n.split(":")[0]: (st, ver) for st, n, ver, _ in rows if _installed(st)}
    flatpak = ctx.flatpak or {}
    # (a) one app through two channels
    apps = _deb_apps(flatpak, set(debs)) if flatpak else {}
    for app in sorted(flatpak):
        insts = sorted(i for i in flatpak[app].get("inst", ()) if i in ("user", "system"))
        pkgs = apps.get(app, {})
        copies = len(insts) + len(pkgs)
        if copies < 2:
            continue
        for pkg, menu in sorted(pkgs.items()):
            out.append(_dup_deb(pkg, app, menu, copies))
        for inst in insts:
            others = ["Flatpak " + i for i in insts if i != inst] + [".deb " + p for p in sorted(pkgs)]
            out.append(_dup_flatpak(app, inst, "app:" + app, copies, ", ".join(others)))
    # (b) installer files for a package version that is already installed
    for p in children(USER_DIRS["DOWNLOADS"]):
        if not p.lower().endswith(".deb") or CRED_RE.search(os.path.basename(p)) or ctx.is_claimed(p) \
                or os.path.islink(p) or not os.path.isfile(p):
            continue
        rc, o, _ = run(["dpkg-deb", "-f", p, "Package", "Version"], 60)
        info = dict(re.findall(r"^(Package|Version):\s*(\S+)", o, re.M)) if rc == 0 else {}
        pkg, ver = info.get("Package", ""), info.get("Version", "")
        if pkg and deb_installed(ver, *debs.get(pkg, ("", ""))):
            ctx.claim(p)
            out.append(mk("duppkgs", "Installer of an installed package: %s" % os.path.basename(p), REV,
                          "%s %s; version %s is installed." % (pkg, ver, debs[pkg][1]), paths=[p],
                          action=ACT_TRASH, impact="Moved to Trash; download it again if needed."))
    # (c) side-by-side versions: information only
    drivers = sorted(n for st, n, _, _ in rows if _installed(st) and re.match(r"^nvidia-driver-\d+", n))
    if len(drivers) > 1:
        loaded = _nvidia_loaded()
        out.append(mk("duppkgs", "%d NVIDIA driver packages installed" % len(drivers), KEEP,
                      "Installed: %s. %sRemoving the wrong one breaks graphics, so clean_linux never removes a "
                      "driver." % (", ".join(drivers), ("The loaded driver is %s. " % loaded) if loaded else ""),
                      size=0, action=ACT_NONE, keep_zero=True,
                      impact="Decide in Software & Updates > Additional Drivers, not here."))
    jdks = _jdks()
    if len(jdks) > 1:
        java = shutil.which("java")
        lines = []
        for real, links in sorted(jdks.items()):
            ver = ""
            try:
                with open(os.path.join(real, "release"), "r", errors="replace") as fh:
                    m = re.search(r'^JAVA_VERSION="([^"]+)"', fh.read(20000), re.M)
                    ver = m.group(1) if m else ""
            except OSError:
                pass
            lines.append("%s%s%s%s" % (short(real), " (%s)" % ver if ver else "",
                                       " <- " + ", ".join(map(short, links)) if links else "",
                                       " [`java` on PATH]" if java and under(os.path.realpath(java), real) else ""))
        out.append(mk("duppkgs", "%d Java JDKs installed" % len(jdks), KEEP,
                      "; ".join(lines) + ". Projects and IDEs may point at any of them: information only.",
                      paths=sorted(jdks), action=ACT_NONE, keep_zero=True,
                      size=sum(du(p) for p in jdks)))
    return out


# ---------------------------------------------------------------- Flatpak


def _metadata(path: str, section: str) -> Optional[Dict[str, str]]:
    try:
        cp = configparser.ConfigParser(interpolation=None, strict=False, delimiters=("=",))
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            cp.read_string(fh.read())
        return dict(cp[section]) if section in cp else {}
    except (OSError, configparser.Error):
        return None


def _unused_runtimes(ctx: Ctx) -> Optional[List[Tuple[str, str]]]:
    """[(ref, installation)] of base runtimes no installed app seems to need; None when unsure."""
    rc, o, _ = run(["flatpak", "list", "--runtime", "--columns=ref,installation"], 60)
    if rc != 0:
        return None
    runtimes = [tuple(x.strip() for x in line.split("\t")[:2]) for line in o.splitlines() if "\t" in line]
    pinned: List[str] = []
    for inst in ("--system", "--user"):
        rc, p, _ = run(["flatpak", "pin", inst], 30)
        if rc != 0:
            return None
        pinned += [l.strip() for l in p.splitlines() if l.strip().startswith("runtime/")]
    used: Set[str] = set()
    for app_id, rec in (ctx.flatpak or {}).items():
        for inst in rec["inst"]:
            meta = _metadata(os.path.join(_flatpak_base(inst), "app", app_id, "current", "active", "metadata"),
                             "Application")
            if meta is None:
                return None
            used.update(v for v in (meta.get("runtime"), meta.get("sdk")) if v)
    for ref, inst in runtimes:
        if ref.split("/")[0].endswith(".Sdk"):
            meta = _metadata(os.path.join(_flatpak_base(inst), "runtime", ref, "active", "metadata"), "Runtime")
            if meta is None:
                return None
            if meta.get("runtime") and meta["runtime"] != ref:
                used.add(meta["runtime"])
    return [(ref, inst) for ref, inst in runtimes
            if ref.split("/")[0].endswith((".Platform", ".Sdk")) and ref not in used
            and not any(fnmatch.fnmatch("runtime/" + ref, pat) for pat in pinned)]


def scan_flatpak(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    if not shutil.which("flatpak"):
        return out
    if ctx.flatpak is None:
        ctx.warnings.append("`flatpak list` failed, so the Flatpak area was skipped.")
        return out
    unused = _unused_runtimes(ctx)
    if unused:
        cmds, root = [], False
        for inst in ("user", "system"):
            if any(i == inst for _, i in unused):
                cmds.append(["flatpak", "uninstall", "--unused", "--" + inst])
                root = root or inst == "system"
        names = ", ".join(sorted("%s %s" % (r.split("/")[0], r.split("/")[-1]) for r, _ in unused))
        out.append(mk("flatpak", "Unused Flatpak runtimes (estimate: %s)" % trunc(names, 80), REV,
                      "Runtimes no installed app seems to need: %s. Flatpak shows its own exact list and asks "
                      "before removing anything." % names,
                      size=sum(du_freeable(j(_flatpak_base(i), "runtime", r)) for r, i in unused), est=True,
                      keep_zero=True, action=ACT_CMD, cmds=cmds, interactive=True, sudo=root,
                      elevate="polkit" if root else "", location="flatpak",
                      impact="An app installed later downloads the runtime again."))
    for base, root in (("/var/lib/flatpak/.removed", True), (j(XDG_DATA, "flatpak", ".removed"), False)):
        entries = children(base)
        ctx.claim(*entries)
        gone = [p for p in entries if _flatpak_removed_unused(p)]
        if gone:
            out.append(mk("flatpak", "Removed Flatpak deployments waiting for cleanup%s"
                          % (" (system)" if root else ""), REC,
                          "Old runtime/app versions Flatpak replaced; kept only while a running app used them "
                          "(none does now).", paths=gone, location=base, sudo=root, freeable=True, keep_zero=True,
                          impact="Repository objects shared with them are pruned by Flatpak on its next update."))
    for app_id in listdir(VAR_APP):
        p = j(VAR_APP, app_id)
        if app_id in ctx.flatpak or not isdir(p) or "." not in app_id or ctx.is_claimed(p):
            continue
        ctx.claim(p)
        why = "App data, settings and (for browsers) profiles of an app you uninstalled."
        if contains_credentials(p):
            why += " Contains saved logins/cookies."
        out.append(mk("flatpak", "Data of uninstalled Flatpak app: %s" % app_id, REV, why, paths=[p],
                      action=ACT_TRASH, keep_zero=True, owners=[app_id],
                      impact="Moved to Trash; reinstalling the app starts fresh."))
    stale = []
    for p in glob.glob("/var/tmp/flatpak-cache-*"):
        try:
            if os.lstat(p).st_uid == UID and newest_mtime(p, depth=3) < NOW - 2 * DAY:
                stale.append(p)
        except OSError:
            continue
    if stale:
        ctx.claim(*stale)
        out.append(mk("flatpak", "Stale Flatpak temp folders", REC, "Temporary folders Flatpak left behind.",
                      paths=stale, keep_zero=True, impact="Flatpak creates new ones when needed."))
    return out


# ---------------------------------------------------------------- Snap


def scan_snap(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    snap = shutil.which("snap")
    if not snap and not os.path.isdir("/var/lib/snapd"):
        return out
    installed: Dict[str, Set[str]] = defaultdict(set)
    listed = False
    if snap:
        rc, o, _ = run(["snap", "list", "--all"], 60)
        listed = rc == 0
        for line in o.splitlines()[1:] if listed else []:
            cols = line.split()
            if len(cols) < 4:
                continue
            name, rev = cols[0], cols[2]
            installed[name].add(rev)
            if "disabled" in cols[-1].split(","):
                out.append(mk("snap", "Old snap revision: %s (rev %s)" % (name, rev), REC,
                              "A disabled revision kept after an update.", size=du("/var/lib/snapd/snaps/%s_%s.snap"
                                                                                  % (name, rev)),
                              action=ACT_CMD, sudo=True, keep_zero=True,
                              cmds=[["snap", "remove", name, "--revision", rev]], owners=[name],
                              impact="You can no longer revert to this revision."))
    cache = [p for p in children("/var/lib/snapd/cache") if _regular_file(p)]
    if cache:
        out.append(mk("snap", "snapd download cache", REC, "Downloaded snap files kept by snapd.", paths=cache,
                      sudo=True, impact="Downloaded again if needed."))
    if listed:
        old = []
        for name in listdir(j(HOME, "snap")):
            if name not in installed:
                continue
            old += [j(HOME, "snap", name, r) for r in listdir(j(HOME, "snap", name))
                    if r.isdigit() and r not in installed[name] and isdir(j(HOME, "snap", name, r))]
        if old:
            out.append(mk("snap", "Data of removed snap revisions", REC,
                          "Per-revision data of revisions that are no longer installed.", paths=old))
    return out


# ---------------------------------------------------------------- GPU shader caches

SHADER_WHY = "Compiled graphics shaders stored by the NVIDIA and Mesa drivers."
SHADER_AFTER = "Games and 3D/Electron apps compile shaders again on first start (brief stutter)."


def scan_shaders(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    j = os.path.join
    C = XDG_CACHE
    dirs = [j(C, "mesa_shader_cache"), j(C, "mesa_shader_cache_db"), j(C, "nvidia", "GLCache"),
            j(HOME, ".nv", "GLCache"), j(HOME, ".nv", "ComputeCache")]
    radv = [p for p in _gl(C, "radv_builtin_shaders*") if os.path.lexists(p)]
    paths = [x for d in dirs if isdir(d) for x in children(d)] + radv
    ctx.claim(*[d for d in dirs if isdir(d)] + radv)
    if paths:
        out.append(mk("shaders", "GPU shader caches", REC, SHADER_WHY, paths=paths, location=C,
                      impact=SHADER_AFTER))
    for app_id in listdir(VAR_APP):
        if ctx.covered(j(VAR_APP, app_id)):
            continue
        adirs = [d for d in (j(VAR_APP, app_id, "cache", "mesa_shader_cache"),
                             j(VAR_APP, app_id, "cache", "mesa_shader_cache_db"),
                             j(VAR_APP, app_id, "cache", "nvidia"),
                             j(VAR_APP, app_id, ".nv", "GLCache")) if isdir(d)]
        ctx.claim(*adirs)
        apaths = [x for d in adirs for x in children(d)]
        if apaths:
            out.append(mk("shaders", "GPU shader caches — %s (Flatpak)" % ctx.pretty(app_id), REC, SHADER_WHY,
                          paths=apaths, location=j(VAR_APP, app_id), owners=[app_id], impact=SHADER_AFTER))
    steam = j(HOME, ".steam", "steam", "steamapps", "shadercache")
    if isdir(steam):
        ctx.claim(steam)
        out.append(mk("shaders", "Steam shader cache", REV, "Pre-compiled shaders Steam downloaded for your games.",
                      paths=children(steam), location=steam, owners=["steam"], impact=SHADER_AFTER))
    return out


# ---------------------------------------------------------------- Backups & snapshots (information only)


def scan_snapshots(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    cfg = read_json("/etc/timeshift/timeshift.json") or read_json("/etc/timeshift.json")
    if isinstance(cfg, dict):
        uuid = str(cfg.get("backup_device_uuid") or "")
        extra = ""
        for rule in cfg.get("exclude") or []:
            m = re.match(r"^\+ (.+)/\*\*$", str(rule))
            if m and (m.group(1) == HOME or under(m.group(1), HOME)):
                size = _DU.get(m.group(1))
                extra += " Your include rules add %s to snapshots%s." % (
                    m.group(1), " (currently %s)" % human(size) if size else "")
        count = len(listdir("/timeshift/snapshots"))
        if count:
            out.append(mk("snapshots", "Timeshift: %d system snapshot(s)" % count, KEEP,
                          "Manage and delete snapshots in the Timeshift app; clean_linux never deletes them." + extra,
                          size=0, action=ACT_NONE, keep_zero=True))
        elif uuid and re.match(r"^[0-9A-Za-z-]+$", uuid) and not os.path.exists("/dev/disk/by-uuid/" + uuid):
            out.append(mk("snapshots", "Timeshift: backup drive not connected — no system snapshots", KEEP,
                          "Timeshift is set up to save snapshots on a drive (UUID %s) that is not present, so no "
                          "snapshots exist there now (configured snapshot_count %s). Your system is currently not "
                          "backed up by Timeshift.%s" % (uuid, cfg.get("snapshot_count", "?"), extra), size=0,
                          action=ACT_NONE, keep_zero=True,
                          impact="Connect that drive, or choose another device in Timeshift ▸ Settings."))
    if os.path.isdir("/.snapshots"):
        out.append(mk("snapshots", "btrfs/snapper snapshots (/.snapshots)", KEEP,
                      "Manage them with your snapshot tool; clean_linux never deletes them.", size=0,
                      action=ACT_NONE, keep_zero=True))
    return out


# ---------------------------------------------------------------- Maintenance


def scan_maint(ctx: Ctx) -> List[Finding]:
    out: List[Finding] = []
    apps = os.path.join(XDG_DATA, "applications")

    def add(title, rec, why, cmds, size=0, **kw):
        out.append(mk("maint", title, rec, why, size=size, action=ACT_CMD, cmds=cmds, keep_zero=True, **kw))

    if shutil.which("update-desktop-database") and isdir(apps):
        add("Refresh app-menu database", REC, "Rebuilds the index of menu entries (harmless).",
            [["update-desktop-database", apps]])
    if shutil.which("fc-cache"):
        add("Rebuild font cache", REV, "Fixes missing or garbled fonts.", [["fc-cache", "-r"]])
    if shutil.which("tracker3"):
        index = os.path.join(XDG_CACHE, "tracker3")
        ctx.claim(index)
        add("Reset the desktop search index (Tracker)", REV,
            "Search index of your files; rebuilt in the background.", [["tracker3", "reset", "-s"]],
            size=du(index), interactive=True,
            impact="File search in the Activities overview is incomplete for a while; the indexer uses CPU while "
                   "rebuilding.")
    if shutil.which("resolvectl"):
        add("Flush DNS cache", REV, "Only needed if websites fail to resolve.", [["resolvectl", "flush-caches"]],
            sudo=True)
    add("Drop RAM caches", REV, "Rarely needed; Linux manages memory itself.",
        [["sync"], ["sysctl", "-w", "vm.drop_caches=3"]], sudo=True)
    if shutil.which("fstrim") and shutil.which("systemctl"):
        rc, o, _ = run(["systemctl", "is-enabled", "fstrim.timer"], 15)
        if o.strip() != "enabled":
            add("TRIM the SSD", REV, "Tells the SSD which blocks are free.", [["fstrim", "-av"]], sudo=True)
    if shutil.which("gnome-session-properties"):
        add("Review startup applications", REV,
            "Opens the Startup Applications window so you can disable programs you don't need at login.",
            [["gnome-session-properties"]], mode="gui")
    return out


SCANNERS = {
    "trash": scan_trash, "caches": scan_caches, "logs": scan_logs, "temp": scan_temp, "browsers": scan_browsers,
    "appcache": scan_appcache, "updates": scan_updates, "leftovers": scan_leftovers, "startup": scan_startup,
    "unused": scan_unused, "editors": scan_editors, "dev": scan_dev, "projects": scan_projects,
    "docker": scan_docker, "wine": scan_wine, "hogs": scan_hogs, "downloads": scan_downloads, "large": scan_large,
    "dupes": scan_dupes, "duppkgs": scan_duppkgs, "clutter": scan_clutter, "packages": scan_packages, "flatpak": scan_flatpak,
    "snap": scan_snap, "shaders": scan_shaders, "snapshots": scan_snapshots, "maint": scan_maint,
}


def guard_ok(p: str, action: str) -> Tuple[bool, str]:
    """is_safe for a finding's path; container actions are checked through a child of the folder."""
    if action == ACT_EMPTY_TRASH:
        if p not in trash_dirs():
            return False, "not a trash folder"
        return is_safe(os.path.join(p, "__child__"), action)
    if action == ACT_CONTENTS:
        ok, why = is_safe(p, action)
        return is_safe(os.path.join(p, "__child__"), action) if ok else (ok, why)
    return is_safe(p, action)


def is_container_cmd(cmd: List[str]) -> bool:
    a = _strip_env(cmd)
    return bool(a) and os.path.basename(a[0]) in CONTAINER_TOOLS


def finalize(ctx: Ctx, f: Finding) -> Optional[Finding]:
    if f.area == "docker" or any(is_container_cmd(x) for x in f.cmds):
        f.action, f.cmds, f.rec, f.keep_zero = ACT_NONE, [], KEEP, True
        f.sudo, f.elevate, f.interactive = False, "", False
    if f.paths:
        chk = is_protected if f.action in PATH_ACTIONS + (ACT_EMPTY_TRASH,) else is_ignored
        kept = [p for p in f.paths if not chk(p, ctx.ignore)]
        if len(kept) != len(f.paths) and f.action == ACT_CMD:
            return None            # the command would still touch the ignored path
        if f.action == ACT_CMD and any(under(p, HOME) and git_tracked(p) for p in kept):
            return None            # the command could delete tracked files
        if f.action in PATH_ACTIONS + (ACT_EMPTY_TRASH,):
            safe = []
            for p in kept:
                ok, why = guard_ok(p, f.action)
                if ok and f.action != ACT_EMPTY_TRASH and git_tracked(p):
                    ok, why = False, GIT_WHY
                if ok:
                    safe.append(p)
                else:
                    ctx.guard_log.append("%s (%s)" % (p, why))
            kept = safe
        if len(kept) != len(f.paths):
            f.paths = kept
            if f.action != ACT_CMD:
                f.size = sum((du_freeable if f.freeable else du)(p) for p in kept)
    if f.location and f.action != ACT_NONE and is_ignored(f.location, ctx.ignore):
        return None
    if f.action in PATH_ACTIONS + (ACT_EMPTY_TRASH,) and not f.paths:
        return None
    if f.size <= 0 and not f.keep_zero:
        return None
    if f.owners:
        f.running = ctx.running(*f.owners)
    return f


def scan_all(ctx: Ctx, areas: Optional[Set[str]] = None, quiet: bool = False) -> Dict[str, List[Finding]]:
    global PHASE
    PHASE = "scan"
    clear_git_caches()
    results: Dict[str, List[Finding]] = {k: [] for k, _, _ in AREAS}
    tty = sys.stderr.isatty() and not quiet
    for key in SCAN_ORDER:
        if key in WALK_AREAS and areas is not None and key not in areas:
            continue
        if tty:
            sys.stderr.write("\r\033[K  " + c("Scanning", CYAN) + " %s …" % AREA_TITLE[key])
            sys.stderr.flush()
        try:
            found = SCANNERS[key](ctx)
            fs = [g for g in (finalize(ctx, f) for f in found) if g]
        except Exception as e:  # a broken scanner must never break the tool (ScanPurityError is not caught)
            ctx.warnings.append("Scanner '%s' skipped: %s" % (AREA_TITLE[key], e))
            LOG.write("ERROR", "scanner %s: %r" % (key, e))
            fs = []
        fs.sort(key=lambda x: (REC_ORDER[x.rec], -x.size))
        results[key] = fs
    if tty:
        sys.stderr.write("\r\033[K")
        sys.stderr.flush()
    if areas is not None:
        for k in list(results):
            if k not in areas:
                results[k] = []
    return results

# =============================================================================
# Execution
# =============================================================================

USE_GIO = True


def ensure_sudo() -> bool:
    """Let sudo ask for the password on the terminal. Only reachable while really cleaning."""
    if PHASE != "exec":
        raise ScanPurityError("sudo is never used during a scan or dry-run")
    cmd = ["sudo", "-v"]
    _check_cmd(cmd)
    try:
        return subprocess.run(cmd).returncode == 0
    except OSError:
        return False


def _clear_flags(path: str, top: str):
    """Make path removable; permissions are only changed inside the tree being removed."""
    try:
        parent = os.path.dirname(path)
        if parent == top or under(parent, top):
            os.chmod(parent, os.stat(parent).st_mode | stat.S_IRWXU)
    except OSError:
        pass
    try:
        if isdir(path):
            os.chmod(path, os.lstat(path).st_mode | stat.S_IRWXU)
    except OSError:
        pass


def remove_path(p: str) -> Tuple[bool, int, str]:
    """Permanently delete p. Returns (fully_removed, bytes_freed, error)."""
    _DU.pop(p, None)
    before = du(p)
    _DU.pop(p, None)
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return True, 0, ""
    except OSError as e:
        return False, 0, str(e)
    errs: List[str] = []
    retried: Set[str] = set()
    new_api = sys.version_info >= (3, 12)

    def rmtree(path):
        if new_api:
            shutil.rmtree(path, onexc=on_error)
        else:
            shutil.rmtree(path, onerror=on_error)

    def on_error(func, path, exc):
        if isinstance(exc, FileNotFoundError):
            return
        _clear_flags(path, p)
        try:
            if func in (os.unlink, os.remove, os.rmdir):
                func(path)
            elif isdir(path) and path not in retried:
                retried.add(path)
                rmtree(path)
            else:
                raise OSError("could not remove")
        except Exception as e:
            errs.append("%s: %s" % (short(path), getattr(e, "strerror", None) or e))

    try:
        if stat.S_ISDIR(st.st_mode):
            rmtree(p)
        else:
            os.unlink(p)
    except Exception as e:
        errs.append(str(getattr(e, "strerror", None) or e))
    gone = not os.path.lexists(p)
    after = 0 if gone else du(p)
    _DU.pop(p, None)
    return gone, max(0, before - after), (errs[0] if errs else "")


# ---------------------------------------------------------------- freedesktop.org Trash


def _existing(p: str) -> str:
    while p != "/" and not os.path.exists(p):
        p = os.path.dirname(p)
    return p


def trash_fallback(p: str) -> Tuple[bool, str]:
    """Move p to the Trash following the freedesktop.org spec; never copies across devices."""
    p = os.path.abspath(p)
    try:
        dev = os.lstat(p).st_dev
        if dev == os.stat(_existing(TRASH_HOME)).st_dev:
            tdir, top = TRASH_HOME, ""
        else:
            top = os.path.dirname(p)
            while top != "/" and os.lstat(os.path.dirname(top)).st_dev == dev:
                top = os.path.dirname(top)
            tdir = topdir_trash_dirs(top, UID)[0]
        files, info = os.path.join(tdir, "files"), os.path.join(tdir, "info")
        for d in (tdir, files, info):
            if os.path.islink(d):
                return False, "trash folder is a link"
            os.makedirs(d, mode=0o700, exist_ok=True)
        if p == tdir or under(p, tdir) or under(tdir, p):
            return False, "cannot move the Trash into itself"
        base = os.path.basename(p)
        stem, ext = os.path.splitext(base)
        if len(os.fsencode(base)) > 200:
            stem, ext = stem[:50], ext[:20]
            base = stem + ext
        value = os.path.relpath(p, top) if top else p
        body = "[Trash Info]\nPath=%s\nDeletionDate=%s\n" % (
            urllib.parse.quote(os.fsencode(value), safe="/"), time.strftime("%Y-%m-%dT%H:%M:%S"))
        for i in range(10000):
            cand = base if i == 0 else "%s.%d%s" % (stem, i, ext)
            meta = os.path.join(info, cand + ".trashinfo")
            dest = os.path.join(files, cand)
            if os.path.lexists(dest):
                continue
            try:
                fd = os.open(meta, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(body)
                os.rename(p, dest)
            except OSError as e:
                os.unlink(meta)
                return False, e.strerror or str(e)
            return True, ""
        return False, "too many items with the same name in the Trash"
    except OSError as e:
        return False, e.strerror or str(e)


def move_to_trash(p: str) -> Tuple[bool, int, str]:
    _DU.pop(p, None)
    size = du(p)
    if USE_GIO and shutil.which("gio"):
        rc, _, _ = run(["gio", "trash", "--", p], 600)      # gio trash never deletes permanently
        if rc == 0 and not os.path.lexists(p):
            return True, size, ""
    if not os.path.lexists(p):
        return False, 0, "no longer exists"
    ok, err = trash_fallback(p)
    return ok, size if ok else 0, err


GIT_WHY = "tracked by git, or contains a git repository"


def _trash_repo(p: str) -> bool:
    return os.path.basename(p) == ".git" or (isdir(p) and not os.path.islink(p) and contains_repo(p))


def empty_trash(dirs: List[str]) -> Tuple[int, int, str]:
    """Delete the contents of known trash folders. Returns (freed, failures, first error)."""
    freed, fails, err = 0, 0, ""
    known = trash_dirs()
    mounts = [_n(m) for m, _ in read_mounts()]

    def wipe(x):
        nonlocal freed, fails, err
        if any(m == x or under(m, x) for m in mounts):
            ok, fr, e = False, 0, "contains a mounted filesystem"
        else:
            ok, fr, e = remove_path(x)
        freed += fr
        if not ok:
            fails += 1
            err = err or e
        return ok

    def drop(x):
        try:
            os.unlink(x)
        except OSError:
            pass

    for d in dirs:
        files, info, expunged = (os.path.join(d, n) for n in ("files", "info", "expunged"))
        if d not in known or any(os.path.islink(x) for x in (d, files, info, expunged)):
            fails += 1
            err = err or "not a trash folder"
            continue
        clear_git_caches()
        for n in listdir(files):
            if _trash_repo(os.path.join(files, n)):
                continue             # a git repository: left in the Trash
            if wipe(os.path.join(files, n)):
                drop(os.path.join(info, n + ".trashinfo"))
        for n in listdir(info):
            if n.endswith(".trashinfo") and not os.path.lexists(os.path.join(files, n[:-10])):
                drop(os.path.join(info, n))
        for n in listdir(expunged):
            if not _trash_repo(os.path.join(expunged, n)):
                wipe(os.path.join(expunged, n))
        drop(os.path.join(d, "directorysizes"))
    return freed, fails, err


# ---------------------------------------------------------------- Executor


def sudo_command_lines(f: Finding) -> List[str]:
    """Shell commands a person can run for a root / interactive finding (printed, never evaluated)."""
    pre = "sudo " if f.elevate == "sudo" else ""
    if f.action == ACT_CMD:
        return [pre + shlex.join(cmd) for cmd in f.cmds]
    out = []
    for p in f.paths:
        if not guard_ok(p, f.action)[0] or contains_credentials(p):
            continue
        if f.action == ACT_CONTENTS:
            out.append(pre + "find %s -mindepth 1 -maxdepth 1 -exec rm -rf --one-file-system -- {} +"
                       % shlex.quote(p))
        elif f.mode == "emptydirs":
            out.append(pre + "rmdir -- " + shlex.quote(p))
        else:
            out.append(pre + "rm -rf --one-file-system -- " + shlex.quote(p))
    return out


def print_sudo_block(findings: List[Finding]):
    items = [f for f in findings if f.action != ACT_NONE and (f.sudo or f.interactive)]
    if not items:
        return
    print()
    print(c("  Run these yourself if you agree:", BOLD))
    for f in items:
        lines = sudo_command_lines(f)
        if lines:
            print("  # [%s] %s" % (f.rec, f.title))
            if f.group:
                print("  # (one of two copies: remove only one, so the command is commented out)")
            for line in lines:
                print("  " + ("# " if f.group else "") + line)


class Executor:
    def __init__(self, ctx: Ctx, dry_run: bool):
        self.ctx = ctx
        self.dry = dry_run

    def _refuse(self, f: Finding, p: str, why: str):
        if not self.dry:
            LOG.write("REFUSED", "%s (%s)" % (p, why))
        f.note = "some paths refused: %s" % why

    def _paths_ok(self, f: Finding) -> List[str]:
        good = []
        reset_probe_caches()           # re-check what is running right now
        clear_git_caches()
        for p in f.paths:
            ok, why = guard_ok(p, f.action)
            if not ok:
                self._refuse(f, p, why)
                continue
            if is_protected(p, self.ctx.ignore):
                continue
            if not os.path.lexists(p):
                continue
            if f.action in (ACT_APPDEL, ACT_UNIT) and _mounts_within(p):     # mounts are read again now
                self._refuse(f, p, "a mounted filesystem is, or is inside, it")
                continue
            if f.action in (ACT_DELETE, ACT_CONTENTS, ACT_UNIT):
                why = contains_credentials(p)
                if why:
                    self._refuse(f, p, why)
                    continue
            if f.action == ACT_APPDEL:      # logins may go; your files and keys only as you chose
                scan = app_scan(p)
                agreed = getattr(self.ctx, "app_ok", {}).get(p)
                if (scan.files or scan.problem) and (agreed is None or not set(scan.files) <= agreed) and not (
                        p in getattr(self.ctx, "app_cache", ()) and cache_exempt(p, scan)):
                    self._refuse(f, p, "holds files that may be yours and that you did not choose to delete")
                    continue
            if f.action != ACT_EMPTY_TRASH and git_tracked(p):     # empty_trash() keeps repositories itself
                self._refuse(f, p, GIT_WHY)
                continue
            if f.mode == "brokenlinks" and not _broken_link(p):
                self._refuse(f, p, "no longer a broken link")
                continue
            if f.mode == "emptydirs" and (not isdir(p) or any(
                    n not in NON_CONTENT or isdir(os.path.join(p, n)) for n in listdir(p))):
                self._refuse(f, p, "no longer empty")
                continue
            good.append(p)
        return good

    def _would(self, f: Finding, paths: List[str]):
        print()
        if f.note:
            print(c("          %s" % f.note, YELLOW))
        if f.action == ACT_CMD:
            for cmd in f.cmds:
                print(c("          $ %s%s" % ("sudo " if f.elevate == "sudo" else "", shlex.join(cmd)), DIM))
        else:
            word = "trash" if f.action == ACT_TRASH else "empty" if f.action == ACT_EMPTY_TRASH else \
                "delete permanently" if f.action == ACT_APPDEL else ("sudo delete" if f.sudo else "delete")
            print(c("          %d path(s) — %s:" % (len(paths), word), DIM))
            for p in paths[:5]:
                print(c("            %s" % short(p), DIM))
            if len(paths) > 5:
                print(c("            … and %d more" % (len(paths) - 5), DIM))

    def run_one(self, f: Finding) -> int:
        if f.action == ACT_NONE:
            f.status, f.note = "skipped", "information only"
            return 0
        paths: List[str] = []
        if f.action in PATH_ACTIONS + (ACT_EMPTY_TRASH,):
            paths = self._paths_ok(f)
            if not paths:
                f.status, f.note = "skipped", f.note or "nothing left to remove"
                return 0
        if self.dry:
            size = f.size
            if paths and len(paths) != len(f.paths):
                size = sum((du_freeable if f.freeable else du)(p) for p in paths)
            f.status = "dry"
            self._would(f, paths)
            LOG.write("DRYRUN", "%s [%s] %s" % (f.title, human(size), f.where()))
            return size
        freed, fails, first_err = 0, 0, ""
        if f.action == ACT_CMD and any(os.path.abspath(p).startswith(HOME + os.sep) and git_tracked(p)
                                       for p in f.paths):
            f.status, f.note = "skipped", "now part of a git repository"
            LOG.write("GUARD", "%s (%s)" % (f.title, f.note))
            return 0
        if f.action == ACT_EMPTY_TRASH:
            freed, fails, first_err = empty_trash(paths)
            LOG.write("EMPTY", "%s %s %s" % (" ".join(paths), human(freed), first_err))
        elif f.action == ACT_CMD:
            freed, fails, first_err = self._commands(f)
        elif f.action == ACT_UNIT:
            freed, fails, first_err = self._unit(f, paths)
        else:
            for p in paths:
                if f.action == ACT_TRASH:
                    if f.sudo:
                        ok, fr, err = False, 0, "root items cannot be moved to the Trash"
                    else:
                        ok, fr, err = move_to_trash(p)
                    LOG.write("TRASH" if ok else "FAIL", "%s %s %s" % (p, human(fr), err))
                elif f.sudo:
                    ok, fr, err = self._sudo_remove(p, f.action)
                else:
                    ok, fr, err = self._remove(p, f)
                    LOG.write("DELETE" if ok else "PARTIAL", "%s %s %s" % (p, human(fr), err))
                freed += fr
                if not ok:
                    fails += 1
                    first_err = first_err or err
        f.freed = freed
        if fails == 0:
            f.status = "done"
        elif freed > 0:
            f.status = "partial"
            f.note = "%d item(s) could not be removed (%s)" % (fails, trunc(first_err or "no permission", 80))
        else:
            f.status = "failed"
            f.note = trunc(first_err or "could not remove", 100)
        return freed

    def _remove(self, p: str, f: Finding) -> Tuple[bool, int, str]:
        if f.mode == "emptydirs":            # rmdir can never remove new content
            try:
                for n in listdir(p):
                    if n in NON_CONTENT:
                        os.unlink(os.path.join(p, n))
                os.rmdir(p)
                return True, 0, ""
            except OSError as e:
                return False, 0, e.strerror or str(e)
        if f.action == ACT_CONTENTS:
            freed, ok, err = 0, True, ""
            for ch in children(p):
                o2, f2, e2 = remove_path(ch)
                freed += f2
                if not o2:
                    ok, err = False, e2
            return ok, freed, err
        return remove_path(p)

    def _commands(self, f: Finding) -> Tuple[int, int, str]:
        df0, _ = disk_free()
        err = ""
        for cmd in f.cmds:
            if is_container_cmd(cmd):
                return 0, 1, "container tools are never run by clean_linux"
            if f.mode == "gui":
                LOG.write("RUN", shlex.join(cmd))
                if not _spawn_gui(cmd):
                    err = "could not start %s" % cmd[0]
                continue
            full = ["sudo", "--"] + cmd if f.elevate == "sudo" else cmd
            LOG.write("SUDO-RUN" if f.sudo else "RUN", shlex.join(full))
            rc = _run_tty(full, f.interactive)
            if rc != 0:
                err = "%s exited with %d" % (cmd[0], rc)
                break
        df1, _ = disk_free()
        # A prompting command can exit 0 after you answer "n": count only what was really freed.
        freed = max(df1 - df0, f.size if not err and not f.est and not f.interactive else 0, 0)
        return freed, 1 if err else 0, err

    def _unit(self, f: Finding, paths: List[str]) -> Tuple[int, int, str]:
        freed, fails, err = 0, 0, ""
        for p in paths:
            run(["systemctl", "--user", "disable", "--now", os.path.basename(p)], 60)
        for p in paths:
            ok, fr, e = remove_path(p)
            LOG.write("DELETE" if ok else "PARTIAL", "%s %s %s" % (p, human(fr), e))
            freed += fr
            if not ok:
                fails, err = fails + 1, err or e
        names = {os.path.basename(p) for p in paths} if f.area == "apps" else set()   # the uninstaller only
        for base in (os.path.join(XDG_CONFIG, "systemd", "user"), os.path.join(XDG_DATA, "systemd", "user")):
            for sub in listdir(base):                      # links that `disable` could not remove: dangling ones go
                for n in names:
                    link = os.path.join(base, sub, n)
                    if sub.endswith((".wants", ".requires")) and os.path.islink(link) and not os.path.exists(link) \
                            and not os.path.islink(os.path.join(base, sub)) and guard_ok(link, ACT_UNIT)[0]:
                        try:
                            os.unlink(link)
                            LOG.write("DELETE", "%s (dangling link)" % link)
                        except OSError as e2:
                            LOG.write("FAIL", "%s: %s" % (link, e2))
        run(["systemctl", "--user", "daemon-reload"], 60)
        return freed, fails, err

    def _sudo_remove(self, p: str, action: str) -> Tuple[bool, int, str]:
        why = contains_credentials(p)
        ok, reason = guard_ok(p, action)
        if why or not ok:
            LOG.write("REFUSED", "%s (%s)" % (p, why or reason))
            return False, 0, why or reason
        size = du(p)
        if action == ACT_CONTENTS:
            cmd = ["sudo", "find", p, "-mindepth", "1", "-maxdepth", "1", "-exec", "rm", "-rf",
                   "--one-file-system", "--", "{}", "+"]
        else:
            cmd = ["sudo", "rm", "-rf", "--one-file-system", "--", p]
        LOG.write("SUDO-RUN", shlex.join(cmd))
        rc = _run_tty(cmd, True)
        if rc == 0:
            return True, size, ""
        LOG.write("FAIL", "%s rm exited with %d" % (p, rc))
        return False, 0, "rm exited with %d" % rc


def execute(ctx: Ctx, findings: List[Finding], dry_run: bool, assume_yes: bool = False,
            force_running: bool = False, print_sudo: bool = False) -> Tuple[int, int]:
    global PHASE
    todo = [f for f in findings if f.status != "done" and f.action != ACT_NONE]
    if not todo:
        print(c("  Nothing to do.", DIM))
        return 0, 0
    for f in todo:
        f.status, f.note = "", ""
    if not hasattr(ctx, "removed_copies"):
        ctx.removed_copies = {}                 # {(group, dry_run): commands of copies already removed}
    for group in {f.group for f in todo if f.group}:
        sel = [f for f in todo if f.group == group]
        gone = ctx.removed_copies.get((group, False), set()) | ctx.removed_copies.get((group, dry_run), set())
        gone = gone - {str(f.cmds) for f in sel}
        if len(sel) + len(gone) >= sel[0].copies:           # never remove every copy of an app
            print(c("  Skipping %s: every copy was selected. Choose only the one(s) to remove." % group[4:], YELLOW))
            for f in sel:
                f.status, f.note = "skipped", "every copy was selected"
    todo = [f for f in todo if not f.status]
    for line in ctx.guard_log:
        LOG.write("GUARD", line)
    ctx.guard_log = []
    ctx.refresh_running()
    for f in todo:
        f.running = ctx.running(*f.owners) if f.owners else ""
    busy = [f for f in todo if f.running]
    if busy and not force_running:
        names = sorted({f.running for f in busy})
        print(c("  ⚠ %d item(s) belong to apps that are running: %s" % (len(busy), ", ".join(names)), YELLOW))
        skip = True
        if not assume_yes and sys.stdin.isatty():
            skip = ask("  Skip them for now (recommended — or quit those apps first)? [Y/n] ", default=True)
        if skip:
            for f in busy:
                f.status, f.note = "skipped", "%s is running" % f.running
                if not dry_run:
                    LOG.write("SKIP", "%s (%s)" % (f.title, f.note))
            todo = [f for f in todo if not f.status]
    # root and interactive items only run with a person at the terminal
    allow_root = bool(sys.stdin.isatty() and sys.stdout.isatty() and not assume_yes and not dry_run)
    printable = [f for f in todo if f.sudo or f.interactive]
    if not dry_run:
        gated = [f for f in printable if not allow_root or (print_sudo and f.sudo)]
        for f in gated:
            f.status = "skipped"
            if print_sudo:
                f.note = "not run; command printed below"
            elif f.sudo:
                f.note = "needs administrator rights — run interactively in a terminal"
            else:
                f.note = "needs you at the terminal"
            LOG.write("SKIP", "%s (%s)" % (f.title, f.note))
        if gated:
            print(c("  Skipping %d item(s) that need %s." % (
                len(gated), "you to run the commands below" if print_sudo else
                "you at the terminal (or use --print-sudo)"), YELLOW))
            for f in gated:
                print(c("     - %s: %s" % (f.title, f.note), DIM))
        printable = gated
        todo = [f for f in todo if not f.status]
    in_use = pkg_busy(ctx.proc)
    if in_use:
        held = [f for f in todo if f.area in ("packages", "snap", "duppkgs", "apps") and f.action == ACT_CMD]
        for f in held:
            f.status = "skipped"
            f.note = "another package manager is running (%s); try again later" % in_use
            if not dry_run:
                LOG.write("SKIP", "%s (%s)" % (f.title, f.note))
        if held:
            print(c("  Skipping %d package item(s): another package manager is running (%s)."
                    % (len(held), in_use), YELLOW))
        todo = [f for f in todo if not f.status]
    order = {ACT_EMPTY_TRASH: 0, ACT_APPDEL: 1, ACT_DELETE: 1, ACT_CONTENTS: 1, ACT_UNIT: 1, ACT_TRASH: 2, ACT_CMD: 3}
    todo.sort(key=lambda f: (f.sudo, order.get(f.action, 9)))
    total = trashed = 0
    df0, _ = disk_free()
    try:
        if not dry_run:
            PHASE = "exec"
        root = [f for f in todo if f.sudo] if not dry_run else []
        if root:
            print()
            print(c("  These need administrator rights:", BOLD))
            for f in root:
                print("  # %s" % f.title)
                for line in sudo_command_lines(f):
                    print("  " + line)
            go = ask("  Run these %d command(s) with administrator rights? [y/N] "
                     % sum(len(sudo_command_lines(f)) for f in root))
            if go and any(f.elevate == "sudo" for f in root):
                go = ensure_sudo()
            if not go:
                for f in root:
                    f.status, f.note = "skipped", "administrator rights not given"
                    LOG.write("SKIP", "%s (%s)" % (f.title, f.note))
                todo = [f for f in todo if not f.status]
        ex = Executor(ctx, dry_run)
        launchers = False
        print()
        for i, f in enumerate(todo, 1):
            label = trunc(f.title, term_width() - 34)
            sys.stdout.write("  [%d/%d] %s  " % (i, len(todo), label))
            sys.stdout.flush()
            if f.action == ACT_CMD and not dry_run:
                print()
            try:
                fr = ex.run_one(f)
            except KeyboardInterrupt:
                print(c("interrupted", RED))
                raise
            except Exception as e:  # never crash mid-clean
                f.status, f.note = "failed", str(e)
                LOG.write("ERROR", "%s: %r" % (f.title, e))
                fr = 0
            if f.group and f.status in ("done", "partial", "dry"):
                ctx.removed_copies.setdefault((f.group, dry_run), set()).add(str(f.cmds))
            if f.action == ACT_TRASH and f.status in ("done", "partial", "dry"):
                trashed += fr
            else:
                total += fr
            launchers = launchers or (f.mode == "launcher" and f.status in ("done", "partial"))
            if f.status == "dry":
                print(c("          would %s %s" % ("move to Trash" if f.action == ACT_TRASH else "free",
                                                   human(fr)), CYAN))
            elif f.status == "done":
                print(c("✓ %s%s" % (human(fr), " → Trash" if f.action == ACT_TRASH else ""), GREEN))
            elif f.status == "partial":
                print(c("◐ %s (%s)" % (human(fr), f.note), YELLOW))
            else:
                print(c("✗ %s" % (f.note or f.status), RED))
        if launchers and shutil.which("update-desktop-database"):
            run(["update-desktop-database", os.path.join(XDG_DATA, "applications")], 60)
    finally:
        PHASE = "scan"
    du_clear()
    df1, _ = disk_free()
    print()
    if dry_run:
        print(c("  DRY-RUN: no file was changed (only the log was appended). Would free about %s and "
                "move %s to the Trash." % (human(total), human(trashed)), CYAN, BOLD))
    else:
        print(c("  Freed about %s" % human(total), GREEN, BOLD) +
              (c("  ·  %s moved to Trash (empty it to free that space)" % human(trashed), YELLOW)
               if trashed else ""))
        print(c("  Free disk space: %s → %s" % (human(df0), human(df1)), DIM))
        print(c("  Log: %s" % short(LOG_FILE), DIM))
    if print_sudo:
        print_sudo_block(printable)
    return total, trashed


# =============================================================================
# Installed applications (uninstaller)
#
# Deliberately not an area: it produces nothing for --clean, Smart Clean, -y or the report. One app at a time,
# by hand, after its plan was shown and its name typed.
# =============================================================================

APP_DESKTOP_DIRS = ["/usr/share/applications", "/usr/local/share/applications"]
APP_FLATPAK_EXPORTS = "/var/lib/flatpak/exports/share/applications"
APP_OPT_DIR = "/opt"
APP_SYSTEM_BIN = "/usr/local/bin"
APP_LOCAL_ROOT = "/usr/local"
APP_EXEC_DIRS = ["/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin", "/usr/games"]
APP_SYSTEM_ROOTS = ["/etc", "/var/lib", "/var/cache", "/var/log"]
APP_FLATPAK_OVERRIDES = "/var/lib/flatpak/overrides"
# folders of /usr/local that are shared by everything, never one program's own
APP_FHS = {"bin", "sbin", "lib", "lib64", "libexec", "share", "include", "etc", "src", "man", "games", "var"}
APP_APT_OPTS = ["-o", "APT::Get::AutomaticRemove=false"]   # extras are named one by one, never implied
APP_DPKG_FMT = ("-f=${db:Status-Abbrev}\\t${Package}\\t${Version}\\t${Installed-Size}\\t${Priority}\\t${Essential}\\t"
                "${Protected}\\t${source:Package}\\n")
FLATPAK_VERSION_CMD = ["flatpak", "list", "--app", "--columns=application,version,installation"]

APP_BASE_PRIORITIES = {"required", "important", "standard"}
# the desktop itself, its core tools and package management: never offered, whatever apt would say
APP_KEEP_PACKAGES = {
    "gnome-terminal", "nautilus", "gnome-control-center", "gnome-software", "flatpak", "apt", "dpkg", "sudo",
    "systemd", "bash", "zsh", "dash", "fish", "gdm3", "mutter", "xorg", "im-config", "software-properties-gtk",
    "software-properties-common", "update-manager", "update-notifier", "synaptic", "gdebi", "timeshift",
    "pipewire", "pulseaudio",
}
APP_KEEP_PREFIXES = ("zorin-", "python3", "gnome-shell", "gnome-session", "network-manager", "ibus", "nvidia-",
                     "libnvidia-", "linux-", "firmware-", "xserver-", "mesa-", "grub", "language-selector")
APP_CONTAINER_NAMES = {"colima", "docker", "kubectl", "kind", "limactl", "lima", "nerdctl", "containerd", "podman"}
# names that say nothing about which program a folder belongs to
APP_GENERIC_IDS = GENERIC_APP_NAMES | {
    "flatpak", "env", "sh", "bash", "xdg-open", "wine", "python", "python3", "java", "node", "electron", "pkexec",
    "sudo", "gtk-launch", "gnome-terminal", "launcher", "main", "settings", "config", "data", "cache", "share",
    "applications", "autostart", "systemd", "icons", "fonts", "themes", "trash", "local", "bin", "lib", "run",
    "gjs", "gapplication", "perl", "ruby", "mono", "dotnet", "steam", "snap", "x-www-browser", "sensible-browser",
}
# vendor and toolkit folders used by more than one program
APP_SHARED_DATA = {x.lower() for x in LEFTOVER_IN_USE} | {
    "jetbrains", "bravesoftware", "google", "mozilla", "microsoft", "libreoffice", "gnome", "kde", "electron",
    "gtk", "pulse", "nvidia", "mesa_shader_cache", "maven", "gradle", "npm", "pip", "yarn", "wine",
    # shared caches that a tool of the same name must not take with it
    "thumbnails", "huggingface", "torch", "whisper", "pypoetry", "node-gyp", "ms-playwright", "matplotlib",
    "tracker3", "babl", "gegl-0.4", "fontconfig", "go-build", "pre-commit", "uv", "deno", "pipx", "cargo", "rustup",
    "ccache", "sccache", "pnpm", "pytest_cache", "mypy_cache", "pypoetry", "gvfs",
}


# known data of an app under another name: listed so the plan is honest, never selected
APP_RELATED_NAMES = {"jetbrains-idea": "JetBrains", "brave-browser": "BraveSoftware",        # shared vendor folders
                     "com.brave.Browser": "BraveSoftware"}
VENDOR_NAMES = {v.lower() for v in APP_RELATED_NAMES.values()}
APP_RELATED_PATHS = {"claude-desktop": (".claude", ".config/Claude"), "chatgpt": (".codex", ".config/Codex")}


# apps that keep things you made inside their own data folder: you are always asked before it is deleted
APP_DATA_HOLDS_WORK = {
    "com.usebottles.bottles": "your bottles (Windows programs and their files)",
    "com.beavernotes.beavernotes": "your notes",
    "md.obsidian.Obsidian": "may hold your notes",
    "io.dbeaver.DBeaverCommunity": "connections, saved passwords and SQL scripts",
    "com.getpostman.Postman": "collections",
    "com.usebruno.Bruno": "collections",
    "org.deskflow.deskflow": "TLS identity that paired computers trust",
    "gnome-text-editor": "unsaved drafts",
    "org.gnome.TextEditor": "unsaved drafts",
    "gnome-sound-recorder": "your recordings",
    "org.gnome.SoundRecorder": "your recordings",
    "steam": "your games and saves",
    "hexchat": "chat history", "io.github.Hexchat": "chat history", "pidgin": "chat history",
    "im.pidgin.Pidgin": "chat history", "org.gnome.Polari": "chat history", "weechat": "chat history",
    "irssi": "chat history", "org.kde.konversation": "chat history", "konversation": "chat history",
    "quassel": "chat history", "quasselclient": "chat history", "org.quassel_irc.QuasselClient": "chat history",
    "polari": "chat history", "gajim": "chat history", "org.gajim.Gajim": "chat history",
    "empathy": "chat history", "dino": "chat history", "im.dino.Dino": "chat history",
    "profanity": "chat history", "srain": "chat history", "textual": "chat history",
}
# What may be deleted WITHOUT asking: a short list of things that are certainly disposable. Names and types only,
# no file is ever opened. Everything else (databases, .json, leveldb, Preferences, Bookmarks, Login Data, *.torrent,
# settings, unknown names) is "may be yours": the whole folder is then asked about.
APP_SCAN_BUDGET = 200000
APP_BACKUP_MARGIN = 1024 ** 3         # a backup never fills the disk: this much must stay free
APP_DISPOSABLE_DIRS = {"cache", "code cache", "gpucache", "shadercache", "grshadercache", "dawncache", "logs",
                       "crashpad", "thumbnails", "crashes", "crash reports", "crashreports", "crash_reports",
                       "crash-reports", "crashdumps"}                              # matched without regard to case
# Inside such a folder a file is disposable only if its NAME looks like cache content (a database, a note or a
# document in a folder called Cache or logs is NOT): anything else is listed, asked about and backed up.
CACHE_CONTENT_RE = re.compile(
    r"^(index|the-real-index|data_\d+|f_[0-9a-f]{6}|[0-9a-f]{16}_[0-9s]|todelete_.+|[0-9a-f]{16,}(\.\w{1,5})?"
    r"|.+\.(log(\.\d+)?|dmp|meta|pma|tmp|png|jpe?g|webp|bin|d)|settings\.dat|client_id|LOG(\.old)?|LOCK|CURRENT"
    r"|MANIFEST-\d+|\d+\.(ldb|log))$", re.I)
APP_LOCK_MAX = 256                    # a lock or pid file is a few bytes (a PID, a host name); a bigger one holds something
APP_LOG_MAX = 4096                    # a *.log outside a disposable folder: a bigger one may be a chat or other history
APP_KEY_RE = re.compile(
    r"^id_(rsa|dsa|ecdsa|ed25519)(\.pub)?$|\.(pem|key|p12|pfx|jks|keystore|kdbx|kdb|gpg|asc|ovpn|ppk)$"
    r"|_key(\.txt)?$|^wallet\.dat$|(rootkey|access_?keys?)[^/]*\.csv$|^\.?kube_?config[^/]*$", re.I)
APP_KEY_DIRS = {".ssh", ".gnupg", ".pki", ".password-store", ".aws", ".kube"}
# names a cache folder must not hold if it is to go unasked (separate from CRED_RE, which the cleaner uses)
CACHE_CRED_RE = re.compile(r"^(accounts?|creds?|hosts|auth|session|sessions)\.(json|ya?ml)$|^keyring$"
                           r"|^(accounts?|credentials?|creds?)\.(db|sqlite)$", re.I)
CACHE_CRED_DIRS = {"auth", "keyring", "keyrings", "credentials"}


def disposable_dir(name: str) -> bool:
    """A folder whose content is (mostly) disposable: Cache, Code Cache, GPUCache, ShaderCache, GrShaderCache,
    DawnCache, logs, Crashpad, thumbnails and real crash-report folders (not any name starting with crash).
    Files inside it are still checked by disposable_file / CACHE_CONTENT_RE."""
    return name.lower() in APP_DISPOSABLE_DIRS


def disposable_file(name: str, mode: int, size: int, in_disposable_dir: bool = False) -> bool:
    """A file that is certainly disposable: a small *.log, a small lock or pid file, a socket, or one with nothing in
    it. Inside a disposable-named folder only names that look like cache content count (CACHE_CONTENT_RE)."""
    low = name.lower()
    if stat.S_ISSOCK(mode) or stat.S_ISFIFO(mode):
        return True
    if stat.S_ISLNK(mode):                         # Chromium's Singleton* links, and lock links
        return low.startswith("singleton") or low == "lock" or low.endswith(".lock")
    if not stat.S_ISREG(mode):
        return False
    if size == 0:
        return True
    if in_disposable_dir and CACHE_CONTENT_RE.match(name):
        return True
    if low.endswith((".lock", ".pid")) or low in ("lock", "lockfile", "pid"):
        return size <= APP_LOCK_MAX
    return low.endswith(".log") and size <= APP_LOG_MAX


@dataclass
class AppScan:
    files: List[str] = field(default_factory=list)   # everything not known to be disposable, biggest first
    sizes: Dict[str, int] = field(default_factory=dict)
    logins: bool = False                             # saved logins, cookies, passwords
    keys: bool = False                               # a key file or a key folder (.ssh, .gnupg, *.pem, ...)
    problem: str = ""                                # not fully checked: treated as holding your files


def app_scan(path: str) -> AppScan:
    """Look through the whole tree (links are not followed) for anything that is not known to be disposable.
    The planner, the question, the rescan and the Executor's last check all use this one function."""
    out = AppScan()

    def look(name: str, full: str, st: os.stat_result, disposable: bool, key: bool):
        if CRED_RE.search(name):
            out.logins = True
        if key or APP_KEY_RE.search(name):
            out.keys = True
        if key or APP_KEY_RE.search(name) or not disposable_file(name, st.st_mode, st.st_size, disposable):
            out.files.append(full)
            out.sizes[full] = st.st_size

    def finish():
        out.files.sort(key=lambda p: (-out.sizes.get(p, 0), p))
        return out

    if os.path.islink(path):
        return out
    try:
        st0 = os.lstat(path)
    except OSError:
        return out
    if not stat.S_ISDIR(st0.st_mode):
        look(os.path.basename(path), path, st0, False, False)
        return finish()
    left = APP_SCAN_BUDGET
    stack = [(path, False, False)]
    while stack:
        d, disposable, key = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    left -= 1
                    if left < 0:
                        out.problem = "too many files to check"
                        return finish()
                    low = e.name.lower()
                    if e.is_dir(follow_symlinks=False):
                        if low in ("keyrings", "credentials"):
                            out.logins = True
                        if low in APP_KEY_DIRS:
                            out.keys = True
                        # a disposable folder is still looked through for keys
                        stack.append((e.path, disposable or disposable_dir(e.name), key or low in APP_KEY_DIRS))
                    else:
                        try:
                            st = e.stat(follow_symlinks=False)
                        except OSError:
                            out.problem = "a file in it cannot be read"
                            continue
                        look(e.name, e.path, st, disposable, key)
        except FileNotFoundError:
            continue
        except OSError:
            out.problem = "a folder in it cannot be read"
    return finish()


def _cache_cred_inside(path: str) -> bool:
    """A credential-looking name (accounts.json, creds.json, keyring, auth/..., hosts.yml) anywhere inside."""
    left = APP_SCAN_BUDGET
    for dp, dns, fns in os.walk(path, followlinks=False):
        left -= len(dns) + len(fns)
        if left < 0 or any(d.lower() in CACHE_CRED_DIRS for d in dns) or any(CACHE_CRED_RE.search(f) for f in fns):
            return True
    return False


def cache_exempt(path: str, scan: AppScan) -> bool:
    """The one rule that lets an exact-match app's ~/.cache/<name> folder go without the backup/delete/keep question:
    the folder itself (a real folder directly inside ~/.cache, not ~/.cache, not a link) with no credential-looking
    file or key folder in it and nothing unchecked. Which apps count as exact is decided by _data_candidates; the
    planner, the question, the rescan and the Executor's last check all call this."""
    q = _n(path)
    return (bool(os.path.basename(q)) and os.path.dirname(q) == _n(XDG_CACHE) and not os.path.islink(path)
            and os.path.isdir(path) and not (scan.logins or scan.keys or scan.problem)
            and not contains_credentials(path) and not _cache_cred_inside(path))


@dataclass
class DataItem:
    path: str
    size: int = 0
    selected: bool = False
    stays: bool = False       # never removed by the uninstaller
    shared: bool = False      # may belong to something else too (not counted in the app's size)
    why: str = ""
    kind: str = "data"        # "data", "launcher" (menu/icon/override file), "unit" or "system" (root)
    addable: bool = False     # not selected, but you may add it
    files: List[str] = field(default_factory=list)   # everything in it that is not known to be disposable
    sizes: Dict[str, int] = field(default_factory=dict)
    logins: bool = False
    problem: str = ""
    work: str = ""            # the app keeps your work here (APP_DATA_HOLDS_WORK)
    manual: bool = False      # added by you (+N or the rescan): always asked about, whatever is in it
    keys: bool = False
    cache_exact: bool = False  # ~/.cache/<name> of an exact-match app, selected by the plan
    cache_ok: bool = False     # ... and cache_exempt() said yes at the last scan: not asked about

    def asks(self) -> bool:
        return bool((self.files and not self.cache_ok) or self.problem or self.work or self.manual)


@dataclass
class App:
    key: str
    name: str
    source: str               # "apt", "flatpak" or "manual"
    ident: str                # package, flatpak id or path
    inst: str = ""            # flatpak installation
    version: str = ""
    app_size: int = 0
    ids: Set[str] = field(default_factory=set)        # exact names data folders are matched by
    desktop: List[str] = field(default_factory=list)
    stems: Set[str] = field(default_factory=set)
    execs: Set[str] = field(default_factory=set)      # program names its menu entries start
    exec_paths: List[str] = field(default_factory=list)
    cats: Set[str] = field(default_factory=set)
    location: str = ""
    packages: Set[str] = field(default_factory=set)   # everything apt is told to purge
    siblings: Set[str] = field(default_factory=set)   # of those: the app itself and packages of the same source
    extras: List[str] = field(default_factory=list)   # of those: dependencies nothing else needs afterwards
    stays_installed: str = ""                         # package holding the program that cannot be removed too
    deps_left: str = ""                               # why dependencies that become unneeded are left installed
    tool: bool = False                                # a hand-installed file in ~/.local/bin: removable
    blocked: str = ""
    running: str = ""
    data: List[DataItem] = field(default_factory=list)
    manual_cmds: List[str] = field(default_factory=list)
    last_used: float = 0.0
    claims: Dict[str, Set[str]] = field(default_factory=dict)

    def data_size(self) -> int:
        return sum(d.size for d in self.data if not d.shared and d.kind != "system")

    def total(self) -> int:
        return self.app_size + self.data_size()

    def status(self) -> str:
        return "protected" if self.blocked else \
            "manual" if self.source == "manual" and not self.tool else "removable"


def _source_label(a: App) -> str:
    return "flatpak %s" % a.inst if a.source == "flatpak" else "local tool" if a.tool else a.source


def _desktop_info(path: str) -> Optional[Dict[str, str]]:
    """A visible application menu entry, or None."""
    info = read_desktop_file(path)
    if not info.get("Name") or info.get("NoDisplay", "").lower() == "true" or info.get("Hidden", "").lower() == "true":
        return None
    return info


def _exec_words(line: str) -> List[str]:
    words = _split_exec(line or "") or []
    if words and os.path.basename(words[0]) == "env":
        words = words[1:]
        while words and re.match(r"^[A-Za-z_]\w*=", words[0]):
            words = words[1:]
    return words


def _add_entry(app: App, path: str, info: Dict[str, str]):
    stem = os.path.basename(path)[:-len(".desktop")]
    app.desktop.append(path)
    app.stems.add(stem)
    app.cats |= {x for x in info.get("Categories", "").split(";") if x}
    words = _exec_words(info.get("Exec", ""))
    base = os.path.basename(words[0]) if words else ""
    if base and base.lower() not in APP_GENERIC_IDS:
        app.execs.add(base)
        app.exec_paths.append(words[0])
    for ident in (stem, info.get("StartupWMClass", ""), base):
        if ident:
            app.ids.add(ident)


def _dpkg_info_rows() -> Optional[Dict[str, dict]]:
    rc, o, _ = run(["dpkg-query", "-W", APP_DPKG_FMT], 60)
    if rc != 0:
        return None
    rows: Dict[str, dict] = {}
    for line in o.splitlines():
        p = line.split("\t")
        if len(p) < 8 or p[0][:2] not in ("ii", "hi"):
            continue
        name = p[1].split(":")[0]
        rows[name] = {"version": p[2], "size": int(p[3]) * 1024 if p[3].isdigit() else 0, "priority": p[4],
                      "essential": p[5] == "yes", "protected": p[6] == "yes", "source": p[7] or name,
                      "held": p[0][0] == "h"}
    return rows or None


def _dpkg_owners(paths: List[str]) -> Dict[str, str]:
    owners: Dict[str, str] = {}
    for i in range(0, len(paths), 200):
        _, o, _ = run(["dpkg-query", "-S"] + paths[i:i + 200], 60)     # exit 1: some path is unowned
        for line in o.splitlines():
            pkgs, sep, path = line.partition(": ")
            if sep and not pkgs.startswith("diversion"):
                owners[path.strip()] = pkgs.split(",")[0].split(":")[0]
    return owners


def _manual_row(path: str, name: str) -> App:
    return App("manual:" + path, name, "manual", path, location=path, ids={name})


def _manual_apps(apps: List[App], loose: List[Tuple[str, Dict[str, str]]], owned: Set[str]) -> List[App]:
    """Programs installed by hand: /opt folders, ~/.local/bin, /usr/local/bin and unowned menu entries."""
    j = os.path.join
    rows: Dict[str, App] = {}
    links: Dict[str, List[str]] = {}
    for n in listdir(APP_OPT_DIR):
        p = j(APP_OPT_DIR, n)
        if os.path.islink(p):
            links.setdefault(os.path.realpath(p), []).append(p)
        elif isdir(p) and p not in owned:
            rows[p] = _manual_row(p, n)

    def holder(target: str) -> Optional[App]:
        for p, a in rows.items():
            if under(target, p) or under(target, os.path.realpath(p)):
                return a
        return None

    for d in (j(HOME, ".local", "bin"), APP_SYSTEM_BIN):
        for n in sorted(listdir(d)):
            p = j(d, n)
            if isdir(p) or p in owned:
                continue
            target = os.path.realpath(p)
            product = re.match(r"^(%s/([^/]+))/" % re.escape(APP_LOCAL_ROOT), target)
            if d == APP_SYSTEM_BIN and os.path.islink(p) and product and product.group(2) not in APP_FHS:
                top = product.group(1)
                a = rows.setdefault(top, _manual_row(top, os.path.basename(top)))
                a.ids.add(n)
                links.setdefault(top, []).append(p)
                continue
            a = holder(target)
            if a is not None:
                links.setdefault(a.ident, []).append(p)
                a.ids.add(n)
                continue
            rows[p] = a = _manual_row(p, n)
            if os.path.islink(p):
                a.location = target
    for path, info in loose:
        words = _exec_words(info.get("Exec", ""))
        exe = words[0] if words else ""
        real = os.path.realpath(exe) if os.path.isabs(exe) else exe
        a = holder(real) if exe else None
        if a is None and exe:
            a = next((r for r in rows.values() if r.ident == exe or os.path.basename(r.ident) == exe), None)
        if a is None:
            a = rows[path] = _manual_row(path, info["Name"])
            a.ids = set()
        if not a.desktop:
            a.name = info["Name"]
        _add_entry(a, path, info)

    for a in rows.values():
        p, q = a.ident, shlex.quote
        cmds = []
        real = os.path.realpath(p)
        mod = re.search(r"/lib/node_modules/((?:@[^/]+/)?[^/]+)/", real)
        venv = re.search(r"/pipx/venvs/([^/]+)/", real)
        uvt = re.search(r"/uv/tools/([^/]+)/", real)
        if under(p, APP_OPT_DIR) and isdir(p):
            cmds.append("sudo rm -rf --one-file-system -- " + q(p))
            a.app_size = du(p)
        elif mod:
            cmds.append("npm uninstall -g " + q(mod.group(1)))
            a.app_size = du(real[:mod.end() - 1])
        elif venv:
            cmds.append("pipx uninstall " + q(venv.group(1)))
            a.app_size = du(real[:venv.end() - 1])
        elif uvt:
            cmds.append("uv tool uninstall " + q(uvt.group(1)))
        elif os.path.dirname(p) == APP_LOCAL_ROOT and isdir(p) and os.path.basename(p) not in APP_FHS:
            cmds.append("sudo rm -rf --one-file-system -- " + q(p))
            a.app_size = du(p)
        elif p.endswith(".desktop"):
            cmds.append(("gio trash -- " if under(p, HOME) else "sudo rm -- ") + q(p))
        else:
            cmds.append(("gio trash -- " if under(p, HOME) else "sudo rm -- ") + q(p))
            a.app_size = du(p)
        for link in links.get(p, []) + links.get(real, []) if under(p, APP_OPT_DIR) else links.get(p, []):
            cmds.append(("gio trash -- " if under(link, HOME) else "sudo rm -- ") + q(link))
        for d in a.desktop:
            if d != p:
                cmds.append(("gio trash -- " if under(d, HOME) else "sudo rm -- ") + q(d))
        a.manual_cmds = list(dict.fromkeys(cmds))
        a.ids.add(os.path.basename(p)[:-8] if p.endswith(".desktop") else os.path.basename(p))
        if any("/wine/" in d for d in a.desktop):
            a.manual_cmds = ["wine uninstaller      # remove it from inside Wine"]
        elif os.path.dirname(p) == os.path.join(HOME, ".local", "bin") and not (mod or venv or uvt):
            a.tool, a.location = True, p
            a.app_size = 0 if os.path.islink(p) else a.app_size
    return list(rows.values())


def _app_rows(ctx: Ctx) -> Tuple[List[App], Dict[str, dict]]:
    """Every installed application with its names (cheap part: no sizes, no simulation)."""
    j = os.path.join
    info_rows = _dpkg_info_rows() if ctx.dpkg is not None else None
    system, loose = [], []
    for d in APP_DESKTOP_DIRS:
        for n in sorted(listdir(d)):
            if n.endswith(".desktop"):
                info = _desktop_info(j(d, n))
                if info:
                    system.append((j(d, n), info))
    opt = [j(APP_OPT_DIR, n) for n in listdir(APP_OPT_DIR)]
    bins = [j(APP_SYSTEM_BIN, n) for n in listdir(APP_SYSTEM_BIN)]
    owners = _dpkg_owners([p for p, _ in system] + opt + bins) if info_rows else {}
    apps: Dict[str, App] = {}
    if info_rows is None:
        ctx.warnings.append("The package list could not be read: apt applications are not listed.")
    for path, info in system:
        pkg = owners.get(path)
        if info_rows is None:
            continue                                   # cannot tell packaged from hand-made
        if not pkg or pkg not in info_rows:
            loose.append((path, info))
            continue
        a = apps.get("apt:" + pkg)
        if a is None:
            a = apps["apt:" + pkg] = App("apt:" + pkg, info["Name"], "apt", pkg, location=path,
                                         version=info_rows[pkg]["version"], ids={pkg}, packages={pkg})
        elif os.path.basename(path)[:-8] == pkg:
            a.name, a.location = info["Name"], path
        _add_entry(a, path, info)
    exports = [APP_FLATPAK_EXPORTS, j(XDG_DATA, "flatpak", "exports", "share", "applications")]
    versions: Dict[Tuple[str, str], str] = {}
    if ctx.flatpak:
        rc, o, _ = run(FLATPAK_VERSION_CMD, 60)
        for line in o.splitlines() if rc == 0 else []:
            p = [x.strip() for x in line.split("\t")]
            if len(p) == 3:
                versions[(p[0], p[2])] = p[1]
    for app_id, rec in sorted((ctx.flatpak or {}).items()):
        for inst in sorted(rec["inst"]):
            if inst not in ("user", "system"):
                continue
            top = j(_flatpak_base(inst), "app", app_id)
            a = App("flatpak:%s:%s" % (inst, app_id), rec["name"] or app_id, "flatpak", app_id, inst=inst,
                    version=versions.get((app_id, inst), ""), location=top, ids={app_id})
            path = j(exports[0] if inst == "system" else exports[1], app_id + ".desktop")
            info = read_desktop_file(path)
            if info:
                _add_entry(a, path, info)
            apps[a.key] = a
    # hand-made entries in the home folder: a same-named entry belongs to that app
    by_stem: Dict[str, App] = {}
    for a in apps.values():
        for stem in a.stems | ({a.ident} if a.source == "flatpak" else set()):
            by_stem.setdefault(stem, a)
    user_dir = j(XDG_DATA, "applications")
    for dirpath, dirnames, filenames in os.walk(user_dir):
        dirnames.sort()
        for n in sorted(filenames):
            if not n.endswith(".desktop"):
                continue
            path = j(dirpath, n)
            if dirpath == user_dir and n[:-8] in by_stem:
                continue                               # offered as that app's leftover
            info = _desktop_info(path)
            if info:
                words = _exec_words(info.get("Exec", ""))
                if words and os.path.basename(words[0]) == "flatpak":
                    continue                           # a shortcut to a flatpak app already listed
                if any(_runs_app(a, info.get("Exec", "")) for a in apps.values() if a.source == "apt"):
                    continue                           # your own shortcut to a listed app: its leftover
                loose.append((path, info))
    for a in _manual_apps(list(apps.values()), loose, set(owners)):
        apps[a.key] = a
    return list(apps.values()), info_rows or {}


def _script_reason(pkgs: Set[str]) -> str:
    """Why these packages are not offered: a removal script (postrm/prerm) that is not fully understood."""
    if not os.access(DPKG_INFO, os.R_OK | os.X_OK):
        return "the package scripts could not be read"
    for pkg in sorted(pkgs):
        base = glob.escape(pkg)
        for kind in ("postrm", "prerm"):
            found = glob.glob(os.path.join(DPKG_INFO, "%s.%s" % (base, kind))) + \
                glob.glob(os.path.join(DPKG_INFO, "%s:*.%s" % (base, kind)))
            if len(found) > 1:
                return "%s has several %s scripts" % (pkg, kind)
            for path in found:
                try:
                    with open(path, "r", errors="replace") as fh:
                        line = unknown_postrm_line(fh.read(2000000), pkg)
                except OSError:
                    return "%s: its %s script could not be read" % (pkg, kind)
                if line:
                    return "%s %s runs: %s" % (pkg, kind, trunc(line, 60))
    return ""


def _system_reason(pkg: str, row: dict) -> str:
    if row["essential"] or row["protected"]:
        return "essential system package"
    if row["priority"] in APP_BASE_PRIORITIES:
        return "part of the base system (priority %s)" % row["priority"]
    if pkg in APP_KEEP_PACKAGES or pkg.startswith(APP_KEEP_PREFIXES) or pkg.endswith("-dkms"):
        return "part of the desktop, package management, a driver or a core tool"
    if CONTAINER_PKG_RE.match(pkg):
        return "container, driver or kernel package"
    return ""


def _default_terminal_names() -> Set[str]:
    real = os.path.realpath("/etc/alternatives/x-terminal-emulator")
    name = os.path.basename(real)
    return {name, name.split(".")[0]}


def _apt_sim(args: List[str]) -> Tuple[Optional[Set[str]], bool]:
    """(packages `apt-get <args>` would remove, whether it would install anything); None = unknown."""
    rc, o, _ = run(["apt-get", "-s"] + args, 120, env={"LANG": "C", "LC_ALL": "C"})
    if rc != 0:
        return None, False
    return ({n.split(":")[0] for n in re.findall(r"^(?:Remv|Purg) (\S+)", o, re.M)},
            bool(re.search(r"^Inst ", o, re.M)))


def _extra_problem(pkgs: Set[str], rows: Dict[str, dict], env: dict, menu_pkgs: Set[str]) -> str:
    """Why packages beyond the app itself may not be purged with it ('' = they may)."""
    for p in sorted(pkgs):
        if p not in rows or _system_reason(p, rows[p]) or rows[p]["held"]:
            return "%s is a system or held package" % p
        if p in menu_pkgs:
            return "%s is an application of its own" % p
        if p in env["pkgs"]:
            return "%s is running" % p
    return _script_reason(pkgs)


def _exec_owners(a: App) -> Set[str]:
    """Packages that own the programs the app's menu entries start."""
    paths: List[str] = []
    for word in a.exec_paths:
        found = [word] if os.path.isabs(word) else \
            [p for p in (os.path.join(d, word) for d in APP_EXEC_DIRS) if os.path.exists(p)][:1]
        for p in found:
            paths += [p, os.path.realpath(p)]
    return set(_dpkg_owners(sorted(set(paths))).values()) if paths else set()


def _simulate_app(a: App, rows: Dict[str, dict], baseline: Optional[Set[str]] = None,
                  env: Optional[dict] = None, menu_pkgs: Set[str] = frozenset()):
    """Fill a.packages, or a.blocked when apt would do more than remove this app (or runs an unknown script)."""
    env = env or {"pkgs": set()}
    removed, installs = _apt_sim(["purge", a.ident])
    if removed is None or a.ident not in removed:
        a.blocked = "apt could not simulate the removal"
        return
    src = rows[a.ident]["source"]
    own = {p for p in removed if p == a.ident or
           (p.startswith(a.ident + "-") and rows.get(p, {}).get("source") == src)}
    extra = sorted(removed - own)
    if installs:
        a.blocked = "removing it would install other packages"
    elif extra:
        a.blocked = "removing it would also remove: %s" % trunc(", ".join(extra), 120)
    else:
        bad = next((p for p in sorted(removed) if p not in rows or _system_reason(p, rows[p])), "")
        if bad:
            a.blocked = "its removal includes the system package %s" % bad
    if a.blocked:
        return
    a.packages = set(removed)
    why = _script_reason(removed)
    if why:          # `apt-get remove` would run the same scripts, so there is no milder step to fall back to
        a.blocked = "unrecognised removal script (%s)" % why
        return
    others = menu_pkgs - removed

    def clean(want: Set[str]) -> bool:
        """Purging exactly `want` removes exactly `want`, installs nothing and every extra passes the rules."""
        got, inst = _apt_sim(["purge"] + sorted(want))
        return got == want and not inst and not _extra_problem(want - removed, rows, env, others)

    # dependencies that would become unneeded: with autoremove, minus what is already unneeded today
    if baseline is not None:
        auto, inst = _apt_sim(["purge", "--auto-remove", a.ident])
        more = (auto or set()) - removed - baseline
        if more and not inst and clean(removed | more):
            a.packages, a.extras = removed | more, sorted(more)
        elif more:
            a.deps_left = "%d dependencies would become unneeded but stay installed (%s)" % (
                len(more), _extra_problem(more, rows, env, others) or "apt would remove more than these")
    # the menu entry may belong to a small package while the program is in another (vlc / vlc-bin)
    missing = {p for p in _exec_owners(a) - a.packages if p in rows}
    if missing:
        sources = {rows[p]["source"] for p in missing}
        want = a.packages | missing | {p for p in rows if rows[p]["source"] in sources}
        for attempt in (want, a.packages | missing):
            if clean(attempt):
                a.extras = sorted(set(a.extras) | (attempt - a.packages))
                a.packages = set(attempt)
                break
        else:
            a.stays_installed = ", ".join(sorted(missing))


def _running_paths() -> Set[str]:
    """Programs and scripts named on the command lines of running processes."""
    found: Set[str] = set()
    for pid in listdir(PROC_ROOT):
        if not pid.isdigit():
            continue
        try:
            with open(os.path.join(PROC_ROOT, pid, "cmdline"), "rb") as fh:
                argv = fh.read(20000).split(b"\0")[:3]
        except OSError:
            continue
        for a in argv:
            s = a.decode("utf-8", "replace")
            if os.path.isabs(s):
                found.add(os.path.normpath(s))
    return found


def _app_env(ctx: Ctx) -> dict:
    paths = _running_paths() | set(ctx.proc.exes)
    fp_ok = True
    if ctx.flatpak:
        rc, _, _ = run(["flatpak", "ps", "--columns=application"], 30)
        fp_ok = rc == 0
    packaged = sorted(p for p in paths if p.startswith(("/usr/", "/bin/", "/sbin/", "/opt/")))
    owners = _dpkg_owners(packaged) if packaged else {}
    return {"paths": paths, "pkgs": set(owners.values()), "flatpak_ok": fp_ok,
            "usage": app_state(os.path.join(XDG_DATA, "gnome-shell", "application_state")),
            "terminal": _default_terminal_names()}


def _app_running(ctx: Ctx, a: App, env: dict) -> str:
    ids = sorted(x for x in a.ids if x.lower() not in APP_GENERIC_IDS)
    if ctx.running(*ids):
        return a.name
    if a.source == "flatpak":
        return a.name if a.ident.lower() in ctx.proc.flatpak_ids else ""
    if a.source == "apt":
        return a.name if (a.packages | {a.ident}) & env["pkgs"] else ""
    targets = {a.ident, os.path.realpath(a.ident)}
    if any(p == t or (isdir(t) and under(p, t)) for p in env["paths"] for t in targets):
        return a.name
    return ""


def _app_block(ctx: Ctx, a: App, rows: Dict[str, dict], env: dict):
    a.running = _app_running(ctx, a, env)
    words = a.ids | {a.name}
    if a.source == "apt":
        a.blocked = _system_reason(a.ident, rows[a.ident])
        if not a.blocked and "TerminalEmulator" in a.cats:
            a.blocked = "a terminal"
        if not a.blocked and "FileManager" in a.cats:
            a.blocked = "a file manager"
        if not a.blocked and env["terminal"] & a.ids:
            a.blocked = "your default terminal"
        if not a.blocked and rows[a.ident]["held"]:
            a.blocked = "the package is on hold"
    elif any(w.lower() in APP_CONTAINER_NAMES or w.lower().endswith(".lima") for w in words) or \
            a.ident == os.path.join(APP_OPT_DIR, "containerd"):
        a.blocked = "container tool: handled read-only by clean_linux"
    if not a.blocked and a.running:
        a.blocked = "it is running now; quit it first"
    if not a.blocked and a.source == "flatpak" and not env["flatpak_ok"]:
        a.blocked = "flatpak cannot tell whether it is running"


def app_data_verdict(ctx: Ctx, path: str) -> str:
    """Why this path stays for good ('' = it may be deleted)."""
    if os.path.islink(path):
        return "a link to somewhere else"
    if in_protected_tree(path):
        return "protected data (agent, mail, key or login store)"
    ok, why = is_safe(path, ACT_APPDEL)
    if not ok:
        return why
    if _mounts_within(path):
        return "a mounted filesystem is, or is inside, it"
    if git_tracked(path):
        scan = app_scan(path)
        return "could not be fully checked (%s)" % scan.problem if scan.problem else GIT_WHY
    if is_protected(path, ctx.ignore):
        return "in your ignore list"
    return ""


def _norm_name(s: str) -> str:
    return re.sub(r"\d+$", "", re.sub(r"[^a-z0-9]", "", s.lower()))


def _similar_names(a: App) -> Set[str]:
    names: Set[str] = set()
    for x in list(a.ids) + [a.name]:
        if BID_RE.match(x.lower()):
            x = x.split(".")[-1]
        if len(x) >= 4 and x.lower() not in APP_GENERIC_IDS:
            names.add(x.lower())
    return names


def _is_similar(entry: str, names: Set[str]) -> bool:
    """A name that looks like the app's but is not it: stacher / stacher7, demo-extra / demo (not codex / code)."""
    n = entry.lower().lstrip(".")
    if not n or n in APP_GENERIC_IDS or n in APP_SHARED_DATA or is_system(n):
        return False
    first = re.split(r"[-_. ]", n)[0]
    return any(first == x or (len(_norm_name(x)) >= 4 and _norm_name(n) == _norm_name(x)) for x in names)


def _unit_lines(path: str) -> List[str]:
    try:
        with open(path, "r", errors="replace") as fh:
            return [l.split("=", 1)[1].strip().lstrip("-@+!:") for l in fh.read(200000).splitlines()
                    if l.startswith("ExecStart=")]
    except OSError:
        return []


def _runs_app(a: App, line: str) -> str:
    """The app's name a command line starts, or ''."""
    words = _exec_words(line)
    if not words:
        return ""
    base = os.path.basename(words[0])
    if a.source == "flatpak":
        return a.ident if base == "flatpak" and a.ident in words else ""
    # a program of the same name somewhere else (your own build, say) is not this app
    if base in a.execs and (not os.path.isabs(words[0]) or words[0] in a.exec_paths
                            or os.path.dirname(words[0]) in APP_EXEC_DIRS):
        return base
    if a.source == "manual" and os.path.isabs(words[0]) and (a.ident == words[0] or under(words[0], a.ident)):
        return base
    return ""


def _exact_ids(a: App) -> Set[str]:
    """The only names that count as THE app's own: its package name, its flatpak id, a reverse-DNS desktop id
    (and a hand-installed tool's file name). Exec and StartupWMClass words are not enough."""
    exact = {a.ident.lower()} if a.source in ("apt", "flatpak") else {os.path.basename(a.ident).lower()}
    return exact | {x.lower() for x in a.stems if BID_RE.match(x.lower())}


def _data_candidates(a: App) -> List[Tuple[str, str, str, str]]:
    """(path, matched name, how, kind). how: exact, similar, toplevel, vendor or related."""
    j = os.path.join
    ids = {x.lower(): x for x in sorted(a.ids) if len(x) >= 2 and x.lower() not in APP_GENERIC_IDS}
    sure = _exact_ids(a)

    def how_of(low: str) -> str:
        return "exact" if low in sure else "similar"

    names = _similar_names(a)
    out: List[Tuple[str, str, str, str]] = []
    bases = (XDG_CONFIG, XDG_DATA, XDG_STATE, XDG_CACHE)
    own_case = {a.ident, os.path.basename(a.ident)} | set(a.stems)      # ~/.cache is case-sensitive
    for base in bases:
        for n in sorted(listdir(base)):
            if n.lower() in ids:
                how = how_of(n.lower())
                if base == XDG_CACHE and how == "exact" and n not in own_case:
                    how = "similar"                    # ~/.cache/Demo is not ~/.cache/demo
                out.append((j(base, n), ids[n.lower()], how, "data"))
            elif _is_similar(n, names):
                out.append((j(base, n), n, "similar", "data"))
    for n in sorted(listdir(HOME)):
        p = j(HOME, n)
        if n.startswith("."):
            if n[1:].lower() in ids:
                out.append((p, ids[n[1:].lower()], how_of(n[1:].lower()), "data"))
            elif _is_similar(n, names):
                out.append((p, n[1:], "similar", "data"))
        elif p not in USER_DIRS.values() and n not in _USER_DIR_DEFAULTS.values() and \
                (n.lower() in ids or _is_similar(n, names)):
            out.append((p, n, "toplevel", "data"))
    if a.source == "flatpak" and os.path.lexists(j(VAR_APP, a.ident)):
        out.append((j(VAR_APP, a.ident), a.ident, "exact", "data"))
    # menu entries, autostart, icons, overrides and services
    own = set(a.desktop) | {a.ident}
    for p in a.desktop:
        if under(p, HOME) and p != a.ident and os.path.lexists(p):
            out.append((p, os.path.basename(p)[:-8], "exact", "launcher"))
    stems = {x.lower(): x for x in a.stems if x.lower() not in APP_GENERIC_IDS}
    for d in (j(XDG_CONFIG, "autostart"), j(XDG_DATA, "applications")):
        for n in sorted(listdir(d)):
            if not n.endswith(".desktop") or j(d, n) in own:
                continue
            hit = stems.get(n[:-8].lower()) or \
                _runs_app(a, read_desktop_file(j(d, n)).get("Exec", ""))
            if hit:
                out.append((j(d, n), hit, "exact", "launcher"))
    hicolor = j(XDG_DATA, "icons", "hicolor")
    for size in sorted(listdir(hicolor)):
        for n in sorted(listdir(j(hicolor, size, "apps"))):
            stem, ext = os.path.splitext(n)
            if ext.lower() in (".png", ".svg", ".xpm") and stem.lower() in ids:
                out.append((j(hicolor, size, "apps", n), ids[stem.lower()], how_of(stem.lower()), "launcher"))
    if a.source == "flatpak":
        p = j(XDG_DATA, "flatpak", "overrides", a.ident)
        if os.path.lexists(p):
            out.append((p, a.ident, "exact", "launcher"))
        p = j(APP_FLATPAK_OVERRIDES, a.ident)
        if a.inst == "system" and os.path.lexists(p):
            out.append((p, a.ident, "exact", "system"))
    for d in (j(XDG_CONFIG, "systemd", "user"), j(XDG_DATA, "systemd", "user")):
        for n in sorted(listdir(d)):
            if n.endswith(".service") and not os.path.islink(j(d, n)):
                hit = next((h for h in (_runs_app(a, l) for l in _unit_lines(j(d, n))) if h), "")
                if hit:
                    out.append((j(d, n), hit, "exact", "unit"))
                    for ext in (".timer", ".path", ".socket"):         # its timer, path and socket units go with it
                        sibling = j(d, n[:-len(".service")] + ext)
                        if _regular_file(sibling):
                            out.append((sibling, hit, "exact", "unit"))
    for key in sorted(a.stems | {a.ident}):
        vendor = APP_RELATED_NAMES.get(key)
        if vendor:
            out += [(j(base, vendor), vendor, "vendor", "data") for base in bases
                    if os.path.lexists(j(base, vendor))]
        out += [(j(HOME, rel), key, "related", "data") for rel in APP_RELATED_PATHS.get(key, ())
                if os.path.lexists(j(HOME, rel))]
    # after the package: folders in the system named exactly like the app's package, or one of the same source
    # (a dependency that apt removes along with it is not enough: something that stays may still use the folder)
    if a.source == "apt" and not a.stays_installed:
        for pkg in sorted(a.siblings or {a.ident}):
            out += [(j(root, pkg), pkg, "exact", "system") for root in APP_SYSTEM_ROOTS
                    if os.path.lexists(j(root, pkg))]
    seen: Set[str] = set()
    first = {"related": 0, "vendor": 1, "exact": 2, "toplevel": 3, "similar": 4}
    out.sort(key=lambda x: first[x[2]])
    return [x for x in out if not (x[0] in seen or seen.add(x[0]))]


def _app_data(ctx: Ctx, a: App, claims: Dict[str, Set[str]], rows: Dict[str, dict]) -> List[DataItem]:
    j = os.path.join
    items = []
    for path, ident, how, kind in _data_candidates(a):
        low = ident.lower()
        others = claims.get(low, set()) - {a.key}
        if how in ("similar", "toplevel") and others:
            continue                                   # another installed app's own folder
        item = DataItem(path, du(path), kind=kind)
        if kind == "system":
            item.why = "checked after the uninstall; removed with sudo only if no package owns it"
            item.selected = True
            scan = app_scan(path)
            item.files, item.sizes, item.logins, item.problem = scan.files, scan.sizes, scan.logins, scan.problem
            items.append(item)
            continue
        stays = app_data_verdict(ctx, path)
        in_var = a.source == "flatpak" and path == j(VAR_APP, a.ident)
        hard = soft = ""
        if others:
            hard = "shared: another installed app uses the name %s" % ident
        elif in_var or (kind != "data" and how == "exact"):
            pass                                       # the app's own sandbox, menu entry or service
        elif how == "vendor" or low in VENDOR_NAMES:
            hard = "vendor folder shared with other products of the same maker; never offered here"
        elif low in APP_SHARED_DATA:
            hard = "shared vendor or toolkit folder"
        elif is_system(low):
            hard = "a desktop/system name"
        elif low in {p.lower() for p in rows if p not in a.packages and p != a.ident}:
            hard = "also the name of another installed package"
        elif any(x != a.ident and os.path.lexists(x) for x in (
                [j(HOME, ".local", "bin", ident), j(HOME, "bin", ident), j(APP_SYSTEM_BIN, ident),
                 j(APP_OPT_DIR, ident), j(HOME, ".cargo", "bin", ident)]
                + ([j(d, ident) for d in APP_EXEC_DIRS] if a.tool else []))):
            soft = "another copy of a program with this name is installed"
        elif how == "similar":
            soft = "similar name, not an exact match"
        elif how == "toplevel":
            soft = "a folder of yours in your home directory"
        elif a.source == "flatpak":
            soft = "outside the flatpak's own folder; may belong to another install"
        related = how == "related"
        item.shared = bool(hard or soft) or related    # related data is shown, but is not this app's size
        if stays:
            item.stays, item.why = True, stays
        elif related:
            item.stays, item.why = True, "agent data"
        elif a.stays_installed:
            item.why = "the program itself stays installed (package %s)" % a.stays_installed
        elif a.source == "manual" and not a.tool:
            item.why = "installed by hand: clean_linux removes nothing of it"
        elif hard:
            item.why = hard
        elif soft:
            item.why, item.addable = soft, True
        else:
            item.selected = True
        if kind == "data" and not item.stays:
            scan = app_scan(path)
            item.files, item.sizes, item.logins, item.problem = scan.files, scan.sizes, scan.logins, scan.problem
            item.keys = scan.keys
            item.cache_exact = item.selected and how == "exact" and os.path.dirname(_n(path)) == _n(XDG_CACHE)
            item.cache_ok = item.cache_exact and cache_exempt(path, scan)
            if not under(path, XDG_CACHE):
                item.work = APP_DATA_HOLDS_WORK.get(a.ident, "")
        items.append(item)
    return items


def _claims(apps: List[App]) -> Dict[str, Set[str]]:
    claims: Dict[str, Set[str]] = {}
    for a in apps:
        for ident in a.ids:
            # the user and system installs of one flatpak claim each other, so neither selects the shared data
            claims.setdefault(ident.lower(), set()).add(a.key)
        for key in a.stems | {a.ident}:
            if key in APP_RELATED_NAMES:
                claims.setdefault(APP_RELATED_NAMES[key].lower(), set()).add(a.key)
    return claims


def _finish_app(ctx: Ctx, a: App, claims, rows, env):
    a.claims = claims
    if a.source == "apt":
        src = rows.get(a.ident, {}).get("source")
        a.siblings = {a.ident} | {p for p in a.packages if src and rows.get(p, {}).get("source") == src}
    a.data = _app_data(ctx, a, claims, rows)
    if a.source == "apt":
        a.app_size = sum(rows[p]["size"] for p in a.packages if p in rows)
    elif a.source == "flatpak":
        a.app_size = du(a.location)
    used = [env["usage"].get(s + ".desktop", 0.0) for s in a.stems]
    used += [newest_mtime(d.path, depth=2, limit=1500) for d in a.data
             if d.kind == "data" and not d.shared and isdir(d.path)]
    a.last_used = max(used, default=0.0)


def apps_inventory(ctx: Ctx, only: str = "", progress: bool = False) -> List[App]:
    """All installed applications, biggest first; with `only`, just that one (checked from scratch)."""
    if progress and sys.stderr.isatty():
        sys.stderr.write("  Reading installed applications (apt is asked about each one)…\n")
    apps, rows = _app_rows(ctx)
    claims = _claims(apps)
    env = _app_env(ctx)
    menu = {a.ident for a in apps if a.source == "apt"}    # packages that are applications of their own
    if only:
        apps = [a for a in apps if a.key == only]
    for a in apps:
        _app_block(ctx, a, rows, env)
    todo = [a for a in apps if a.source == "apt" and not a.blocked]
    if todo:
        baseline, _ = _apt_sim(["autoremove"])         # unneeded already today: not this app's business
        menu_pkgs = menu
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            list(pool.map(lambda a: _simulate_app(a, rows, baseline, env, menu_pkgs), todo))
    for a in todo:
        if not a.blocked and a.packages & env["pkgs"]:
            a.running, a.blocked = a.name, "it is running now; quit it first"
    for a in apps:
        _finish_app(ctx, a, claims, rows, env)
    return sorted(apps, key=lambda a: (-a.total(), a.name.lower(), a.key))


def _day(t: float) -> str:
    return time.strftime("%Y-%m-%d", time.localtime(t)) if t else "—"


def print_apps(ctx: Ctx, apps: List[App], text: str = ""):
    """The numbered list; numbers stay the same while a filter is on."""
    print()
    print(c("  Installed Applications — biggest first", BOLD))
    for w in ctx.warnings:
        print(c("  ! " + w, YELLOW))
    print(c("   #  %-30s %-14s %-16s %9s %9s  %-10s" % (
        "Application", "Source", "Version", "Program", "Data", "Last used"), BOLD))
    shown = 0
    for i, a in enumerate(apps, 1):
        if text and text.lower() not in ("%s %s %s %s" % (a.name, a.ident, _source_label(a), a.status())).lower():
            continue
        shown += 1
        print("  %3d  %-29s %-14s %-16s %9s %9s  %-10s%s" % (
            i, trunc(a.name, 29), _source_label(a), trunc(a.version or "—", 16),
            human(a.app_size) if a.app_size else "—", human(a.data_size()) if a.data_size() else "—",
            _day(a.last_used), c("  RUNNING", YELLOW) if a.running else ""))
        if a.blocked:
            print(c("       protected: %s" % a.blocked, CYAN))
        elif a.source == "manual" and not a.tool:
            print(c("       manual: installed by hand — `v %d` prints the commands" % i, YELLOW))
        else:
            print(c("       removable (%s)" % a.ident, GREEN))
    count = {k: sum(1 for a in apps if a.status() == k) for k in ("removable", "manual", "protected")}
    print()
    print("  %d applications: %d removable, %d manual (commands only), %d protected%s" % (
        len(apps), count["removable"], count["manual"], count["protected"],
        " · %d shown for '%s'" % (shown, text) if text else ""))


def app_package_cmd(a: App) -> List[str]:
    if a.source == "apt":
        return ["apt-get", "purge"] + APT_ASK + APP_APT_OPTS + [a.ident] + sorted(a.packages - {a.ident})
    return ["flatpak", "uninstall", "--" + a.inst, a.ident]


def _show_files(files: List[str], limit: int, sizes: Optional[Dict[str, int]] = None):
    for p in files[:limit]:
        print("      %9s  %s" % (human(sizes[p]) if sizes and p in sizes else "", short(p)))
    if len(files) > limit:
        print("             … and %d more" % (len(files) - limit))


def _ask_reason(d: DataItem) -> str:
    parts = []
    if d.work:
        parts.append(d.work)
    if d.manual:
        parts.append("you added it yourself")
    if d.files:
        parts.append("%d file(s) that may be yours" % len(d.files))
    if d.problem:
        parts.append("not fully checked: %s" % d.problem)
    return "; ".join(parts)


def app_plan(n: int, a: App):
    print()
    print(c("  %d. %s  (%s)  %s" % (n, a.name, _source_label(a), a.version), BOLD))
    manual = a.source == "manual" and not a.tool
    print("  %s" % (c("Cannot be removed here: " + a.blocked, CYAN) if a.blocked else
                    c("Installed by hand: run these yourself, clean_linux does not", YELLOW)
                    if manual else c("Can be uninstalled", GREEN)))
    if manual:
        if not a.blocked:
            for line in a.manual_cmds:
                print("      $ %s" % line)
            print(c("    Check first that nothing else needs it (an IDE or server may use a JDK).", DIM))
            print("    This is the exception to \"no leftovers\": clean_linux removes nothing of /opt and other "
                  "hand installs.")
        print("    Program: %s  %s" % (short(a.location), human(a.app_size) if a.app_size else ""))
    elif not a.blocked and a.tool:
        print("  Uninstall step: delete %s permanently" % short(a.ident))
        if os.path.islink(a.ident):
            print(c("    It is a link; what it points to (%s) is not followed." % short(os.path.realpath(a.ident)),
                    DIM))
    elif not a.blocked:
        print("  Uninstall step (%s):" % (human(a.app_size) if a.app_size else "size unknown"))
        print("      $ %s%s" % ("sudo " if a.source == "apt" else "", shlex.join(app_package_cmd(a))))
        if a.source == "apt":
            print("    Packages: %s." % ", ".join(sorted(a.packages)))
            print("    Also purged because nothing else needs them afterwards: %s." % ", ".join(a.extras)
                  if a.extras else "    No extra dependencies are purged with it.")
            if a.deps_left:
                print(c("    %s." % a.deps_left, DIM))
            if a.stays_installed:
                print(c("    The program itself stays installed (package %s): no data is deleted."
                        % a.stays_installed, YELLOW))
        else:
            print(c("    Without --delete-data (the data below is handled here). Afterwards: permission reset "
                    "and `flatpak uninstall --unused --%s`, which lists and asks." % a.inst, DIM))
    head = "Data found (nothing is removed by clean_linux)" if manual or a.blocked else \
        "Data: [x] only known-disposable files (caches, logs, locks, empty files) and the app's own ~/.cache/<name> " \
        "folder: deleted PERMANENTLY after the uninstall · [?] anything else: you are asked backup / delete / " \
        "keep (Enter keeps) · [ ] stays"
    print("  %s:" % head)
    if not a.data:
        print("      none found")
    extra = 0
    for d in a.data:
        live = not a.blocked and not manual
        mark = "[ ]" if not (d.selected and live) else "[?]" if d.asks() else "[x]"
        notes = []
        if d.why:
            notes.append(("stays: " if d.stays else "") + d.why)
        if d.logins:
            notes.append("holds saved logins/keys")
        if d.addable and live:
            extra += 1
            notes.append("add with +%d (you are asked first)" % extra)
        if d.asks() and not d.stays:
            notes.append(_ask_reason(d))
        elif d.cache_ok and d.files:
            notes.append("cache of the app: deleted without asking")
        print("      %s %9s  %s%s" % (mark, human(d.size), short(d.path),
                                      c("   — %s" % "; ".join(notes), DIM) if notes else ""))
        if mark == "[?]":
            _show_files(d.files, 5, d.sizes)
    if not a.blocked and not manual:
        print(c("    Kept on purpose: system keyring entries, ~/.ssh, ~/.gnupg, keyrings, ~/.aws, ~/.kube, "
                "password-store, agent data, git repositories and your documents.", DIM))


def app_places(a: App) -> List[str]:
    return list(dict.fromkeys([a.location] + a.desktop + [d.path for d in a.data]))


def _app_gone(a: App) -> bool:
    """The uninstall is verified, not assumed from the exit code."""
    if a.source == "apt":
        rc, o, _ = run(["dpkg-query", "-W", "-f=${db:Status-Abbrev}", a.ident], 30)
        return rc == 1 or (rc == 0 and o[1:2] in ("n", "c"))
    now = flatpak_list_apps()
    return now is not None and a.inst not in now.get(a.ident, {}).get("inst", set())


def _ask_user_files(a: App, d: DataItem) -> str:
    """'backup', 'delete' or 'keep'. The default is keep: Enter, or anything but b / d, keeps the folder."""
    print()
    print(c("  %s may hold things that are yours (%s)." % (short(d.path), _ask_reason(d)), YELLOW, BOLD))
    print("    Folder size: %s. Largest files that are not known to be disposable:" % human(du(d.path)))
    _show_files(d.files, 5, d.sizes)
    if not d.files:
        print("             (none found: %s)" % (_ask_reason(d) or "nothing"))
    print("    b = backup: copy the whole folder to ~/app-backups/ (checked afterwards), then delete the folder "
          "permanently\n"
          "    d = delete: delete the folder permanently, with no copy\n"
          "    Enter = keep the folder (default)")
    answer = prompt("  backup, delete or keep? [b/d/Enter=keep]: ").lower()
    return answer if answer in ("backup", "delete") else {"b": "backup", "d": "delete"}.get(answer, "keep")


def _free_for_backup() -> int:
    try:
        st = os.statvfs(HOME)
        return st.f_bavail * st.f_frsize
    except OSError:
        return 0


def _backup_entries(path: str, keys: Set[str]) -> Tuple[List[Tuple[str, int, int]], List[str]]:
    """What a backup of `path` holds: ([(file or link, size, mtime_ns)], [folders]). In a folder on the disposable
    list only the files app_scan lists (`keys`: everything that is not cache content) are kept; links are never
    followed; sockets and pipes hold nothing. Raises OSError when anything cannot be read."""
    files: List[Tuple[str, int, int]] = []
    dirs: List[str] = []
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode):
        if stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
            files.append((path, st.st_size, st.st_mtime_ns))
        return files, dirs
    stack = [path]
    while stack:
        d = stack.pop()
        dirs.append(d)
        with os.scandir(d) as it:
            for e in it:
                s = e.stat(follow_symlinks=False)
                if stat.S_ISDIR(s.st_mode):
                    if disposable_dir(e.name):
                        for k in sorted(keys):
                            if under(k, e.path):
                                ks = os.lstat(k)
                                if stat.S_ISREG(ks.st_mode) or stat.S_ISLNK(ks.st_mode):
                                    files.append((k, ks.st_size, ks.st_mtime_ns))
                    else:
                        stack.append(e.path)
                elif stat.S_ISREG(s.st_mode) or stat.S_ISLNK(s.st_mode):
                    files.append((e.path, s.st_size, s.st_mtime_ns))
    return files, dirs


def _backup_dest(root: str, src: str) -> str:
    return os.path.join(root, os.path.relpath(src, HOME) if under(src, HOME) else "system" + src)


def _backup(a: App, *items: DataItem) -> str:
    """Copy the whole folders (not the disposable-list folders) to ~/app-backups/<app>/<time>/, links as links, and
    verify the file count and total size. '' when anything at all could not be saved: then nothing is deleted."""
    safe = re.sub(r"[^A-Za-z0-9._-]+", "_", a.name).strip("._") or "app"
    top = os.path.join(HOME, "app-backups")
    root, made = "", False
    try:
        plan: List[Tuple[str, int, int]] = []
        dirs: List[str] = []
        for d in items:
            fl, dl = _backup_entries(d.path, set(app_scan(d.path).files))
            plan += fl
            dirs += dl
    except OSError as e:
        print(c("  Backup failed (%s); the folder is kept." % e, RED))
        LOG.write("FAIL", "backup of %s: %s" % (", ".join(d.path for d in items), e))
        return ""
    size, free = sum(f[1] for f in plan), _free_for_backup()
    if size + APP_BACKUP_MARGIN > free:
        print(c("  Backup failed (%s needed, %s free); the folder is kept." % (human(size + APP_BACKUP_MARGIN),
                                                                             human(free)), RED))
        LOG.write("FAIL", "backup of %s: not enough free space" % ", ".join(d.path for d in items))
        return ""
    try:
        for p in (top, os.path.join(top, safe)):
            if os.path.islink(p):
                raise OSError("%s is a link" % short(p))
            os.makedirs(p, mode=0o700, exist_ok=True)
        stamp = time.strftime("%Y%m%d-%H%M%S")
        for i in range(1000):
            root = os.path.join(top, safe, stamp if not i else "%s.%d" % (stamp, i))
            if not os.path.lexists(root):
                break
        os.mkdir(root, 0o700)
        made = True
        for dr in dirs:
            os.makedirs(_backup_dest(root, dr), mode=0o700, exist_ok=True)
        for src, _, _ in plan:
            dest = _backup_dest(root, src)
            os.makedirs(os.path.dirname(dest), mode=0o700, exist_ok=True)
            if os.path.islink(src):
                os.symlink(os.readlink(src), dest)
                continue
            shutil.copy2(src, dest, follow_symlinks=False)
            if not filecmp.cmp(src, dest, shallow=False):
                raise OSError("the copy of %s differs" % short(src))
        # the copy must hold exactly what was planned, and the source must not have changed meanwhile:
        # the same files (paths), with the same size and modification time, in the plan, now and in the copy
        again: List[Tuple[str, int, int]] = []
        for d in items:
            again += _backup_entries(d.path, set(app_scan(d.path).files))[0]
        if sorted(plan) != sorted(again):
            raise OSError("the source changed during the backup (%d files / %d bytes at first, %d / %d now)" % (
                len(plan), size, len(again), sum(f[1] for f in again)))

        def fail(e):
            raise e

        got = []
        for dirpath, dirnames, filenames in os.walk(root, onerror=fail):
            for n in filenames + [x for x in dirnames if os.path.islink(os.path.join(dirpath, x))]:
                got.append((os.path.join(dirpath, n), os.lstat(os.path.join(dirpath, n)).st_size))
        want = sorted((_backup_dest(root, f[0]), f[1]) for f in plan)
        if sorted(got) != want:
            raise OSError("the copy holds %d files / %d bytes, the plan %d / %d" % (
                len(got), sum(g[1] for g in got), len(plan), size))
    except (OSError, shutil.Error, KeyboardInterrupt) as e:
        if made:
            remove_path(root)                          # no half copy left behind: only the folder made just now
        print(c("  Backup failed (%s); the folder is kept." % e, RED))
        LOG.write("FAIL", "backup of %s: %s" % (", ".join(d.path for d in items), e))
        return ""
    print(c("  Backed up %d file(s), %s, to %s" % (len(plan), human(size), short(root)), GREEN))
    LOG.write("BACKUP", "%s -> %s" % (", ".join(d.path for d in items), root))
    return root


def _choose(a: App, d: DataItem, ctx: Optional[Ctx] = None) -> bool:
    """Ask about a folder that may hold your files; True = it may now be deleted."""
    answer = _ask_user_files(a, d)
    kept = getattr(ctx, "app_kept", None)
    if answer == "delete" or (answer == "backup" and _backup(a, d)):
        return True
    if kept is not None:
        kept[d.path] = "kept at your request" if answer == "keep" else "kept: the backup failed"
    print(c("  Kept: %s" % short(d.path), CYAN))
    LOG.write("SKIP", "%s (kept: may hold your files)" % d.path)
    return False


def _rescan_item(a: App, d: DataItem):
    scan = app_scan(d.path)
    d.files, d.sizes, d.logins, d.problem = scan.files, scan.sizes, scan.logins, scan.problem
    d.keys = scan.keys
    d.cache_ok = d.cache_exact and not d.manual and cache_exempt(d.path, scan)   # +N and rescan picks always ask


def _mounts_within(path: str) -> bool:
    """A mounted filesystem is the path itself or inside it (the mounts are read again now)."""
    q = [_n(path), _n(os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path)))]
    mounts = set(MOUNT_POINTS) | {_n(m) for m, _ in read_mounts()}
    return any(m == x or under(m, x) for m in mounts for x in q)


def _scripts_mention(path: str, skip: Set[str]) -> str:
    """The installed package whose maintainer scripts or conffiles name this path ('' = none)."""
    pat = re.compile(re.escape(path) + r"(?![A-Za-z0-9_.-])")
    for n in listdir(DPKG_INFO):
        if not n.endswith((".postinst", ".preinst", ".prerm", ".postrm", ".conffiles", ".config", ".templates")):
            continue
        pkg = n.rsplit(".", 1)[0].split(":")[0]
        if pkg in skip:
            continue
        try:
            with open(os.path.join(DPKG_INFO, n), "r", errors="replace") as fh:
                if pat.search(fh.read(2000000)):
                    return pkg
        except OSError:
            return "unreadable scripts of " + pkg                  # cannot be told: refuse
    return ""


def _system_leftover_reason(a: App, path: str) -> str:
    """Why a root-owned leftover may not be removed ('' = it may): exactly named, owned by no package."""
    name, parent = os.path.basename(path), os.path.dirname(path)
    override = parent == APP_FLATPAK_OVERRIDES and a.source == "flatpak" and name == a.ident
    if not override and not (a.source == "apt" and parent in APP_SYSTEM_ROOTS and name in (a.siblings or {a.ident})):
        return "not a leftover of this app"
    low = name.lower()
    if not override and (low in APP_GENERIC_IDS or low in APP_SHARED_DATA or low in APP_CONTAINER_NAMES
                         or is_system(low) or low in APP_KEEP_PACKAGES or low.startswith(APP_KEEP_PREFIXES)):
        return "a system, shared or container name"
    if os.path.islink(path):
        return "a link to somewhere else"
    if _mounts_within(path):
        return "contains a mounted filesystem"
    if not override:
        rc, _, _ = run(["dpkg-query", "-S", path], 60)
        if rc != 1:
            return "a package still owns it (or that cannot be told)"
        rc, _, _ = run(["dpkg-query", "-S", path + "/*"], 60)
        if rc != 1:
            return "a package owns files in it (or that cannot be told)"
        who = _scripts_mention(path, a.packages)
        if who:
            return "the install scripts of %s mention it" % who
    return ""


def _remove_data(ctx: Ctx, a: App, items: List[DataItem], dry_run: bool):
    """Permanently delete the chosen data. Folders that may hold your files, and every folder you added by hand,
    are asked about first; the menu entries and services that go are copied to ~/app-backups/ before."""
    clear_git_caches()
    du_clear()
    paths, units, system, held = [], [], [], 0
    loose: List[DataItem] = []
    ctx.app_ok = {}
    ctx.app_cache = set()          # exact-match ~/.cache/<name> folders that cache_exempt() cleared just now
    if not hasattr(ctx, "app_kept"):
        ctx.app_kept = {}
    for d in items:
        if not os.path.lexists(d.path):
            continue
        if d.kind == "system":
            if dry_run:
                system.append(d.path)
                continue
            why = _system_leftover_reason(a, d.path)
        else:
            why = app_data_verdict(ctx, d.path)
        if why:
            print(c("  Kept %s: %s" % (short(d.path), why), CYAN))
            continue
        if d.kind in ("data", "system") or d.manual:
            _rescan_item(a, d)
            if d.kind == "system" and not d.problem and contains_repo(d.path):
                print(c("  Kept %s: contains a git repository" % short(d.path), CYAN))
                continue
            if d.asks():
                if dry_run:
                    print(c("  Would ask (backup / delete / keep) about %s: %s" % (short(d.path), _ask_reason(d)),
                            YELLOW))
                    _show_files(d.files, 5, d.sizes)
                    held += 1
                    continue
                if not _choose(a, d, ctx):
                    held += 1
                    continue
            ctx.app_ok[d.path] = frozenset(d.files)
            if d.cache_ok:
                ctx.app_cache.add(d.path)
        else:
            ctx.app_ok[d.path] = frozenset(app_scan(d.path).files)     # menu entries and icons: only themselves
            if d.kind in ("launcher", "unit"):
                loose.append(d)
        {"unit": units, "system": system}.get(d.kind, paths).append(d.path)
    if loose and not dry_run:
        # you may have written these: a copy first, and nothing is removed that could not be copied
        if not _backup(a, *loose):
            gone = {d.path for d in loose}
            units, paths = [p for p in units if p not in gone], [p for p in paths if p not in gone]
            held += len(loose)
            ctx.app_kept.update({d.path: "kept: the backup failed" for d in loose})
    elif loose:
        print(c("  Would copy %d menu entr(ies), icon(s) and service file(s) to ~/app-backups/ before removing them."
                % len(loose), DIM))
    if units:
        execute(ctx, [mk("apps", "%s: background services" % a.name, REV, "they start the removed app",
                         paths=units, action=ACT_UNIT)], dry_run)
    if paths:
        execute(ctx, [mk("apps", "%s: settings, data and cache" % a.name, REV, "data of the removed app",
                         paths=paths, action=ACT_APPDEL)], dry_run)
    if system and dry_run:
        print(c("  After the purge, with sudo and only if no package owns them: %s" % ", ".join(system), DIM))
    elif system:
        execute(ctx, [mk("apps", "%s: system leftovers" % a.name, REV, "owned by no package", size=sum(
            du(p) for p in system), action=ACT_CMD, sudo=True, elevate="sudo", location=system[0],
            cmds=[["rm", "-rf", "--one-file-system", "--", p] for p in system])], dry_run)
    if not (paths or units or system):
        print(c("  No other data to delete." if held else "  No data to delete.", DIM))


def _flatpak_after(ctx: Ctx, a: App, dry_run: bool):
    """Reset the app's portal permissions and offer flatpak's own removal of unused runtimes."""
    todo = []
    rc, o, _ = run(["flatpak", "--help"], 30)
    ctx.flatpak = flatpak_list_apps()
    if rc == 0 and "permission-reset" in o and (dry_run or a.ident not in (ctx.flatpak or {})):
        todo.append(mk("apps", "%s: reset permissions" % a.name, REV, "the app is gone", size=0, action=ACT_CMD,
                       cmds=[["flatpak", "permission-reset", a.ident]], location=a.location))
    installed = dict(ctx.flatpak or {})
    if dry_run:                                    # as it will be once this app is gone
        installed.pop(a.ident, None)
    ctx.flatpak, kept = installed, ctx.flatpak
    unused = _unused_runtimes(ctx)
    ctx.flatpak = kept
    rc, o, _ = run(["flatpak", "list", "--runtime", "--columns=ref,installation"], 60)
    loaded = _nvidia_loaded().replace(".", "-")
    nvidia = [l.split("\t")[0] for l in o.splitlines()
              if "nvidia" in l.lower() and l.rstrip().endswith(a.inst) and
              not (loaded and l.split("\t")[0].split("/")[0].endswith(loaded))]
    if unused is None or rc != 0:
        print(c("  Unused runtimes could not be checked; `flatpak uninstall --unused` was not run.", YELLOW))
    elif not any(i == a.inst for _, i in unused):
        print(c("  No Flatpak runtime becomes unused.", DIM))
    elif nvidia:
        print(c("  Runtimes that look unused now: %s." % ", ".join(sorted(r for r, i in unused if i == a.inst)),
                YELLOW))
        print(c("  `flatpak uninstall --unused` was not run: it could also remove an NVIDIA extension (%s). "
                "Run it yourself and read its list first." % trunc(", ".join(nvidia), 80), YELLOW))
    else:
        todo.append(mk("apps", "Unused Flatpak runtimes (flatpak lists them and asks)", REV, "nothing needs them",
                       size=0, est=True, action=ACT_CMD, cmds=[["flatpak", "uninstall", "--unused", "--" + a.inst]],
                       interactive=True, sudo=a.inst == "system", elevate="polkit" if a.inst == "system" else "",
                       location="flatpak"))
    if todo:
        execute(ctx, todo, dry_run)


def _unit_links(names: Set[str]) -> List[str]:
    """Links named like a removed unit in the *.wants / *.requires folders of the user's systemd units."""
    out = []
    for base in (os.path.join(XDG_CONFIG, "systemd", "user"), os.path.join(XDG_DATA, "systemd", "user")):
        for sub in sorted(listdir(base)):
            if sub.endswith((".wants", ".requires")) and not os.path.islink(os.path.join(base, sub)):
                out += [os.path.join(base, sub, n) for n in sorted(names) if os.path.lexists(os.path.join(base, sub, n))]
    return out


def _survivors(a: App) -> List[str]:
    """Settings the app left outside its folders and that are not removed here: dconf keys, default-app entries."""
    out = []
    names = {a.ident.lower()} | {x.lower().split(".")[-1] for x in a.stems if BID_RE.match(x.lower())}
    if a.source == "apt":
        names |= {a.ident.lower()[len("gnome-"):]} if a.ident.lower().startswith("gnome-") else set()
    names = {x for x in names if len(x) >= 4 and x not in APP_GENERIC_IDS and not is_system(x)}
    for n in sorted(names) if a.source == "apt" else []:
        for path in ("/org/gnome/%s/" % n, "/org/%s/" % n):
            if re.match(r"^[a-z0-9_-]+$", n):
                rc, o, _ = run(["dconf", "list", path], 30)
                if rc == 0 and o.strip():
                    out.append("dconf settings under %s (reset with `dconf reset -f %s`; not done here)"
                               % (path, path))
    desk = {os.path.basename(p) for p in a.desktop} | ({a.ident + ".desktop"} if a.source == "flatpak" else set())
    for f in (os.path.join(XDG_CONFIG, "mimeapps.list"), os.path.join(XDG_DATA, "applications", "mimeapps.list")):
        try:
            with open(f, "r", errors="replace") as fh:
                n = sum(1 for l in fh if "=" in l and any(x in l.split("=", 1)[1].split(";") for x in desk))
        except OSError:
            continue
        if n:
            out.append("%d default-app entr%s in %s name it (edit the file or use Settings > Default Apps; not "
                       "done here)" % (n, "y" if n == 1 else "ies", short(f)))
    return out


def _traces(ctx: Ctx, a: App):
    """Look in every place again, say what is still there and why, and offer to remove it."""
    clear_git_caches()
    du_clear()
    rows = (_dpkg_info_rows() or {}) if a.source == "apt" else {}
    kept = getattr(ctx, "app_kept", {})
    left = [d for d in _app_data(ctx, a, a.claims, rows) if os.path.lexists(d.path)]
    links = _unit_links({os.path.basename(d.path) for d in a.data if d.kind == "unit"})
    survivors = _survivors(a)
    print()
    if not (left or links or survivors):
        print(c("  Rescan: no traces of %s found." % a.name, GREEN))
        return
    print(c("  Rescan: still on this computer:", BOLD))
    offer = []
    for d in left:
        if d.path in kept:
            why, d.addable = kept[d.path], False             # you said keep: not offered again
        elif d.kind == "system":
            why = _system_leftover_reason(a, d.path) or "not removed"
            d.addable = why == "not removed"
        else:
            why = d.why or ("kept: may hold your files" if d.asks() else "could not be removed, or kept")
            d.addable = not d.stays and (d.addable or d.selected)
        if d.addable:
            offer.append(d)
        print("      %s %s  — %s" % ("%3d" % len(offer) if d.addable else "   ", short(d.path), why))
    for l in links:
        print("          %s  — link to a removed service (remove it, then `systemctl --user daemon-reload`)"
              % short(l))
    for line in survivors:
        print("          %s" % line)
    if offer:
        picked = parse_selection(prompt("  Remove any of these PERMANENTLY? Numbers (Enter = none): "), len(offer))
        if picked:
            chosen = [offer[i - 1] for i in picked]
            for d in chosen:
                d.manual = True                                # what you pick now is always asked about
            _remove_data(ctx, a, chosen, False)


def uninstall_app(ctx: Ctx, opts, n: int, listed: App, dry_run: bool) -> bool:
    """Uninstall one app after showing its plan and having its name typed. True when something was changed."""
    if not dry_run and (opts.yes or not (sys.stdin.isatty() and sys.stdout.isatty())):
        print(c("  Uninstalling needs you at the terminal, and is never done with -y.", RED))
        return False
    ctx.refresh_running()
    ctx.flatpak = flatpak_list_apps()
    ctx.app_kept = {}
    du_clear()
    clear_git_caches()
    found = apps_inventory(ctx, only=listed.key)
    if not found:
        print(c("  %s is no longer installed." % listed.name, YELLOW))
        return False
    a = found[0]
    app_plan(n, a)
    if a.blocked or (a.source == "manual" and not a.tool):
        return False
    pkg = None
    if not a.tool:
        pkg = mk("apps", "Uninstall %s" % a.name, REV, "chosen by hand", size=a.app_size, est=True,
                 action=ACT_CMD, cmds=[app_package_cmd(a)], sudo=a.source == "apt" or a.inst == "system",
                 interactive=True, elevate="sudo" if a.source == "apt" else "polkit" if a.inst == "system" else "",
                 location=a.location)
    if not dry_run:
        addable = [d for d in a.data if d.addable]
        if addable:
            picked = parse_selection(prompt("\n  Also delete any of the + items PERMANENTLY? You are asked about each "
                                            "once more. Numbers (Enter = none): "), len(addable))
            for i in picked or []:
                addable[i - 1].selected = addable[i - 1].manual = True
                print("    added: %s" % short(addable[i - 1].path))
        print(c("\n  This removes %s and deletes its [x] data permanently. It cannot be undone." % a.name, RED))
        typed = prompt("  To uninstall, type the app's name exactly (%s): " % a.name)
        if typed != a.name:
            print(c("  Name not typed; nothing was changed.", YELLOW))
            return False
        ctx.refresh_running()
        if _app_running(ctx, a, _app_env(ctx)):
            print(c("  %s is running now; nothing was changed." % a.name, YELLOW))
            return False
        if a.source == "apt":
            if pkg_busy(ctx.proc) or apt_lock_held():
                print(c("  Another package manager is working; try again later.", YELLOW))
                return False
            got, installs = _apt_sim(["purge"] + sorted(a.packages))
            if got != a.packages or installs:
                print(c("  apt would now do something else than the plan says; nothing was changed.", YELLOW))
                return False
    if a.tool:
        item = DataItem(a.ident)
        try:
            with open(a.ident, "rb") as fh:
                script = not os.path.islink(a.ident) and fh.read(2) == b"#!"
        except OSError:
            script = False
        if script:
            item.files, item.work = [a.ident], "a script, which you may have written"
        why = "" if os.path.islink(a.ident) else app_data_verdict(ctx, a.ident)
        if why:
            print(c("  %s stays (%s); nothing was changed." % (short(a.ident), why), YELLOW))
            return False
        if script and not dry_run and not _choose(a, item, ctx):
            return False
        ctx.app_ok = {a.ident: frozenset([a.ident])}      # the file you named is the one that goes
        pkg = mk("apps", "Uninstall %s" % a.name, REV, "chosen by hand", paths=[a.ident], action=ACT_APPDEL)
    execute(ctx, [pkg], dry_run, print_sudo=opts.print_sudo)
    if not dry_run:
        gone = not os.path.lexists(a.ident) if a.tool else pkg.status == "done" and _app_gone(a)
        if not gone:
            print(c("  %s is not confirmed uninstalled, so its data was left alone." % a.name, YELLOW))
            LOG.write("SKIP", "data of %s (uninstall not confirmed)" % a.name)
            return pkg.status in ("done", "partial", "failed")
    elif pkg.status != "dry":
        return False
    _remove_data(ctx, a, [d for d in a.data if d.selected], dry_run)
    if a.source == "flatpak":
        _flatpak_after(ctx, a, dry_run)
    if not dry_run:
        _traces(ctx, a)
    return not dry_run


def apps_view(ctx: Ctx, opts, state: Dict[str, bool]) -> bool:
    """The "Installed Applications" screen. True when something was removed (the caller scans again)."""
    changed, apps, text = False, None, ""
    while True:
        if apps is None:
            ctx.refresh_running()
            ctx.flatpak = flatpak_list_apps()
            du_clear()
            apps = apps_inventory(ctx, progress=True)
        print_apps(ctx, apps, text)
        print("  %s review   %s open location   %s uninstall   %s filter (/ clears)   %s back%s" % (
            c("v N", BOLD), c("o N", BOLD), c("r N", BOLD, RED), c("/text", BOLD), c("b", BOLD),
            c("   DRY-RUN ON", YELLOW) if state["dry"] else ""))
        ch = prompt("\n  apps > ")
        if ch.lower() in ("b", "back", "q"):
            return changed
        if ch.startswith("/"):
            text = ch[1:].strip()
            continue
        m = re.match(r"^([vor])\s*(\d+)$", ch.lower())
        if not m or not 1 <= int(m.group(2)) <= len(apps):
            if ch:
                print(c("  Use v N, o N or r N with a number from the list, /text, or b.", RED))
            continue
        n = int(m.group(2))
        a = apps[n - 1]
        if m.group(1) == "v":
            app_plan(n, a)
        elif m.group(1) == "o":
            print()
            for p in app_places(a):
                print("      %s" % short(p))
            target = next((p for p in app_places(a) if os.path.lexists(p)), "")
            if target:
                print(show_in_files(target))
        else:
            if uninstall_app(ctx, opts, n, a, state["dry"]):
                changed, apps = True, None
        prompt("\n  Press Enter to continue… ")


# =============================================================================
# Interactive UI
# =============================================================================

def ask(prompt: str, default: bool = False) -> bool:
    try:
        a = input(prompt).strip().lower()
    except (EOFError, KeyboardInterrupt):
        print()
        return False
    if not a:
        return default
    return a in ("y", "yes")


def prompt(text: str) -> str:
    try:
        return input(text).strip()
    except EOFError:
        return "q"
    except KeyboardInterrupt:
        print()
        return ""


def parse_selection(s: str, n: int) -> Optional[List[int]]:
    out: List[int] = []
    for part in re.split(r"[,\s]+", s.strip()):
        if not part:
            continue
        m = re.match(r"^(\d+)-(\d+)$", part)
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if a > b:
                a, b = b, a
            out.extend(range(a, b + 1))
        elif part.isdigit():
            out.append(int(part))
        else:
            return None
    if not out or any(i < 1 or i > n for i in out):
        return None
    seen = set()
    return [i for i in out if not (i in seen or seen.add(i))]


def _sizes(fs: List[Finding]) -> int:
    seen: Set[str] = set()
    total = 0
    for f in fs:
        if f.paths and f.action not in (ACT_CMD, ACT_NONE):
            for p in sorted(f.paths):
                if p not in seen and not any(under(p, q) for q in seen):
                    seen.add(p)
                    total += (du_freeable if f.freeable else du)(p)
        else:
            total += f.size
    return total


unique_size = _sizes

def tag(f: Finding) -> str:
    if f.status == "done":
        return c("✓ CLEANED     ", GREEN, DIM)
    if f.status == "partial":
        return c("◐ PARTLY DONE ", YELLOW)
    if f.status == "dry":
        return c("~ DRY-RUN     ", CYAN)
    if f.status in ("failed", "skipped"):
        return c("✗ %-12s" % f.status.upper(), RED)
    t, col = REC_STYLE[f.rec]
    return c(t, col, BOLD)


def print_finding(i: int, f: Finding, verbose: bool = False):
    w = term_width()
    size = human(f.size) if (f.size or f.action not in (ACT_CMD, ACT_NONE)) else "—"
    if f.est and f.size:
        size = "≈" + size
    title = trunc(f.title, w - 34)
    print("  %s %s  %s%s" % (c("%3d." % i, BOLD), tag(f), title,
                             " " * max(1, w - 34 - len(title)) + c(size.rjust(9), BOLD)))
    loc = f.where()
    extra = "  (%d items)" % len(f.paths) if len(f.paths) > 1 else ""
    if f.apparent > f.size * 1.2:
        extra += "  (%s apparent)" % human(f.apparent)
    if loc:
        print(c("        %s%s" % (trunc(short(loc), w - 20), extra), DIM))
    print("        " + c("Why: ", BOLD) + (f.reason if verbose else trunc(f.reason, (w - 14) * 2)))
    if f.impact:
        print("        " + c("After: ", BOLD) + c(f.impact if verbose else trunc(f.impact, (w - 16) * 2), DIM))
    flags = []
    if f.action == ACT_TRASH:
        flags.append("goes to Trash")
    if f.sudo:
        flags.append("needs admin authorisation (polkit)" if f.elevate == "polkit"
                     else "needs admin password (sudo)")
    if f.running:
        flags.append(c("⚠ %s is running — quit it first" % f.running, YELLOW))
    if f.note:
        flags.append(c(f.note, YELLOW))
    if flags:
        print("        " + c(" · ", DIM).join(flags))
    if verbose:
        for p in f.paths[:60]:
            print(c("          - %s  %s" % (short(p), human(du(p))), DIM))
        if len(f.paths) > 60:
            print(c("          … and %d more" % (len(f.paths) - 60), DIM))
        for cmd in f.cmds:
            print(c("          $ %s%s" % ("sudo " if f.elevate == "sudo" else "", shlex.join(cmd)), DIM))


def _pretty_os() -> str:
    try:
        with open("/etc/os-release", "r", encoding="utf-8", errors="replace") as fh:
            for line in fh:
                if line.startswith("PRETTY_NAME="):
                    return line.split("=", 1)[1].strip().strip('"')
    except OSError:
        pass
    return "Linux"


def header(ctx: Ctx, dry_run: bool):
    w = term_width()
    free, total = disk_free()
    used_pct = (100.0 * (total - free) / total) if total else 0
    print()
    print(c("═" * w, CYAN))
    left = "  clean_linux %s — Linux cleaner for %s" % (VERSION, _pretty_os())
    right = ("DRY-RUN ON" if dry_run else "") + "  "
    print(c(left, BOLD) + " " * max(1, w - len(left) - len(right)) + c(right, YELLOW, BOLD))
    print(c("═" * w, CYAN))
    print("  Disk /: %s free of %s (%.0f%% used)" % (c(human(free), GREEN, BOLD), human(total), used_pct))
    print(c("  Running apps are protected · personal files go to the Trash · system items need your sudo "
            "password at the terminal · every action is logged", DIM))
    if ctx.unreadable:
        print(c("  ! %d folder(s) could not be read and were skipped." % ctx.unreadable, YELLOW))
    for wmsg in ctx.warnings:
        print(c("  ! " + wmsg, YELLOW))


def dashboard(ctx: Ctx, res: Dict[str, List[Finding]], dry_run: bool):
    header(ctx, dry_run)
    w = term_width()
    print()
    print(c("   #  %-40s %12s %12s %7s" % ("Area", "Recommended", "Review", "Items"), BOLD))
    tot_r: List[Finding] = []
    tot_v: List[Finding] = []
    n_all = 0
    for i, (key, title, _) in enumerate(AREAS, 1):
        fs = [f for f in res.get(key, []) if f.status != "done"]
        if key == "docker" and not fs:
            continue                     # no Colima files at all: nothing to show
        r = [f for f in fs if f.rec == REC]
        v = [f for f in fs if f.rec == REV]
        tot_r += r
        tot_v += v
        n_all += len(fs)
        rs = unique_size(r)
        vs = unique_size(v)
        rtxt = human(rs) if r else "—"
        vtxt = human(vs) if v else "—"
        if key == "docker":
            # Colima's disks are information only (never counted in the totals); show their size so the row isn't blank
            disk = sum(f.size for f in fs if f.title.startswith("Colima") and "disk" in f.title)
            if disk:
                vtxt = human(disk) + "*"
        line = "  %2d  %-40s %12s %12s %7s" % (i, trunc(title, 40), rtxt, vtxt, len(fs) or "·")
        print(c(line, DIM) if not fs else line)
    print(c("  " + "─" * (w - 4), DIM))
    print(c("      %-40s %12s %12s %7d" % ("TOTAL", human(unique_size(tot_r)), human(unique_size(tot_v)), n_all), BOLD))
    if any(k == "docker" and res.get(k) for k in res):
        print(c("      * Colima disk size: information only, not part of the totals (open area 14, then c, to remove "
                "images, containers, volumes or pods)", DIM))
    print()
    print("  %s open an area   %s smart-clean all RECOMMENDED   %s full report   %s export JSON" % (
        c("[1-%d]" % len(AREAS), BOLD), c("S", BOLD, GREEN), c("F", BOLD), c("E", BOLD)))
    print("  %s Installed Applications — list every app, review it, uninstall one" % c("A", BOLD, CYAN))
    print("  %s toggle dry-run   %s ignore list   %s re-scan   %s quit" % (
        c("D", BOLD), c("W", BOLD), c("R", BOLD), c("Q", BOLD)))


SECTION_HEAD = {
    REC: ("RECOMMENDED", "r cleans these", GREEN),
    REV: ("REVIEW", "v N = review what is inside   o N = find where it is", YELLOW),
    KEEP: ("KEEP", "kept unless you pick them by number", CYAN),
}


def finding_places(f: Finding, location: bool = True) -> List[str]:
    """Absolute paths on disk that belong to an item."""
    out: List[str] = []
    for p in f.paths + ([f.location] if location else []):
        if p and os.path.isabs(p) and os.path.lexists(p) and p not in out:
            out.append(p)
    return out


def review_finding(n: int, f: Finding, limit: int = 15):
    """Show what is inside an item: the biggest entries with their dates, and why it needs a review."""
    print()
    print(c("  Review of item %d: %s" % (n, f.title), BOLD))
    print("  Why: %s" % f.reason)
    if f.impact:
        print("  After cleaning: %s" % f.impact)
    for cmd in f.cmds:
        print(c("  Command: %s%s" % ("sudo " if f.elevate == "sudo" else "", shlex.join(cmd)), DIM))
    # A command's location (e.g. /usr/src) is not what it removes, so only real item paths are listed.
    places = finding_places(f, location=f.action != ACT_CMD)
    entries: List[str] = []
    for p in places:
        if isdir(p) and not os.path.islink(p) and len(places) == 1:
            entries += [os.path.join(p, x) for x in listdir(p)]
        else:
            entries.append(p)
    if not entries:
        print(c("  No files to list: %s" % ("the command above names what is removed; o N shows where."
                                           if f.cmds else "nothing on disk for this item."), DIM))
        return
    sized = sorted(((du(p), p) for p in entries), reverse=True)
    print("  Biggest entries (size, last changed, name):")
    for size, p in sized[:limit]:
        name = os.path.basename(p) if len(places) == 1 and p != places[0] else p
        print("    %10s  %s  %s%s" % (human(size), time.strftime("%Y-%m-%d", time.localtime(mtime(p))), name,
                                      "/" if isdir(p) and not os.path.islink(p) else ""))
    if len(sized) > limit:
        print("    ... and %d more" % (len(sized) - limit))


def area_view(ctx: Ctx, res: Dict[str, List[Finding]], key: str, state: Dict[str, bool]):
    notice = ""  # last action's feedback, shown just above the prompt so the redraw can't hide it

    def clean(sel):
        execute(ctx, sel, state["dry"], assume_yes=ctx.opts.yes, force_running=ctx.opts.force_running,
                print_sudo=ctx.opts.print_sudo)
        prompt("\n  Press Enter to continue… ")

    while True:
        fs = res.get(key, [])
        idx = [k for k, _, _ in AREAS].index(key) + 1
        print()
        print(c("── %d. %s ── %s" % (idx, AREA_TITLE[key], AREA_DESC[key]), BOLD, CYAN))
        if not fs:
            if key == "docker":
                print(c("  Colima is not running, so there is nothing to show. Start Colima yourself and re-scan "
                        "(R in the main menu); clean_linux never starts it.", YELLOW))
            else:
                print(c("  Nothing found here — this area is clean. ✔", GREEN))
            prompt("\n  Press Enter to go back… ")
            return
        fs.sort(key=lambda x: REC_ORDER[x.rec])     # numbering follows the sections shown
        section = None
        for i, f in enumerate(fs, 1):
            if f.rec != section:
                section = f.rec
                head, hint, color = SECTION_HEAD[section]
                print()
                print("  %s  %s" % (c(head, BOLD, color), c("(%s)" % hint, DIM)))
            print_finding(i, f)
        rec = [f for f in fs if f.rec == REC and f.status != "done"]
        print()
        print("  %s clean RECOMMENDED (%s)   %s clean RECOMMENDED + REVIEW   %s clean selected" % (
            c("r", BOLD, GREEN), human(unique_size(rec)), c("a", BOLD), c("1,3-5", BOLD)))
        print("  %s details of item 2   %s always ignore item 2   %s back%s" % (
            c("i 2", BOLD), c("x 2", BOLD), c("b", BOLD),
            c("   (dry-run ON)", YELLOW) if state["dry"] else ""))
        if key == "docker":
            print("  %s open Colima: list its images, containers, volumes and pods; remove the ones you pick "
                  "(one confirmed batch at a time)" % c("c", BOLD, CYAN))
        if notice:
            print("\n" + notice)
            notice = ""
        ch = prompt("\n  > ").strip()
        low = ch.lower()
        if low in ("b", "back", "", "q"):
            return
        if low == "c" and key == "docker":
            if colima_drill(ctx, state):
                notice = c("  Colima changed: these sizes are from before. Press R in the main menu to re-scan.",
                           YELLOW)
            continue
        if low == "r":
            if not rec:
                n_rev = len([f for f in fs if f.rec == REV and f.status != "done"])
                notice = c("  No RECOMMENDED items here." + (
                    " REVIEW items are only cleaned when you choose them: type  a  for all, or their "
                    "numbers, e.g.  1  or  1,3-4." if n_rev else ""), YELLOW)
                continue
            if ask("  Clean %d RECOMMENDED item(s), about %s? [y/N] " % (len(rec), human(unique_size(rec)))):
                clean(rec)
            continue
        if low == "a":
            sel = [f for f in fs if f.rec in (REC, REV) and f.status != "done" and f.area != "duppkgs"]
            if not sel and key == "duppkgs":
                notice = c("  Duplicate packages are removed only when you pick them by number.", YELLOW)
                continue
            if not sel:
                notice = c("  Nothing to clean with  a  here (only KEEP / already-cleaned items). "
                           "Pick a KEEP item by its number if you really want it.", YELLOW)
                continue
            n_rev = len([f for f in sel if f.rec == REV])
            if ask("  Clean %d item(s) incl. %d REVIEW item(s), about %s? [y/N] " %
                   (len(sel), n_rev, human(unique_size(sel)))):
                clean(sel)
            continue
        m = re.match(r"^([iovx])(?:\s*(\d+|n))?$", low) or re.match(r"^(\d+)\s*([iovx])$", low)
        if m:
            cmd_, num = (m.group(1), m.group(2)) if m.group(1) in "iovx" else (m.group(2), m.group(1))
            if not num or num == "n":
                num = prompt("  Which item number? (1-%d) " % len(fs)).strip()
            if not num.isdigit():
                notice = c("  Type the item's number, e.g.  i 2  shows details of item 2.", YELLOW)
                continue
            n = int(num)
            if not 1 <= n <= len(fs):
                notice = c("  No item %d — this area has items 1-%d." % (n, len(fs)), RED)
                continue
            f = fs[n - 1]
            if cmd_ in "ov" and f.rec != REV:
                notice = c("  %s N works on REVIEW items only (item %d is %s); use  i %d  for details."
                           % (cmd_, n, SECTION_HEAD[f.rec][0], n), YELLOW)
                continue
            if cmd_ == "v":
                review_finding(n, f)
                prompt("\n  Press Enter to continue… ")
            elif cmd_ == "i":
                print()
                print_finding(n, f, verbose=True)
                prompt("\n  Press Enter to continue… ")
            elif cmd_ == "o":
                places = finding_places(f)
                target = places[0] if places else ""
                if not target:
                    notice = c("  Item %d has no file on disk to show (it is a command or was already removed)." % n,
                               YELLOW)
                    continue
                shown = ["  Item %d is at:" % n] + ["    " + p for p in places[:40]]
                if len(places) > 40:
                    shown.append("    ... and %d more" % (len(places) - 40))
                notice = "\n".join(shown + [show_in_files(target)])
            else:
                cands = ignore_candidates(f)
                if not cands:
                    notice = c("  This item has no single specific path to ignore (a broad folder such as ~/.cache "
                               "would hide far more than this item); add it manually with W.", YELLOW)
                    continue
                entries = cands
                if len(cands) > 1:
                    print()
                    for i, e in enumerate(cands[:15], 1):
                        print("   %2d  %s" % (i, short(e)))
                    if len(cands) > 15:
                        print("   ... and %d more" % (len(cands) - 15))
                    pick = prompt("  Ignore which path? (number, or 'all' for %d paths, Enter cancels) "
                                  % len(cands)).strip().lower()
                    if pick == "all" and len(cands) <= 50:
                        entries = cands
                    elif pick.isdigit() and 1 <= int(pick) <= min(15, len(cands)):
                        entries = [cands[int(pick) - 1]]
                    else:
                        notice = c("  Nothing added%s." % (" (too many paths for 'all'; use W)"
                                                          if pick == "all" else ""), YELLOW)
                        continue
                added = [e for e in entries if add_ignore(e)]
                if added:
                    ctx.ignore = load_ignore()
                    left = [q for q in f.paths if q not in added]
                    if left and f.paths:
                        f.paths = left
                        if f.action != ACT_CMD:
                            f.size = sum((du_freeable if f.freeable else du)(q) for q in left)
                    else:
                        res[key] = [x for x in fs if x is not f]
                    notice = c("  Added %s to the ignore list." % (short(added[0]) if len(added) == 1
                                                                  else "%d paths" % len(added)), GREEN)
            continue
        sel_idx = parse_selection(ch, len(fs))
        if sel_idx is None:
            notice = c("  Didn't understand that. Use r, a, numbers like 1,3-5, i N, v N, o N, x N or b.", RED)
            continue
        sel = [fs[i - 1] for i in sel_idx]
        keep = [f for f in sel if f.rec == KEEP]
        if keep:
            print(c("  ⚠ %d selected item(s) are marked KEEP:" % len(keep), YELLOW, BOLD))
            for f in keep:
                print(c("     - %s: %s" % (f.title, f.impact or f.reason), YELLOW))
            if prompt("  Type 'yes' to include them anyway: ").lower() != "yes":
                sel = [f for f in sel if f.rec != KEEP]
        if sel and ask("  Clean %d selected item(s), about %s? [y/N] " % (len(sel), human(unique_size(sel)))):
            clean(sel)


def show_in_files(target: str) -> str:
    if shutil.which("nautilus"):
        ok = _spawn_gui(["nautilus", "--select", target])
    else:
        ok = bool(shutil.which("xdg-open")) and _spawn_gui(["xdg-open", os.path.dirname(target)])
    return c("  Shown in Files: %s" % short(target), GREEN) if ok else \
        c("  No file manager could be started; the path is %s" % short(target), RED)


def full_report(res: Dict[str, List[Finding]], areas: Optional[Set[str]] = None):
    for i, (key, title, desc) in enumerate(AREAS, 1):
        if areas is not None and key not in areas:
            continue
        fs = res.get(key, [])
        print()
        print(c("── %d. %s ── %s" % (i, title, desc), BOLD, CYAN))
        if not fs:
            print(c("  ✔ Nothing found — clean.", GREEN))
            continue
        for j_, f in enumerate(fs, 1):
            print_finding(j_, f)


def export_json(res: Dict[str, List[Finding]], path: str) -> bool:
    data = {"version": VERSION, "generated": time.strftime("%Y-%m-%d %H:%M:%S"), "areas": {}}
    for key, title, _ in AREAS:
        data["areas"][key] = {"title": title, "findings": [{
            "title": f.title, "recommendation": f.rec, "reason": f.reason, "impact": f.impact,
            "size": f.size, "size_human": human(f.size), "action": f.action, "sudo": f.sudo,
            "elevate": f.elevate, "est": f.est, "apparent": f.apparent,
            "running": f.running, "location": f.location, "paths": f.paths, "commands": f.cmds,
            "status": f.status} for f in res.get(key, [])]}
    try:
        with open(path, "w", encoding="utf-8", errors="backslashreplace") as fh:
            json.dump(data, fh, indent=2, ensure_ascii=False)
        return True
    except OSError as e:
        print(c("  Could not write %s: %s" % (path, e), RED))
        return False


def ignore_menu(ctx: Ctx):
    print()
    print(c("── Ignore list ── %s" % short(IGNORE_FILE), BOLD, CYAN))
    pats = load_ignore()
    if pats:
        for i, p in enumerate(pats, 1):
            print("  %2d. %s" % (i, p))
    else:
        print(c("  (empty) — paths, globs (*.zip) or keywords listed here are never touched.", DIM))
    print("\n  1 add an entry   2 open the file in an editor   b back")
    ch = prompt("  > ").lower()
    if ch == "1":
        e = prompt("  Path, glob or keyword: ")
        if e and add_ignore(e):
            print(c("  Added.", GREEN))
    elif ch == "2":
        if not os.path.exists(IGNORE_FILE):
            add_ignore("# example: ~/Downloads/keep-me.deb")
        if not (shutil.which("xdg-open") and _spawn_gui(["xdg-open", IGNORE_FILE])):
            print("  Edit this file: %s" % IGNORE_FILE)
    ctx.ignore = load_ignore()


def interactive(opts):
    state = {"dry": bool(opts.dry_run)}
    ctx = Ctx(opts)
    res = scan_all(ctx)
    while True:
        dashboard(ctx, res, state["dry"])
        ch = prompt("\n  > ").lower()
        if ch in ("q", "quit", "exit", "0"):
            utf = "utf" in (sys.stdout.encoding or "").lower()
            print(c("\n  Bye — your Linux is cleaner.%s\n" % (" ✨" if utf else ""), GREEN))
            return
        if ch.isdigit() and 1 <= int(ch) <= len(AREAS):
            area_view(ctx, res, AREAS[int(ch) - 1][0], state)
        elif ch == "s":
            rec = [f for k in res for f in res[k] if f.rec == REC and f.status != "done"]
            if not rec:
                print(c("  No RECOMMENDED items left.", GREEN))
                continue
            print()
            print(c("  Smart Clean will process every RECOMMENDED item:", BOLD))
            for key, title, _ in AREAS:
                r = [f for f in res[key] if f.rec == REC and f.status != "done"]
                if r:
                    print("    %-40s %3d item(s)  %10s" % (title, len(r), human(unique_size(r))))
            print(c("    REVIEW and KEEP items are not touched. Running apps' items are skipped. "
                    "System items ask for your sudo password first.", DIM))
            if ask("\n  Proceed with Smart Clean (about %s)? [y/N] " % human(unique_size(rec))):
                execute(ctx, rec, state["dry"], assume_yes=opts.yes, force_running=opts.force_running,
                        print_sudo=opts.print_sudo)
                prompt("\n  Press Enter to continue… ")
        elif ch == "a":
            if apps_view(ctx, opts, state):          # something was removed: scan again
                ctx = Ctx(opts)
                res = scan_all(ctx)
        elif ch == "f":
            full_report(res)
            prompt("\n  Press Enter to continue… ")
        elif ch == "e":
            try:
                os.makedirs(LOG_DIR, mode=0o700, exist_ok=True)
            except OSError:
                pass
            path = os.path.join(LOG_DIR, "report-%s.json" % time.strftime("%Y%m%d-%H%M%S"))
            if export_json(res, path):
                print(c("  Report saved to %s" % short(path), GREEN))
        elif ch == "d":
            state["dry"] = not state["dry"]
            print(c("  Dry-run is now %s." % ("ON — nothing will be changed" if state["dry"] else "OFF"), YELLOW))
        elif ch == "w":
            ignore_menu(ctx)
        elif ch == "r":
            ctx = Ctx(opts)
            res = scan_all(ctx)
        elif ch:
            print(c("  Unknown choice.", RED))


# =============================================================================
# Entry point
# =============================================================================


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(prog="clean_linux", description="Linux disk cleaner (v%s)" % VERSION,
                                 formatter_class=argparse.RawDescriptionHelpFormatter,
                                 epilog="Areas: " + ", ".join(k for k, _, _ in AREAS))
    ap.add_argument("--scan", "--report", action="store_true", help="print the full report and exit (no changes)")
    ap.add_argument("--clean", choices=["recommended", "all"], help="clean non-interactively")
    ap.add_argument("--area", help="comma-separated list of areas to include")
    ap.add_argument("--dry-run", action="store_true", help="simulate; change nothing")
    ap.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation (skips root items)")
    ap.add_argument("--force-running", action="store_true", help="also clean items of running apps")
    ap.add_argument("--print-sudo", action="store_true",
                    help="print the commands that need you instead of running root items")
    ap.add_argument("--large-mb", type=int, default=200, help="large-file threshold in MB (default 200)")
    ap.add_argument("--dupe-mb", type=float, default=1.0, help="minimum size for duplicate detection in MB (default 1)")
    ap.add_argument("--old-days", type=int, default=90, help="age for 'old download' (default 90 days)")
    ap.add_argument("--unused-days", type=int, default=120, help="age for 'unused app' (default 120 days)")
    ap.add_argument("--keep-kernels", type=int, default=1,
                    help="fallback kernels to keep besides the running and newest one (default 1)")
    ap.add_argument("--journal-mb", type=int, default=200, help="journal size to keep in MB (default 200)")
    ap.add_argument("--json", metavar="FILE", help="write the report as JSON")
    ap.add_argument("--list-areas", action="store_true", help="list area keys and exit")
    ap.add_argument("--list-apps", action="store_true",
                    help="list installed applications and whether each can be uninstalled, then exit (no changes)")
    ap.add_argument("--no-color", action="store_true", help="disable colours")
    ap.add_argument("--version", action="version", version="clean_linux %s" % VERSION)
    return ap


def default_opts(**overrides) -> argparse.Namespace:
    opts = build_parser().parse_args([])
    for k, v in overrides.items():
        setattr(opts, k, v)
    return opts


def main(argv: Optional[List[str]] = None) -> int:
    global USE_COLOR
    opts = build_parser().parse_args(argv)
    if opts.no_color:
        USE_COLOR = False
    if opts.list_areas:
        for k, t, d in AREAS:
            print("  %-10s %-36s %s" % (k, t, d))
        return 0
    if not sys.platform.startswith("linux"):
        print("clean_linux only runs on Linux.")
        return 1
    if os.geteuid() == 0:
        print("Run clean_linux as your normal user; it asks for sudo itself for system items, and only when you "
              "are at the terminal.")
        return 2
    if opts.list_apps:          # read-only, and before anything that could clean
        ctx = Ctx(opts)
        apps = apps_inventory(ctx, progress=True)
        print_apps(ctx, apps)
        return 0
    areas: Optional[Set[str]] = None
    if opts.area:
        areas = {a.strip().lower() for a in opts.area.split(",") if a.strip()}
        bad = areas - set(AREA_TITLE)
        if bad:
            print("Unknown area(s): %s. Use --list-areas." % ", ".join(sorted(bad)))
            return 2
    interactive_mode = not (opts.scan or opts.clean or opts.json) and sys.stdin.isatty()
    if interactive_mode and areas is None:
        interactive(opts)
        return 0
    if opts.clean and not (opts.yes or opts.dry_run or sys.stdin.isatty()):
        print("Refusing to clean without confirmation in a non-interactive shell; add --yes.")
        return 2
    ctx = Ctx(opts)
    res = scan_all(ctx, areas)
    if opts.json:
        if export_json(res, opts.json):
            print("Report written to %s" % opts.json)
    allf = [f for k in res for f in res[k]]
    if opts.scan or not opts.clean:
        header(ctx, opts.dry_run)
        full_report(res, areas)
        print()
        dashboard_totals(res)
        if not opts.clean:
            if opts.print_sudo:
                print_sudo_block([f for f in allf if f.rec in (REC, REV)])
            return 0
    wanted = (REC,) if opts.clean == "recommended" else (REC, REV)
    sel = [f for f in allf if f.rec in wanted]
    if opts.clean == "all":
        left_out = [(f, clean_all_excluded(f)) for f in sel]
        left_out = [(f, why) for f, why in left_out if why]
        if left_out:
            print(c("  Not included in --clean all (pick them by number in the menu instead):", YELLOW))
            for f, why in left_out[:12]:
                print(c("     - %s: %s" % (trunc(f.title, 60), why), YELLOW))
            if len(left_out) > 12:
                print(c("     ... and %d more" % (len(left_out) - 12), YELLOW))
            skip = {id(f) for f, _ in left_out}
            sel = [f for f in sel if id(f) not in skip]
    if not sel:
        print(c("Nothing to clean. ✔", GREEN))
        return 0
    print(c("\n  %d item(s), about %s, will be cleaned%s." % (len(sel), human(unique_size(sel)),
                                                             " (DRY-RUN)" if opts.dry_run else ""), BOLD))
    if not opts.yes and not opts.dry_run:
        if not ask("  Proceed? [y/N] "):
            return 0
    execute(ctx, sel, opts.dry_run, assume_yes=opts.yes, force_running=opts.force_running,
            print_sudo=opts.print_sudo)
    return 0


def clean_all_excluded(f: Finding) -> str:
    """Why an item is never part of `--clean all` (only chosen by number): personal files or permanent steps."""
    if f.action == ACT_EMPTY_TRASH:
        return "emptying the Trash is permanent; the same run may have put things there"
    if f.area in ("large", "dupes"):
        return "large and duplicate files are your own files; choose them one by one"
    if f.area == "duppkgs":
        return "removing an app copy or installer is your choice; pick it by number"
    personal = [USER_DIRS[k] for k in ("MUSIC", "PICTURES", "VIDEOS", "DOCUMENTS")]
    models = [os.path.join(r, "models") for r in lms_roots()]
    if f.action in PATH_ACTIONS and any(under(p, d) for p in f.paths for d in personal + models):
        return "contains personal files or downloaded models"
    return ""


def dashboard_totals(res: Dict[str, List[Finding]]):
    print(c("   #  %-40s %12s %12s %7s" % ("Area", "Recommended", "Review", "Items"), BOLD))
    allf = [f for k in res for f in res[k]]
    for i, (key, title, _) in enumerate(AREAS, 1):
        r = [f for f in res.get(key, []) if f.rec == REC]
        v = [f for f in res.get(key, []) if f.rec == REV]
        n = len(res.get(key, []))
        if n:
            print("  %2d  %-40s %12s %12s %7d" % (i, title, human(unique_size(r)) if r else "—",
                                                  human(unique_size(v)) if v else "—", n))
    print()
    print(c("  RECOMMENDED: %s   ·   REVIEW: %s   ·   items: %d" % (
        human(unique_size([f for f in allf if f.rec == REC])),
        human(unique_size([f for f in allf if f.rec == REV])), len(allf)), BOLD))


configure_paths(_REAL_HOME)

if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print(c("\n  Interrupted — nothing more was changed.", YELLOW))
        sys.exit(130)
