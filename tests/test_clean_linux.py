"""Self-checks for clean_linux.

Run: python3 tests/test_clean_linux.py   (or with pytest)
Every test works in a temp folder under /var/tmp (CLEAN_LINUX_TEST_TMP) with a fake HOME, and every
program launch is stubbed where one could happen.
"""
import contextlib
import glob
import importlib.machinery
import importlib.util
import io
import json
import os
import re
import shutil
import socket
import stat
import subprocess
import sys
import tempfile
import time
import urllib.parse
import warnings

sys.dont_write_bytecode = True
HERE = os.path.dirname(os.path.abspath(__file__))
_loader = importlib.machinery.SourceFileLoader("cm", os.path.join(HERE, "..", "clean_linux.py"))
_spec = importlib.util.spec_from_loader("cm", _loader)
cm = importlib.util.module_from_spec(_spec)
sys.modules["cm"] = cm          # dataclasses look their module up here
_loader.exec_module(cm)

REAL_HOME = cm.HOME
TMP_BASE = os.environ.get("CLEAN_LINUX_TEST_TMP", "/var/tmp")
REAL_STATE = (os.path.join(REAL_HOME, ".local", "state", "clean_linux"),
              os.path.join(REAL_HOME, ".clean_linux_ignore"))


# ------------------------------------------------------------------ helpers

def write(path, data="x"):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as fh:
        fh.write(data if isinstance(data, bytes) else data.encode())
    return path


def mkdirs(*paths):
    for p in paths:
        os.makedirs(p, exist_ok=True)


def age(path, days):
    t = time.time() - days * 86400
    for dirpath, dirnames, filenames in os.walk(path):
        for n in dirnames + filenames:
            os.utime(os.path.join(dirpath, n), (t, t), follow_symlinks=False)
    os.utime(path, (t, t), follow_symlinks=False)


@contextlib.contextmanager
def sandbox():
    """A temp dir with a fake HOME and an empty fake /proc; restores the module afterwards."""
    before = [os.path.lexists(p) for p in REAL_STATE]
    T = os.path.realpath(tempfile.mkdtemp(prefix="clean_linux_test_", dir=TMP_BASE))
    saved = (cm.PROC_ROOT, cm.USE_GIO, cm.PHASE, cm.HOG_MIN)
    try:
        home = T + "/home"
        for d in ("Desktop", "Documents", "Downloads", "Pictures", ".config", ".cache", ".local/share",
                  ".local/state/clean_linux", ".local/bin", ".var/app"):
            mkdirs(os.path.join(home, d))
        mkdirs(T + "/proc")
        cm.configure_paths(home, xdg_env={})
        cm.USE_GIO = False
        cm.PROC_ROOT = T + "/proc"
        yield T, home
    finally:
        cm.LOG.close()
        cm.PROC_ROOT, cm.USE_GIO, cm.PHASE, cm.HOG_MIN = saved
        cm.configure_paths(REAL_HOME)
        for dirpath, dirnames, _ in os.walk(T):
            for d in dirnames:
                p = os.path.join(dirpath, d)
                if not os.path.islink(p):
                    os.chmod(p, 0o700)
        shutil.rmtree(T)
        assert [os.path.lexists(p) for p in REAL_STATE] == before, "a test touched the real home"


class SudoCalled(BaseException):
    pass


@contextlib.contextmanager
def stub_subprocess(canned=None, which=(), allow_sudo=False):
    """Replace every way of launching a program. canned: {argv prefix tuple: (rc, stdout)}."""
    canned = canned or {}
    calls = []

    def lookup(argv):
        a = cm._strip_env(argv)
        a = (os.path.basename(a[0]),) + tuple(a[1:])
        best = None
        for key in canned:
            if a[:len(key)] == key and (best is None or len(key) > len(best)):
                best = key
        return canned[best] if best else (127, "")

    def record(argv):
        calls.append(list(argv))
        if os.path.basename(argv[0]) in ("sudo", "pkexec"):
            if not allow_sudo:
                raise SudoCalled(" ".join(argv))
            return 0, ""
        return lookup(argv)

    def fake_run(cmd, *a, **kw):
        rc, out = record(cmd)
        return subprocess.CompletedProcess(cmd, rc, out, "no path found" if rc else "")

    class FakePopen:
        def __init__(self, cmd, *a, **kw):
            record(cmd)

    def forbidden(*a, **kw):
        raise SudoCalled("os.system / os.exec used")

    names = ["system", "execv", "execve", "execvp", "execvpe", "execl", "execle", "execlp", "execlpe"]
    saved_os = {n: getattr(os, n) for n in names}
    saved = (subprocess.run, subprocess.Popen, shutil.which)
    subprocess.run, subprocess.Popen = fake_run, FakePopen
    shutil.which = lambda name, *a, **kw: "/usr/bin/" + name if name in which else None
    for n in names:
        setattr(os, n, forbidden)
    try:
        yield calls
    finally:
        subprocess.run, subprocess.Popen, shutil.which = saved
        for n, f in saved_os.items():
            setattr(os, n, f)


class FakeTTY(io.StringIO):
    def __init__(self, tty):
        super().__init__()
        self.tty = tty

    def isatty(self):
        return self.tty


@contextlib.contextmanager
def terminal(tty, answers=()):
    """Fake stdin/stdout; yields the captured output."""
    out = FakeTTY(tty)
    saved = (sys.stdin, sys.stdout)
    replies = list(answers)
    import builtins
    saved_input = builtins.input
    builtins.input = lambda prompt="": (out.write(prompt), replies.pop(0))[1]
    sys.stdin, sys.stdout = FakeTTY(tty), out
    try:
        yield out
    finally:
        sys.stdin, sys.stdout = saved
        builtins.input = saved_input


def stub_ctx(**opts):
    ctx = cm.Ctx.__new__(cm.Ctx)
    ctx.opts = cm.default_opts(**opts)
    ctx.claimed, ctx.ignore, ctx.warnings, ctx.guard_log = [], [], [], []
    ctx.unreadable, ctx._walk, ctx.flatpak, ctx.dpkg = 0, None, {}, []
    ctx.proc, ctx.run_norm = cm.RunState(), {}
    ctx.apps = type("Apps", (), {"names": {}, "owner": staticmethod(lambda n: "installed")})()
    return ctx


DPKG = "".join("%s\t%s\t%s\tamd64\n" % r for r in [
    ("ii ", "linux-image-7.0.0-42-generic", "7.0.0-42.42"), ("ii ", "linux-image-7.0.0-44-generic", "7.0.0-44.44"),
    ("ii ", "linux-headers-7.0.0-44-generic", "7.0.0-44.44"),
    ("ii ", "linux-headers-6.17.0-40-generic", "6.17.0-40.40"),
    ("ii ", "linux-hwe-6.17-headers-6.17.0-40", "6.17.0-40.40"),
    ("rc ", "linux-image-6.17.0-40-generic", "6.17.0-40.40"), ("ic ", "linux-modules-6.17.0-29-generic", "6"),
    ("ii ", "flatpak", "1.14"),
])

CANNED = {
    ("dpkg-query",): (0, DPKG), ("dpkg-query", "-S"): (1, ""), ("dpkg", "--print-architecture"): (0, "amd64\n"),
    ("uname", "-r"): (0, "7.0.0-44-generic\n"), ("apt-get", "-s"): (0, "Reading package lists...\n"),
    ("apt", "list"): (0, "libfoo/now 1 amd64 [installed,local]\nlibbar/now 2 amd64 [installed,local]\n"),
    ("flatpak", "list", "--app"): (0, "ai.lmstudio.lm-studio\tLM Studio\tuser\n"),
    ("flatpak", "list", "--runtime"): (0, ""), ("flatpak", "pin"): (0, ""), ("flatpak", "ps"): (0, ""),
    ("systemctl", "is-active"): (3, "inactive\n"), ("systemctl", "is-enabled"): (0, "enabled\n"),
    ("systemctl", "--user"): (0, ""), ("journalctl", "--disk-usage"): (0, "Journals take up 8.0M in the file system."),
    ("dpkg-deb", "-f"): (0, "Package: nothing-here\nVersion: 1.0\n"),
}
WHICH = ("flatpak", "dpkg-query", "dpkg-deb", "apt-get", "apt", "systemctl", "journalctl", "docker", "gio",
         "tracker3", "fc-cache", "update-desktop-database", "resolvectl", "fstrim", "gnome-session-properties")
ENGINE = "llama.cpp-linux-x86_64-nvidia-cuda12-avx2"


def fake_machine(H):
    """A small fake home with something for many scanners."""
    write(H + "/.cache/someapp/blob", os.urandom(20000))
    write(H + "/proj/pom.xml")
    write(H + "/proj/target/classes/A.class", os.urandom(5000))
    write(H + "/.local/share/Trash/files/old.txt")
    write(H + "/Downloads/x.deb", os.urandom(5000))
    write(H + "/.local/bin/tool", "new")
    write(H + "/.local/bin/tool.123.old", os.urandom(200000))
    write(H + "/.var/app/org.gone.App/data/f")
    for v in ("2026.2", "2026.3"):
        write(H + "/.config/JetBrains/IntelliJIdea%s/options.xml" % v)
    lms = H + "/.var/app/ai.lmstudio.lm-studio/.lmstudio"
    for v in ("2.54.0", "2.67.0", "2.83.0", "2.86.1"):
        write(lms + "/extensions/backends/%s-%s/lib.so" % (ENGINE, v), os.urandom(5000))
    write(lms + "/.internal/backend-preferences-v2.json", json.dumps({"versions": {ENGINE: "2.83.0"}}))
    write(lms + "/models/pub/model/m.gguf", os.urandom(200000))
    write(lms + "/conversations/c.json", "{}")


def snapshot(root, skip=()):
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        for n in dirnames + filenames:
            p = os.path.join(dirpath, n)
            if any(p == s or p.startswith(s + "/") for s in skip):
                continue
            st = os.lstat(p)
            out.append((os.path.relpath(p, root), st.st_size, st.st_mtime_ns))
    return sorted(out)


def all_findings(res):
    return [f for k in res for f in res[k]]


def synthetic_sudo():
    return [cm.mk("packages", "purge x", cm.REC, "r", size=10, action=cm.ACT_CMD, sudo=True,
                  cmds=[["apt-get", "purge", "x"]]),
            cm.mk("logs", "fake log", cm.REC, "r", paths=["/var/log/fake"], size=10, sudo=True)]


# ------------------------------------------------------------------ tests

def test_safety_guard():
    with sandbox() as (T, H):
        lms = H + "/.var/app/ai.lmstudio.lm-studio/.lmstudio"
        mkdirs(H + "/.config/Claude/claude-code/2.1.330", H + "/.config/Claude/claude-code/2.1.347",
               lms + "/models/p/m", lms + "/conversations", lms + "/credentials")
        brave = H + "/.var/app/com.brave.Browser"
        refuse = ["/", "/etc/hosts", "/usr/bin/python3", "/boot/vmlinuz", "/proc/1/x", "/sys/x", "/dev/null",
                  "/run/user/1000/x", "/snap/x", "/var/lib/dpkg/status", "/var/cache/debconf/config.dat",
                  "/opt/intellij-idea", "/home/someone-else/x", REAL_HOME + "/Documents/x",
                  H, H + "/.config", H + "/.local/share", H + "/Documents", H + "/Downloads",
                  H + "/.ssh/id_rsa", H + "/.gnupg/x", H + "/.pki/nssdb/x", H + "/.password-store/a.gpg",
                  H + "/.local/share/keyrings/login.keyring", H + "/.aws/credentials", H + "/.kube/config",
                  H + "/.docker/config.json", H + "/git-token.txt", H + "/.gemini_key.txt", H + "/.git-credentials",
                  H + "/.zshrc", H + "/.claude/x", H + "/.codex/packages/x", H + "/.copilot/x", H + "/.gemini/tmp/x",
                  H + "/.junie/x", H + "/.config/Claude/Local Storage/x", H + "/.config/Claude/side-session-notes/x",
                  H + "/.config/Claude/Cache", H + "/.config/Claude/claude-code/2.1.347", H + "/p/.git/objects",
                  H + "/.config/Claude/config.json", H + "/.config/Claude/Cache/x/y",
                  lms + "/conversations/x", lms + "/credentials/x", lms + "/settings.json",
                  lms + "/.internal/x", brave + "/config/BraveSoftware/Brave-Browser/Default/Login Data",
                  brave + "/config/BraveSoftware/Brave-Browser/Default/Cookies",
                  "/tmp/claude-%d/x" % cm.UID, H + "/.local/share/Trash", "rel/path", ""]
        for p in refuse:
            assert not cm.is_safe(p)[0], "should refuse " + p
            if p and p != "rel/path":
                assert not cm.is_safe(p, cm.ACT_TRASH)[0] or p == lms + "/models/p/m", "should refuse trash " + p
        assert not cm.is_safe(lms + "/models/p/m", cm.ACT_DELETE)[0]
        assert not cm.is_safe(H + "/.config/SomeApp", cm.ACT_DELETE)[0]
        allow = [H + "/.cache/thumbnails/x", H + "/.npm/_cacache", H + "/Downloads/a.deb",
                 H + "/.config/Claude/Cache/x", H + "/.config/Claude/Code Cache/js",
                 H + "/.config/Claude/claude-code/2.1.330",
                 brave + "/cache/BraveSoftware/Brave-Browser/Default/Cache/x",
                 H + "/.local/share/Trash/files/x", H + "/.local/share/JetBrains/IntelliJIdea2026.1",
                 "/var/tmp/x", "/var/log/syslog.2.gz"]
        for p in allow:
            ok, why = cm.is_safe(p)
            assert ok, "should allow %s: %s" % (p, why)
        assert cm.is_safe(lms + "/models/p/m", cm.ACT_TRASH)[0]
        assert cm.is_safe(H + "/.config/SomeApp", cm.ACT_TRASH)[0]
        # a folder that contains a protected area is refused even for the Trash
        assert not cm.is_safe(H + "/.var/app/ai.lmstudio.lm-studio", cm.ACT_TRASH)[0]
        # kernel module folders
        assert not cm.is_safe("/usr/lib/modules/6.8.0-94-generic")[0], "kernel state unknown must refuse"
        cm.CTX_KERNEL = ("7.0.0-44-generic", {"7.0.0-42-generic", "7.0.0-44-generic"})
        assert cm.is_safe("/usr/lib/modules/6.8.0-94-generic")[0]
        assert not cm.is_safe("/usr/lib/modules/7.0.0-44-generic")[0]
        assert not cm.is_safe("/usr/lib/modules/7.0.0-42-generic")[0]
        assert not cm.is_safe("/usr/lib/modules")[0]
        # removed flatpak deployments
        rem = H + "/.local/share/flatpak/.removed"
        a, b = rem + "/org.x.Y-" + "a" * 64, rem + "/org.x.Z-" + "b" * 64
        mkdirs(a, b)
        with stub_subprocess({("flatpak", "ps"): (0, "%s\t%s\n" % ("a" * 64, "c" * 64))}):
            cm.reset_probe_caches()
            assert not cm.is_safe(a)[0] and cm.is_safe(b)[0]
        with stub_subprocess({("flatpak", "ps"): (1, "")}):
            cm.reset_probe_caches()
            assert not cm.is_safe(b)[0], "unknown running state must refuse"


def test_removed_deployment_refused_when_flatpak_sees_nothing():
    with sandbox() as (T, H):
        entry = H + "/.local/share/flatpak/.removed/org.x.Y-" + "a" * 64
        mkdirs(entry)
        with stub_subprocess({("flatpak", "ps"): (0, "")}):
            cm.reset_probe_caches()
            assert cm.is_safe(entry)[0], "nothing is running"
            fake_proc(T + "/proc", 9, "bwrap", ["bwrap", "--args", "4"])
            cm.reset_probe_caches()
            assert not cm.is_safe(entry)[0], "a sandbox runs but flatpak ps is blind"
        with stub_subprocess({("flatpak", "ps"): (0, "aaaaaaaaaaaa\tbbbbbbbbbbbb\n")}):
            cm.reset_probe_caches()
            assert not cm.is_safe(entry)[0], "the 12-character commit printed by flatpak ps must match"


def test_symlink_escape_and_remove():
    with sandbox() as (T, H):
        mkdirs(H + "/.ssh", T + "/x")
        os.symlink(H + "/.ssh", T + "/x/sshlink")
        assert not cm.is_safe(T + "/x/sshlink/id_rsa")[0], "symlinked parent escaped the guard"
        mkdirs(H + "/.claude")
        os.symlink(H + "/.claude", T + "/x/agent")
        assert not cm.is_safe(T + "/x/agent/notes")[0], "symlinked parent escaped the guard"
        victim = T + "/victim"
        write(victim + "/ro/sub/f", "x" * 5000)
        write(T + "/outside.txt", "keep")
        write(T + "/outside_dir/keep", "keep")
        os.symlink(T + "/outside.txt", victim + "/link")
        os.symlink(T + "/outside_dir", victim + "/dirlink")
        os.chmod(victim + "/ro/sub", 0o500)
        os.chmod(victim + "/ro", 0o500)
        with warnings.catch_warnings():
            warnings.simplefilter("error", DeprecationWarning)
            ok, freed, err = cm.remove_path(victim)
        assert ok and not os.path.lexists(victim) and freed > 0, err
        assert open(T + "/outside.txt").read() == "keep", "followed a symlink while deleting"
        assert os.path.exists(T + "/outside_dir/keep"), "followed a folder symlink while deleting"


def test_ignore_and_parsers():
    with sandbox() as (T, H):
        assert cm.is_ignored(H + "/Downloads/keep.dmg", ["~/Downloads/keep.dmg"])
        assert cm.is_ignored(H + "/Downloads", ["~/Downloads/keep.dmg"])  # parent of an ignored path
        assert cm.is_ignored("/a/b.zip", ["*.zip"]) and not cm.is_ignored("/a/b.dmg", ["*.zip"])
        assert cm.add_ignore(H + "/Videos/x") and cm.load_ignore() == ["~/Videos/x"]
        assert open(cm.IGNORE_FILE).readline().startswith("# clean_linux ignore list")
    assert cm.parse_selection("1,3-5, 2", 6) == [1, 3, 4, 5, 2] and cm.parse_selection("9", 3) is None
    assert cm.parse_size("1.5GB") == 1500000000 and cm.human(0) == "0 B"
    assert cm.kver_key("7.0.0-9-generic") < cm.kver_key("7.0.0-10-generic")
    assert cm.parse_version("2.86.1") > cm.parse_version("2.67.0")
    assert cm.deb_installed("1.2", "ii", "1.2") and cm.deb_installed("1.2", "ii", "1.10")
    assert not cm.deb_installed("1.10", "ii", "1.2") and not cm.deb_installed("1.2", "rc", "1.2")
    assert not cm.deb_installed("2:1.0", "ii", "1.5") and not cm.deb_installed("1.0~rc1", "ii", "1.0")


def test_trash_fallback_and_empty():
    with sandbox() as (T, H):
        a = write(H + "/a/a b%c.txt", "1")
        d = os.path.dirname(write(H + "/b/dir ü/inner", "2" * 3000))
        b = write(H + "/c/a b%c.txt", "3")
        for p in (a, d, b):
            ok, _, err = cm.move_to_trash(p)
            assert ok and not os.path.lexists(p), err
        files, info = cm.TRASH_HOME + "/files", cm.TRASH_HOME + "/info"
        assert sorted(os.listdir(files)) == sorted(["a b%c.txt", "a b%c.1.txt", "dir ü"])
        for name, orig in (("a b%c.txt", a), ("dir ü", d), ("a b%c.1.txt", b)):
            body = open("%s/%s.trashinfo" % (info, name), encoding="utf-8").read().splitlines()
            assert body[0] == "[Trash Info]"
            assert body[1] == "Path=" + urllib.parse.quote(orig, safe="/"), body[1]
            assert re.match(r"^DeletionDate=\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d$", body[2])
        assert "%25" in open(info + "/a b%c.txt.trashinfo").read() and "%C3%BC" in \
            open(info + "/dir ü.trashinfo").read()
        ctx = stub_ctx()
        assert cm.scan_trash(ctx)[0].reason.startswith("3 item(s)")
        write(info + "/zzz.trashinfo", "[Trash Info]\n")
        write(cm.TRASH_HOME + "/expunged/e", "4")
        found = cm.scan_trash(ctx)
        assert found[0].reason.startswith("4 item(s)")          # files/ plus expunged/
        kept = cm.finalize(ctx, found[0])
        assert kept and kept.paths == [cm.TRASH_HOME], "the guard dropped the Trash itself: %r" % ctx.guard_log
        freed, fails, err = cm.empty_trash(kept.paths)
        assert fails == 0 and freed > 0, err
        for sub in ("files", "info", "expunged"):
            assert os.listdir(cm.TRASH_HOME + "/" + sub) == [], sub
        keep = write(T + "/nottrash/files/keep")
        assert cm.empty_trash([T + "/nottrash"])[1] == 1 and os.path.exists(keep)
        # per-drive trash folders
        uid = 1234
        mkdirs(T + "/m1/.Trash", T + "/m2/.Trash", T + "/m3", T + "/real")
        os.chmod(T + "/m1/.Trash", 0o1777)
        os.chmod(T + "/m2/.Trash", 0o777)
        os.chmod(T + "/real", 0o1777)
        os.symlink(T + "/real", T + "/m3/.Trash")
        assert cm.topdir_trash_dirs(T + "/m1", uid) == [T + "/m1/.Trash/1234"]
        assert cm.topdir_trash_dirs(T + "/m2", uid) == [T + "/m2/.Trash-1234"]
        assert cm.topdir_trash_dirs(T + "/m3", uid) == [T + "/m3/.Trash-1234"]
        # gio fails: the own implementation takes over
        p = write(H + "/a/gio.txt")
        cm.USE_GIO = True
        with stub_subprocess({("gio",): (1, "")}, which=("gio",)) as calls:
            try:
                cm.move_to_trash(p)
                raise AssertionError("gio ran during a scan")
            except cm.ScanPurityError:
                pass
            assert not calls and os.path.exists(p)
            cm.PHASE = "exec"
            ok, _, err = cm.move_to_trash(p)
            cm.PHASE = "scan"
        assert ok and not os.path.exists(p) and os.path.exists(files + "/gio.txt"), err
        assert calls == [["gio", "trash", "--", p]]


def test_kernel_selection():
    v = lambda *n: ["7.0.0-%d-generic" % x for x in n]
    sel = cm.select_kernels
    assert sel(v(42, 44), "7.0.0-44-generic")[1] == []
    keep, rm = sel(v(38, 40, 42, 44), "7.0.0-44-generic")
    assert set(keep) == set(v(44, 42)) and rm == v(38, 40)
    keep, rm = sel(v(38, 42, 44), "7.0.0-42-generic")
    assert set(keep) == set(v(42, 44, 38)) and rm == []
    assert sel(v(36, 38, 42, 44), "7.0.0-42-generic")[1] == v(36)
    keep, rm = sel(v(40, 42, 44), "6.99.0-1-custom")
    assert set(keep) == set(v(44, 42)) and rm == v(40)
    assert sel(v(44), "7.0.0-44-generic")[1] == []
    assert sel(v(36, 38, 40, 42, 44), "7.0.0-44-generic", 2)[1] == v(36, 38)

    def rows(st, *names):
        return [(st, n, "1", "amd64") for n in names]
    old = ["linux-image-7.0.0-38-generic", "linux-modules-7.0.0-38-generic", "linux-headers-7.0.0-38-generic",
           "linux-hwe-7.0-headers-7.0.0-38", "linux-modules-nvidia-620-open-7.0.0-38-generic",
           "linux-objects-nvidia-580-7.0.0-38-generic", "linux-tools-7.0.0-38-generic"]
    meta = ["linux-generic-hwe-24.04", "linux-image-generic-hwe-24.04",
            "linux-modules-nvidia-620-open-generic-hwe-24.04"]
    kept = ["linux-image-7.0.0-44-generic", "linux-modules-7.0.0-44-generic", "linux-hwe-7.0-headers-7.0.0-44",
            "linux-headers-7.0.0-44-generic"]
    r = rows("ii", *(old + meta + kept)) + rows("rc", "linux-image-7.0.0-30-generic")
    assert cm.pkgs_for_versions(r, v(38)) == sorted(old)

    machine = cm.parse_dpkg(DPKG)
    assert set(cm.orphan_headers(machine, "7.0.0-44-generic")) == \
        {"linux-headers-6.17.0-40-generic", "linux-hwe-6.17-headers-6.17.0-40"}
    assert cm.orphan_headers(rows("ii", "linux-headers-7.0.0-44-generic")) == []   # images unknown
    got = dict(cm.config_only_packages(machine, "amd64"))
    assert got == {"linux-image-6.17.0-40-generic": "rc", "linux-modules-6.17.0-29-generic": "ic"}
    # never let a purge of a removed foreign-arch package hit the installed native one
    multi = [("ii", "libz", "1", "amd64"), ("rc", "libz", "1", "i386")]
    assert cm.config_only_packages(multi, "amd64") == [("libz:i386", "rc")]


def test_scan_never_calls_sudo_or_mutates():
    with sandbox() as (T, H):
        fake_machine(H)
        before = snapshot(T)
        with stub_subprocess(CANNED, which=WHICH) as calls:
            ctx = cm.Ctx(cm.default_opts())
            res = cm.scan_all(ctx, quiet=True)
            for argv in calls:
                assert os.path.basename(argv[0]) not in ("sudo", "pkexec", "gio", "rm"), argv
                cm._check_cmd(argv)
            try:
                cm.ensure_sudo()
                raise AssertionError("ensure_sudo did not raise")
            except cm.ScanPurityError:
                pass
            for bad in (["sudo", "true"], ["flatpak", "uninstall", "--unused"], ["apt-get", "autoremove"],
                        ["journalctl", "--vacuum-size=1M"], ["docker", "system", "prune"], ["colima", "delete"],
                        ["flatpak", "pin", "--user", "x"], ["env", "A=1", "rm", "x"], ["git", "status"]):
                try:
                    cm.run(bad)
                    raise AssertionError("allowed %s" % bad)
                except cm.ScanPurityError:
                    pass
        assert snapshot(T) == before, "the scan changed something"
        assert not [w for w in ctx.warnings if "skipped:" in w], ctx.warnings
        assert any(H + "/.local/bin/tool.123.old" in f.paths for f in res["updates"])
        assert any(H + "/.var/app/org.gone.App" in f.paths for f in res["flatpak"])
        engines = [f for f in res["dev"] if "inference engines" in f.title]
        assert engines and sorted(p.rsplit("-", 1)[1] for p in engines[0].paths) == ["2.54.0", "2.67.0"]
        assert any(f.title == "LM Studio model: model" and f.action == cm.ACT_TRASH for f in res["dev"])
        assert any(f.action == cm.ACT_EMPTY_TRASH for f in res["trash"])
        assert any(H + "/proj/target" in f.paths for f in res["projects"])
        for f in all_findings(res):
            if f.action in cm.PATH_ACTIONS:
                for p in f.paths:
                    assert "/conversations" not in p and "/.ssh" not in p, p


def test_dry_run_changes_nothing():
    with sandbox() as (T, H):
        fake_machine(H)
        before = snapshot(T, skip=[cm.LOG_DIR])
        with stub_subprocess(CANNED, which=WHICH) as calls:
            ctx = cm.Ctx(cm.default_opts())
            res = cm.scan_all(ctx, quiet=True)
            running = cm.mk("caches", "of a running app", cm.REC, "r", paths=[H + "/.cache/someapp/blob"],
                            owners=["fakeapp"])
            purge, fake_log = synthetic_sudo()
            sysctl = cm.mk("maint", "sysctl", cm.REV, "r", size=0, keep_zero=True, action=cm.ACT_CMD, sudo=True,
                           cmds=[["sysctl", "-w", "x=1"]])
            todo = all_findings(res) + [purge, fake_log, sysctl, running]
            fake_proc(T + "/proc", 7, "fakeapp", ["/x/fakeapp"])      # outside H, so not in the snapshot check
            fake_proc(T + "/proc", 8, "dpkg", ["/usr/bin/dpkg"])
            before = snapshot(T, skip=[cm.LOG_DIR])
            with terminal(False) as out:
                cm.execute(ctx, todo, dry_run=True, assume_yes=True)
        assert snapshot(T, skip=[cm.LOG_DIR]) == before, "dry-run changed something"
        assert cm.PHASE == "scan"
        assert all(f.status in ("dry", "skipped") for f in todo if f.action != cm.ACT_NONE), \
            {f.title: f.status for f in todo}
        assert not [a for a in calls if os.path.basename(a[0]) in ("sudo", "gio", "rm")]
        assert cm.LOG_FILE.startswith(T + "/") and "DRYRUN" in open(cm.LOG_FILE).read()
        kinds = {line.split()[2] for line in open(cm.LOG_FILE)}
        assert kinds <= {"DRYRUN", "GUARD", "ERROR"}, kinds
        assert running.status == "skipped"
        assert purge.status == "skipped" and "package manager" in purge.note
        assert "$ sudo sysctl -w x=1" in out.getvalue()


def test_print_sudo_and_noninteractive_skip():
    with sandbox() as (T, H):
        for print_sudo in (True, False):
            todo = synthetic_sudo()
            ctx = stub_ctx()
            with stub_subprocess({("flatpak", "ps"): (0, "")}, which=("flatpak",)) as calls:
                with terminal(False) as out:
                    cm.execute(ctx, todo, dry_run=False, assume_yes=True, print_sudo=print_sudo)
                for argv in calls:
                    cm._check_cmd(argv)
            assert [f.status for f in todo] == ["skipped", "skipped"]
            text = out.getvalue()
            if print_sudo:
                assert "sudo apt-get purge x" in text
                assert "sudo rm -rf --one-file-system -- /var/log/fake" in text
            else:
                assert all("administrator rights" in f.note for f in todo)


def test_root_items_need_a_yes_at_the_terminal():
    """Everything is stubbed: no program really runs."""
    with sandbox() as (T, H):
        ctx = stub_ctx()
        todo = [synthetic_sudo()[0]]
        with stub_subprocess() as calls, terminal(True, ["n"]):
            cm.execute(ctx, todo, dry_run=False)
        assert calls == [] and todo[0].status == "skipped"
        with stub_subprocess(allow_sudo=True) as calls, terminal(True, ["y"]):
            cm.execute(ctx, todo, dry_run=False)
        assert calls == [["sudo", "-v"], ["sudo", "--", "apt-get", "purge", "x"]], calls
        assert todo[0].status == "done" and cm.PHASE == "scan"
        ctx.proc.busy = {"dpkg"}
        cm_running, cm.running_apps = cm.running_apps, lambda *a, **k: ctx.proc
        try:
            todo = [synthetic_sudo()[0]]
            with stub_subprocess() as calls, terminal(True):
                cm.execute(ctx, todo, dry_run=False)
        finally:
            cm.running_apps = cm_running
        assert calls == [] and "package manager" in todo[0].note


def test_real_execution_inside_fake_home():
    with sandbox() as (T, H):
        cache = write(H + "/.cache/app/blob", os.urandom(30000))
        creds = os.path.dirname(write(H + "/.cache/app2/sub/auth.json", "{}"))
        ignored = write(H + "/.cache/app/keep-me", "k")
        gone = H + "/Documents/a/empty"
        mkdirs(gone, H + "/Documents/a/refilled")
        write(gone + "/.DS_Store")
        dl = write(H + "/Downloads/old.zip", os.urandom(30000))
        os.symlink(T + "/nowhere", H + "/.local/bin/dead")
        cm.add_ignore(ignored)
        ctx = stub_ctx()
        ctx.ignore = cm.load_ignore()
        todo = [
            cm.mk("caches", "cache", cm.REC, "r", paths=[cache, ignored]),
            cm.mk("caches", "creds", cm.REC, "r", paths=[H + "/.cache/app2"]),
            cm.mk("clutter", "empty", cm.REV, "r", paths=[gone, H + "/Documents/a/refilled"], keep_zero=True,
                  mode="emptydirs"),
            cm.mk("clutter", "links", cm.REC, "r", paths=[H + "/.local/bin/dead"], keep_zero=True,
                  mode="brokenlinks"),
            cm.mk("downloads", "zip", cm.REC, "r", paths=[dl], action=cm.ACT_TRASH),
        ]
        new = write(H + "/Documents/a/refilled/new.txt", "mine")     # appeared after the scan
        with stub_subprocess() as calls, terminal(False):
            total, trashed = cm.execute(ctx, todo, dry_run=False, assume_yes=True)
        assert calls == [] and cm.PHASE == "scan"
        assert not os.path.exists(cache) and os.path.exists(ignored)
        assert os.path.exists(creds + "/auth.json") and todo[1].status == "skipped"
        assert not os.path.exists(gone) and os.path.exists(new)
        assert not os.path.lexists(H + "/.local/bin/dead")
        assert not os.path.exists(dl) and os.path.exists(cm.TRASH_HOME + "/files/old.zip")
        assert total > 0 and trashed > 0
        log = open(cm.LOG_FILE).read()
        assert "REFUSED" in log and "DELETE" in log and "TRASH" in log


def test_walk_skips_credentials():
    with sandbox() as (T, H):
        blob = os.urandom(40000)
        names = ("git-token.txt", "id_rsa", "vault.kdbx", "Login Data", "report.pdf")
        for n in names:
            write(H + "/Documents/" + n, blob)
            write(H + "/Documents/copy/" + n, blob)
        write(H + "/Documents/.ssh/report2.pdf", blob)
        write(H + "/Documents/.ssh/other.pdf", blob)
        hashed = []
        saved = (cm._partial_hash, cm._full_hash)
        cm._partial_hash = lambda p, s: (hashed.append(p), saved[0](p, s))[1]
        cm._full_hash = lambda p: (hashed.append(p), saved[1](p))[1]
        try:
            ctx = stub_ctx(large_mb=0.001, dupe_mb=0.001)
            found = cm.scan_large(ctx) + cm.scan_dupes(ctx)
        finally:
            cm._partial_hash, cm._full_hash = saved
        listed = [p for f in found for p in f.paths] + [f.location for f in found]
        assert listed and hashed
        for p in listed + hashed:
            assert os.path.basename(p) == "report.pdf" and "/.ssh/" not in p, p


def test_extra_conservative_rules():
    with sandbox() as (T, H):
        for n in ("rootkey.csv", "me_accessKeys.csv"):
            write(H + "/Downloads/" + n, "x")
            assert not cm.is_safe(H + "/Downloads/" + n, cm.ACT_TRASH)[0], n
        write(H + "/.local/state/codex/logs/old.log")
        write(H + "/.local/state/tool/logs/old.log")
        age(H + "/.local/state", 10)
        mkdirs(H + "/.cache/thumbnails/large", H + "/Documents/p")
        write(H + "/.cache/thumbnails/large/a.png", os.urandom(20000))
        os.symlink("host-123", H + "/Documents/p/SingletonLock")
        os.symlink(T + "/nowhere", H + "/Documents/p/dead")
        ctx = stub_ctx()
        ctx.apps.owner = lambda n: "orphan"
        with stub_subprocess():
            logs = [p for f in cm.scan_logs(ctx) for p in f.paths if p.startswith(T)]
        assert logs == [H + "/.local/state/tool/logs/old.log"], logs
        thumbs = cm.scan_caches(ctx)
        assert not any("thumbnails (app not installed)" in f.title for f in thumbs)
        assert ctx.walk().broken == [(H + "/Documents/p/dead", False)]


def test_interactive_menu():
    """Drive the dashboard: open an area, details, reveal, report, ignore menu, dry-run clean, quit."""
    with sandbox() as (T, H):
        fake_machine(H)
        with stub_subprocess(CANNED, which=WHICH + ("nautilus", "xdg-open")) as calls:
            answers = ["1", "o 1", "b",
                       "2", "i 1", "", "r", "y", "", "b", "f", "", "e", "w", "b", "d", "d", "r", "zz", "q"]
            with terminal(True, answers) as out:
                cm.interactive(cm.default_opts(dry_run=True, area=None))
        text = out.getvalue()
        assert "Bye" in text and "Shown in Files" in text and "Report saved" in text and "DRY-RUN" in text
        assert not [a for a in calls if os.path.basename(a[0]) in ("sudo", "rm", "gio")]
        assert os.path.exists(H + "/.cache/someapp/blob")


def test_scan_and_json_from_the_command_line():
    with sandbox() as (T, H):
        fake_machine(H)
        before = snapshot(T)
        with stub_subprocess(CANNED, which=WHICH):
            with terminal(False) as out:
                assert cm.main(["--scan", "--no-color", "--print-sudo"]) == 0
            assert snapshot(T) == before
            report = T + "/report.json"
            with terminal(False):
                assert cm.main(["--json", report]) == 0
            with terminal(False) as dry:
                assert cm.main(["--dry-run", "--clean", "all", "--print-sudo", "--no-color"]) == 0
        assert "Run these yourself if you agree:" in out.getvalue()
        assert "DRY-RUN: no file was changed" in dry.getvalue()
        data = json.load(open(report, encoding="utf-8"))
        assert len(data["areas"]) == 27 and os.path.exists(H + "/.cache/someapp/blob")


def test_hidden_space_hogs():
    with sandbox() as (T, H):
        cm.HOG_MIN = 200_000
        blob = os.urandom(300_000)
        big = [H + "/.config/SomeApp/vm/rootfs.img", H + "/.config/SomeApp/vm/rootfs.img.zst",
               H + "/.var/app/x.y.Z/data/m.safetensors", H + "/.local/share/flatpak/repo/objects/ab/big.file",
               H + "/.config/SomeApp/lib/libbig.so.1", H + "/.config/SomeApp/runme", H + "/.config/A/big",
               H + "/.vault/id_rsa", H + "/.vault/disk.img", H + "/.Secret/vault.sparseimage",
               H + "/.config/Claimed/big.dat"]
        for p in big:
            write(p, blob)
        os.chmod(H + "/.config/SomeApp/runme", 0o755)
        mkdirs(H + "/.config/B", H + "/.config/Sparse")
        os.link(H + "/.config/A/big", H + "/.config/B/big")
        with open(H + "/.config/Sparse/disk.img", "wb") as fh:
            fh.write(b"x" * 4096)
            fh.truncate(10 ** 9)
        ctx = stub_ctx()
        ctx.claim(H + "/.config/Claimed")
        fs = cm.scan_hogs(ctx)
        assert all(f.rec in (cm.REV, cm.KEEP) for f in fs), "hogs must never be auto-cleaned"
        mine = {p: f for f in fs for p in f.paths if p.startswith(T)}
        assert "virtual-machine disk" in mine[H + "/.config/SomeApp/vm/rootfs.img"].title
        zst = mine[H + "/.config/SomeApp/vm/rootfs.img.zst"]
        assert "compressed download" in zst.title and "already unpacked" in zst.reason
        assert "AI model" in mine[H + "/.var/app/x.y.Z/data/m.safetensors"].title
        assert len([p for p in mine if p.endswith("/big")]) == 1, "hardlink pair listed twice"
        for bad in ("repo/objects", "libbig", "runme", "Sparse", ".vault", ".Secret", "Claimed"):
            assert not any(bad in p for p in mine), bad
        assert len(mine) == 4, sorted(mine)
        assert du_small(H + "/.config/Sparse/disk.img") < 200_000 < cm.apparent_size(H + "/.config/Sparse/disk.img")


def du_small(p):
    return os.lstat(p).st_blocks * 512


def fake_proc(root, pid, comm, cmdline, exe=None):
    write("%s/%d/comm" % (root, pid), comm + "\n")
    write("%s/%d/cmdline" % (root, pid), "".join(a + "\0" for a in cmdline))
    if exe:
        os.symlink(exe, "%s/%d/exe" % (root, pid))


def test_running_detection():
    with sandbox() as (T, H):
        fake_proc(T + "/proc", 101, "claude-desktop", ["/usr/lib/claude-desktop/claude-desktop", "--x"])
        fake_proc(T + "/proc", 102, "tracker-miner-f", ["/usr/libexec/tracker-miner-fs-3"])
        fake_proc(T + "/proc", 103, "unattended-upgr", [])
        ctx = stub_ctx()
        with stub_subprocess({("flatpak", "ps"): (0, "com.brave.Browser\n")}, which=("flatpak",)):
            ctx.refresh_running()
        assert ctx.running("com.brave.Browser") and ctx.running("claude-desktop")
        assert ctx.running("tracker-miner-fs-3") and not ctx.running("com.spotify.Client")
        assert cm.pkg_busy(ctx.proc)
        # the resident shutdown helper is not an installation in progress
        shutil.rmtree(T + "/proc/103")
        fake_proc(T + "/proc", 104, "unattended-upgr", ["/usr/bin/python3",
                  "/usr/share/unattended-upgrades/unattended-upgrade-shutdown", "--wait-for-signal"])
        assert not cm.pkg_busy(cm.running_apps(flatpak_ps=""))


def test_claude_code_and_lmstudio_predicates():
    with sandbox() as (T, H):
        cc = H + "/.config/Claude/claude-code"
        for v in ("2.1.330", "2.1.340", "2.1.347"):
            write(cc + "/%s/abc/claude" % v)
        mkdirs(cc + "/.not-empty", T + "/proc/500")
        os.symlink(cc + "/2.1.340/abc/claude", T + "/proc/500/exe")
        cm.reset_probe_caches()
        assert cm._claude_code_removable(cc + "/2.1.330")
        assert not cm._claude_code_removable(cc + "/2.1.347"), "newest"
        assert not cm._claude_code_removable(cc + "/2.1.340"), "in use"
        assert not cm._claude_code_removable(cc + "/.not-empty")
        lms = H + "/.lmstudio"
        b = lms + "/extensions/backends"
        other = "llama.cpp-linux-x86_64-avx2"
        for n in (ENGINE + "-2.56.0", ENGINE + "-2.83.0", ENGINE + "-2.90.0", other + "-2.54.0",
                  other + "-2.86.1", "vendor"):
            mkdirs(b + "/" + n)
        assert not cm._lms_backend_removable(b + "/" + ENGINE + "-2.56.0"), "preferences unreadable"
        write(lms + "/.internal/backend-preferences-v2.json", json.dumps({"versions": {ENGINE: "2.83.0"}}))
        assert cm._lms_backend_removable(b + "/" + ENGINE + "-2.56.0")
        assert not cm._lms_backend_removable(b + "/" + ENGINE + "-2.83.0")
        assert not cm._lms_backend_removable(b + "/" + ENGINE + "-2.90.0")
        assert cm._lms_backend_removable(b + "/" + other + "-2.54.0")
        assert not cm._lms_backend_removable(b + "/" + other + "-2.86.1")
        assert not cm._lms_backend_removable(b + "/vendor")


def test_finalize_keeps_info_items_and_filters_path_actions():
    with sandbox() as (T, H):
        codex = write(H + "/.codex/packages/old/bin")
        ok = write(H + "/.cache/a/f")
        ctx = stub_ctx()
        info = cm.finalize(ctx, cm.mk("updates", "i", cm.KEEP, "r", paths=[codex], action=cm.ACT_NONE))
        assert info.paths == [codex]
        mixed = cm.finalize(ctx, cm.mk("caches", "m", cm.REC, "r", paths=[ok, codex]))
        assert mixed.paths == [ok]
        assert cm.finalize(ctx, cm.mk("caches", "p", cm.REC, "r", paths=[codex])) is None
        assert any(codex in line for line in ctx.guard_log) and not os.path.exists(cm.LOG_FILE)
        ctx.ignore = [ok]
        cmd = cm.mk("dev", "c", cm.KEEP, "r", paths=[ok], action=cm.ACT_CMD, cmds=[["pip", "cache", "purge"]])
        assert cm.finalize(ctx, cmd) is None, "a command on an ignored path was still offered"


def test_interactive_items_skipped_without_tty():
    with sandbox() as (T, H):
        f = cm.mk("unused", "x", cm.REV, "r", size=10, action=cm.ACT_CMD, interactive=True,
                  cmds=[["flatpak", "uninstall", "--user", "x"]])
        with stub_subprocess() as calls, terminal(False):
            cm.execute(stub_ctx(), [f], dry_run=False, assume_yes=True)
        assert f.status == "skipped" and "terminal" in f.note
        assert calls == []


def test_flatpak_leftovers_fail_safe():
    with sandbox() as (T, H):
        mkdirs(H + "/.var/app/a.b.C/data", H + "/.var/app/d.e.F/data")
        canned = dict(CANNED)
        canned[("flatpak", "list", "--app")] = (0, "a.b.C\tC\tuser\n")
        with stub_subprocess(canned, which=WHICH):
            ctx = cm.Ctx(cm.default_opts())
            flagged = [p for f in cm.scan_flatpak(ctx) for p in f.paths if p.startswith(T)]
        assert flagged == [H + "/.var/app/d.e.F"], flagged
        canned[("flatpak", "list", "--app")] = (1, "")
        with stub_subprocess(canned, which=WHICH):
            ctx = cm.Ctx(cm.default_opts())
            assert cm.scan_flatpak(ctx) == []
        assert any("flatpak" in w.lower() for w in ctx.warnings)
        assert ctx.apps.owner("something-nobody-has") == "installed", "degraded index made an orphan"


def test_refuses_root_non_linux_and_unconfirmed_clean():
    with sandbox() as (T, H):
        def boom(*a, **k):
            raise AssertionError("scanned")
        saved = (cm.scan_all, cm.Ctx, os.geteuid, sys.platform)
        cm.scan_all, cm.Ctx = boom, boom
        try:
            with stub_subprocess() as calls:
                os.geteuid = lambda: 0
                with terminal(False):
                    assert cm.main(["--scan"]) == 2
                os.geteuid = saved[2]
                sys.platform = "darwin"
                with terminal(False):
                    assert cm.main(["--scan"]) == 1
                sys.platform = saved[3]
                before = snapshot(T)
                with terminal(False) as out:
                    assert cm.main(["--clean", "recommended"]) == 2
                assert "Refusing to clean without confirmation in a non-interactive shell" in out.getvalue()
                assert snapshot(T) == before and calls == []
        finally:
            cm.scan_all, cm.Ctx, os.geteuid, sys.platform = saved


def write_git_index(root, files, version=2):
    """Minimal git index (v2 or v4) listing `files`, written by hand: tests never run git."""
    import struct
    mkdirs(root + "/.git")
    body, prev = b"", b""
    for name in sorted(files):
        nb = name.encode()
        ent = struct.pack(">10I", 0, 0, 0, 0, 0, 0, 0o100644, 0, 0, 0) + b"\0" * 20 + struct.pack(">H", min(len(nb), 0xFFF))
        if version == 4:
            common = 0
            while common < min(len(prev), len(nb)) and prev[common] == nb[common]:
                common += 1
            strip = len(prev) - common
            enc = bytes([strip])                       # strip < 128 in these tests
            body += ent + enc + nb[common:] + b"\0"
            prev = nb
        else:
            e = ent + nb + b"\0"
            body += e + b"\0" * (-len(e) % 8)
    data = b"DIRC" + struct.pack(">II", version, len(files)) + body
    write(root + "/.git/index", data + b"\0" * 20)


def test_b1_purge_skips_shared_units_and_users():
    with sandbox() as (T, H):
        info, units = T + "/dpkg_info", T + "/units"
        mkdirs(info, units)
        write(units + "/nvidia-suspend.service")
        write(info + "/nvidia-kernel-common-580.postrm",
              "deb-systemd-helper purge 'nvidia-suspend.service' >/dev/null || true\n")
        write(info + "/nvidia-compute-utils-580.postrm",
              'NVPD_USER="nvidia-persistenced"\nif id "$NVPD_USER"; then\n userdel "$NVPD_USER" || true\nfi\n')
        write(info + "/old-gone-1.postrm", "deb-systemd-helper purge 'gone.service' >/dev/null\nuserdel nosuchuser\n")
        write(info + "/plain.postrm", "#!/bin/sh\nexit 0\n")
        kw = dict(info_dir=info, unit_dirs=(units,), user_exists=lambda u: u == "nvidia-persistenced")
        assert cm.purge_shared_resources("nvidia-kernel-common-580", **kw)[0] == "systemd unit nvidia-suspend.service"
        assert cm.purge_shared_resources("nvidia-compute-utils-580", **kw)[0] == "user nvidia-persistenced"
        assert cm.purge_shared_resources("old-gone-1", **kw)          # not on the allow-list
        assert cm.purge_shared_resources("plain", **kw) == [] and cm.purge_shared_resources("nopostrm", **kw) == []
        saved = (cm.DPKG_INFO, cm.SYSTEMD_UNIT_DIRS)
        cm.DPKG_INFO, cm.SYSTEMD_UNIT_DIRS = info, (units,)
        text = "".join("rc \t%s\t1\tamd64\n" % n for n in
                       ("nvidia-kernel-common-580", "nvidia-compute-utils-580", "old-gone-1", "plain"))
        text += "ii \tflatpak\t1\tamd64\n"
        try:
            ctx = stub_ctx()
            ctx.dpkg, ctx.kernel_state = cm.parse_dpkg(text), None
            with stub_subprocess(CANNED, which=WHICH):
                found = cm.scan_packages(ctx)
        finally:
            cm.DPKG_INFO, cm.SYSTEMD_UNIT_DIRS = saved
        purge = [f for f in found if f.cmds and "purge" in f.cmds[0] and f.rec == cm.REC]
        assert len(purge) == 1 and purge[0].cmds[0][-1] == "plain", purge[0].cmds
        assert not any("nvidia" in " ".join(f.cmds[0]) for f in found if f.cmds and f.action == cm.ACT_CMD)
        keep = [f for f in found if f.rec == cm.KEEP and "not safe to purge" in f.title]
        assert keep and keep[0].action == cm.ACT_NONE and "nvidia-kernel-common-580" in keep[0].reason
        assert "Assume-Yes=false" in " ".join(purge[0].cmds[0])


def test_b2_clutter_never_removes_git_tracked_files():
    with sandbox() as (T, H):
        repo = H + "/proj/theme"
        write(repo + "/links/a.svg"); write(repo + "/links/._a.svg"); write(repo + "/._b"); write(repo + "/b")
        os.symlink("../missing/target", repo + "/links/broken")
        os.symlink("../missing/target", repo + "/links/untracked-broken")
        for version in (2, 4):
            cm._GIT_CACHE.clear()
            write_git_index(repo, ["links/a.svg", "links/._a.svg", "links/broken", "b"], version)
            assert cm.git_tracked(repo + "/links/._a.svg") and cm.git_tracked(repo + "/links/broken")
            assert not cm.git_tracked(repo + "/._b") and not cm.git_tracked(H + "/other")
        cm._GIT_CACHE.clear()
        write(repo + "/.git/index", "garbage")                       # unreadable index: everything counts as tracked
        assert cm.git_tracked(repo + "/._b")
        cm._GIT_CACHE.clear()
        write_git_index(repo, ["links/a.svg", "links/._a.svg", "links/broken", "b"], 2)
        with stub_subprocess(CANNED, which=WHICH):
            ctx = cm.Ctx(cm.default_opts())
            found = cm.scan_clutter(ctx)
        paths = [p for f in found if f.action in cm.PATH_ACTIONS for p in f.paths]
        assert repo + "/._b" in paths and repo + "/links/._a.svg" not in paths and repo + "/links/broken" not in paths
        info = [f for f in found if "inside git projects" in f.title]
        assert info and info[0].action == cm.ACT_NONE and info[0].rec == cm.KEEP
        # `--clean all` and a hand-made finding must both leave tracked files alone
        tracked = cm.mk("clutter", "x", cm.REV, "r", paths=[repo + "/links/._a.svg"], keep_zero=True)
        with stub_subprocess() as calls, terminal(False):
            cm.execute(stub_ctx(), [tracked], dry_run=False, assume_yes=True)
        assert os.path.exists(repo + "/links/._a.svg") and tracked.status in ("skipped", "failed")
        with stub_subprocess(CANNED, which=WHICH), terminal(False):
            cm.main(["--clean", "all", "-y", "--area", "clutter"])
        assert os.path.lexists(repo + "/links/broken") and os.path.exists(repo + "/links/._a.svg")
        assert not os.path.exists(repo + "/._b")                      # untracked junk is still cleaned


def colima_home(H):
    write(H + "/.colima/default/colima.yaml", "cpu: 6\n")
    for rel in ("_disks/colima/datadisk", "colima/basedisk", "colima/diffdisk"):
        write(H + "/.colima/_lima/" + rel, os.urandom(4096))
    write(H + "/.colima/_lima/colima/serial.log", os.urandom(2_000_000))


def tools(calls):
    return [a for a in calls if os.path.basename(cm._strip_env(a)[0]) in cm.CONTAINER_TOOLS]


def refused(cmd):
    try:
        cm.run(cmd)
    except cm.ScanPurityError:
        return True
    return False


def test_colima_stopped_runs_nothing_and_everything_is_info_only():
    with sandbox() as (T, H):
        colima_home(H)
        which = WHICH + cm.CONTAINER_TOOLS + ("dockerd",)
        with stub_subprocess(CANNED, which=which) as calls, terminal(False):
            ctx = cm.Ctx(cm.default_opts())
            found = cm.scan_all(ctx, quiet=True)["docker"]
            cm.main(["--clean", "all", "-y", "--area", "docker"])
            for bad in (["docker", "system", "df"], ["colima", "status"], ["colima", "version"],
                        ["kubectl", "--context", "colima", "get", "pods"], ["limactl", "list"], ["kind", "get"]):
                assert refused(bad), bad
        assert not tools(calls), tools(calls)
        # Colima stopped: only file sizes (never any docker/colima/kubectl call) plus a note, all information-only
        assert all(f.rec == cm.KEEP and f.action == cm.ACT_NONE for f in found), found
        assert not any(f.title.startswith("Docker ") for f in found), found
        assert (not found) or any("stopped" in f.title for f in found), found
        assert os.path.exists(H + "/.colima/_lima/colima/serial.log")


def test_colima_running_only_reads():
    with sandbox() as (T, H):
        colima_home(H)
        fake_proc(T + "/proc", 101, "limactl", ["limactl", "hostagent", "--pidfile", "/x", "colima"])
        assert list(cm.colima_running()) == ["default"]
        sock = "unix://" + H + "/.colima/default/docker.sock"
        canned = dict(CANNED)
        canned[("docker", "--host")] = (0, "Images|2.0GB|1.0GB (50%)\nBuild Cache|1GB|1GB\n")
        canned[("kubectl", "--context")] = (0, "a\nb\n")
        with stub_subprocess(canned, which=WHICH + cm.CONTAINER_TOOLS) as calls:
            found = cm.scan_docker(stub_ctx())
            for bad in (["docker", "system", "prune"], ["docker", "system", "df"], ["colima", "delete"],
                        ["docker", "--host", sock, "system", "prune"],
                        ["kubectl", "--context", "colima", "delete", "pods"],
                        ["kubectl", "--context", "prod", "get", "pods"],
                        ["kubectl", "--context", "colima", "get", "secrets"]):
                assert refused(bad), bad
        used = tools(calls)
        assert used and all(a[:5] == ["docker", "--host", sock, "system", "df"] or
                            a[:4] == ["kubectl", "--context", "colima", "get"] for a in used), used
        assert any("Kubernetes" in f.title for f in found) and any("images" in f.title for f in found)
        assert all(f.action == cm.ACT_NONE and not f.cmds for f in found)


def test_container_data_is_protected_from_every_area():
    with sandbox() as (T, H):
        roots = (".kube", ".kind", ".minikube", ".colima", ".config/colima", ".lima", ".local/share/lima",
                 ".cache/lima", ".cache/colima")
        for rel in roots:
            write(H + "/" + rel + "/sub/x.log")
            assert not cm.is_safe(H + "/" + rel + "/sub/x.log")[0], rel
        for p in ("/var/lib/docker/x", "/var/lib/containerd/x", "/opt/containerd/x"):
            assert not cm.is_safe(p)[0], p
        item = cm.mk("caches", "c", cm.REC, "r", paths=[H + "/.cache/lima", H + "/.kind/sub"], size=5)
        assert cm.finalize(stub_ctx(), item) is None
        item = cm.mk("dev", "c", cm.REC, "r", size=5, action=cm.ACT_CMD, cmds=[["docker", "system", "prune"]])
        item = cm.finalize(stub_ctx(), item)
        assert item.action == cm.ACT_NONE and not item.cmds and item.rec == cm.KEEP


def test_n1_no_area_removes_git_repositories_or_tracked_files():
    with sandbox() as (T, H):
        app = H + "/code/app"
        write(app + "/package.json", "{}")
        write(app + "/node_modules/dep/index.js")
        write(app + "/pom.xml")
        write(app + "/target/.git", "gitdir: /nowhere\n")
        write(app + "/target/uncommitted.txt")
        write(app + "/.git/HEAD", "ref")
        write_git_index(app, ["node_modules/dep/index.js", "package.json"])
        write(H + "/Downloads/clone/.git/HEAD", "ref")
        write(H + "/Downloads/clone/work.txt")
        write(H + "/.local/share/Trash/files/oldrepo/.git/HEAD", "ref")
        write(H + "/.local/share/Trash/files/plain.txt")
        age(H + "/code", 200)
        age(H + "/Downloads", 200)
        with stub_subprocess(CANNED, which=WHICH), terminal(False):
            cm.main(["--clean", "all", "-y", "--area", "projects,downloads"])
        for p in (app + "/node_modules/dep/index.js", app + "/target/uncommitted.txt",
                  H + "/Downloads/clone/work.txt"):
            assert os.path.exists(p), p
        with stub_subprocess(), terminal(False):
            cm.PHASE = "exec"
            try:
                cm.empty_trash([cm.TRASH_HOME])
            finally:
                cm.PHASE = "scan"
        assert os.path.exists(cm.TRASH_HOME + "/files/oldrepo/.git/HEAD")
        assert not os.path.exists(cm.TRASH_HOME + "/files/plain.txt")
        # bare "dotfiles" repository whose work tree is HOME
        write(H + "/.dotfiles/HEAD", "ref")
        write_git_index(T + "/tmpidx", ["notes/a.txt"])
        shutil.copy(T + "/tmpidx/.git/index", H + "/.dotfiles/index")
        write(H + "/notes/a.txt")
        write(H + "/notes/b.txt")
        cm.clear_git_caches()
        assert cm.git_tracked(H + "/notes/a.txt") and cm.git_tracked(H + "/notes")
        assert not cm.git_tracked(H + "/notes/b.txt")
        # a bare repository (no .git inside) is a repository too, also one nested in a folder
        for d in ("/bare.git", "/stuff/mirror.git"):
            write(H + d + "/HEAD", "ref")
            write(H + d + "/objects/pack/x")
            write(H + d + "/refs/heads/main")
        cm.clear_git_caches()
        assert cm.git_tracked(H + "/bare.git") and cm.git_tracked(H + "/stuff")


def test_n2_removal_scripts_are_an_allow_list():
    with sandbox() as (T, H):
        info = T + "/info"
        bad = ["deb-systemd-helper purge 'gone.service' 'shared.service'", "deb-systemd-helper --user purge 'a.service'",
               'for u in a.service; do deb-systemd-helper purge "$u"; done', "systemctl disable a.service",
               "update-rc.d a remove", "delgroup --system video",
               "update-alternatives --remove-all x-www-browser", "rm -rf /var/lib/shared-thing",
               ". /usr/share/foo/purge-snippet.sh", "if [ -x /bin/true ]; then /bin/true; fi"]
        for i, line in enumerate(bad):
            write(info + "/p%d.postrm" % i, "#!/bin/sh\nset -e\n%s\nexit 0\n" % line)
            assert cm.purge_shared_resources("p%d" % i, info_dir=info), line
        write(info + "/ok.postrm", '#!/bin/sh\n# c\nset -e\ncase "$1" in\n  remove|purge)\n    ;;\n  *)\n'
              '    ;;\nesac\nif [ "$1" = purge ] && [ -e /usr/share/debconf/confmodule ]; then\n'
              '  . /usr/share/debconf/confmodule\n  db_purge\nfi\nexit 0\n')
        assert cm.purge_shared_resources("ok", info_dir=info) == []
        write(info + "/multi:amd64.postrm", "userdel x\n")
        assert cm.purge_shared_resources("multi", info_dir=info)
        assert cm.purge_shared_resources("multi:amd64", info_dir=info)


def test_n3_installed_or_running_kernels_are_never_purged():
    ks = {"running": "7.0.0-44-generic", "installed": ["7.0.0-42-generic", "7.0.0-44-generic"]}
    assert cm.kernel_in_use("linux-image-7.0.0-44-generic", ks)
    assert cm.kernel_in_use("linux-hwe-7.0-headers-7.0.0-42", ks)
    assert not cm.kernel_in_use("linux-image-7.0.0-28-generic", ks)
    assert cm.kernel_in_use("linux-image-7.0.0-28-generic", None) and not cm.kernel_in_use("plain", None)
    with sandbox() as (T, H):
        ctx = stub_ctx()
        ctx.kernel_state = ks
        ctx.dpkg = cm.parse_dpkg("rc \tlinux-modules-7.0.0-44-generic\t1\tamd64\nrc \tplain\t1\tamd64\n")
        saved, cm.DPKG_INFO = cm.DPKG_INFO, T
        try:
            with stub_subprocess(CANNED, which=WHICH):
                found = cm.scan_packages(ctx)
        finally:
            cm.DPKG_INFO = saved
        purge = [f for f in found if f.cmds and "purge" in f.cmds[0] and f.title.startswith("Settings")]
        assert purge[0].cmds[0][-1] == "plain" and "linux-modules" not in " ".join(purge[0].cmds[0])


def test_duplicate_packages():
    with sandbox() as (T, H):
        apps = T + "/applications"
        write(apps + "/brave-browser.desktop", "[Desktop Entry]\nName=Brave\nExec=brave\n")
        write(apps + "/localsend.desktop", "[Desktop Entry]\nName=LocalSend\nExec=localsend\n")
        for n in ("jdk-17", "jdk-21"):
            write(H + "/.jdks/%s/bin/javac" % n)
            write(H + "/.jdks/%s/release" % n, 'JAVA_VERSION="%s"\n' % n[4:])
        os.symlink(H + "/.jdks/jdk-21", H + "/.jdks/current")
        write(T + "/proc/driver/nvidia/version", "NVRM version: NVIDIA UNIX Open Kernel Module  620.73.04  Release\n")
        write(H + "/Downloads/tool.deb")
        ctx = stub_ctx()
        ctx.flatpak = {"com.brave.Browser": {"name": "Brave", "inst": {"system"}},
                       "org.localsend.localsend_app": {"name": "LocalSend", "inst": {"user", "system"}},
                       "org.kde.kweather": {"name": "Weather", "inst": {"system"}}}
        ctx.dpkg = cm.parse_dpkg("".join("ii \t%s\t2.0\tamd64\n" % n for n in (
            "brave-browser", "tool", "nvidia-driver-615-open", "nvidia-driver-620-open", "gnome-weather")))
        canned = dict(CANNED)
        canned[("dpkg-query", "-S")] = (0, "brave-browser: %s/brave-browser.desktop\n" % apps)
        canned[("dpkg-query", "-W")] = (0, "1000")
        canned[("apt-get", "-s", "remove", "brave-browser")] = (0, "Remv brave-browser [2.0]\n")
        canned[("dpkg-deb", "-f")] = (0, "Package: tool\nVersion: 2.0\n")
        saved = (cm.DEB_APP_DIRS, cm.JDK_GLOBS)
        cm.DEB_APP_DIRS, cm.JDK_GLOBS = [apps], ["~/.jdks/*"]
        try:
            with stub_subprocess(canned, which=WHICH):
                found = cm.scan_duppkgs(ctx)
            assert all(f.rec in (cm.REV, cm.KEEP) for f in found)
            assert not [f for f in found if "kweather" in f.title]
            brave = [f for f in found if f.group == "app:com.brave.Browser"]
            assert len(brave) == 2 and all(f.copies == 2 and f.rec == cm.REV for f in brave)
            assert ["apt-get", "remove"] + cm.APT_ASK + ["brave-browser"] in [f.cmds[0] for f in brave]
            ls = [f for f in found if f.group == "app:org.localsend.localsend_app"]
            assert sorted(f.cmds[0][2] for f in ls) == ["--system", "--user"]
            assert not any("--delete-data" in x or "-y" in x for f in found for x in f.cmds)
            assert [f for f in found if f.title.startswith("Installer") and f.action == cm.ACT_TRASH]
            drv = [f for f in found if "NVIDIA" in f.title][0]
            assert drv.action == cm.ACT_NONE and "620.73.04" in drv.reason and "Additional Drivers" in drv.impact
            jdk = [f for f in found if "JDKs" in f.title][0]
            assert jdk.title.startswith("2 ") and jdk.action == cm.ACT_NONE and "current" in jdk.reason
            assert all(cm.clean_all_excluded(f) for f in found if f.action != cm.ACT_NONE)
            # a removal that drags something else along is information only
            canned[("apt-get", "-s", "remove", "brave-browser")] = (0, "Remv brave-browser [2]\nRemv ubuntu-desktop [1]\n")
            with stub_subprocess(canned, which=WHICH):
                again = cm.scan_duppkgs(ctx)
            deb = [f for f in again if f.title.startswith("brave-browser:")][0]
            assert deb.rec == cm.KEEP and deb.action == cm.ACT_NONE and "ubuntu-desktop" in deb.reason
            # selecting every copy removes none of them
            with stub_subprocess() as calls, terminal(True, ["y"]) as out:
                cm.execute(ctx, ls, dry_run=True)
            assert all(f.status == "skipped" for f in ls) and not [a for a in calls if "uninstall" in a]
        finally:
            cm.DEB_APP_DIRS, cm.JDK_GLOBS = saved


def test_review_and_find_keys():
    with sandbox() as (T, H):
        write(H + "/Downloads/course/big.iso", os.urandom(50000))
        write(H + "/Downloads/course/small.txt")
        write(H + "/.cache/x/blob", os.urandom(5000))
        res = {"downloads": [cm.mk("downloads", "Old download: course", cm.REV, "not touched for 90 days",
                                   paths=[H + "/Downloads/course"], action=cm.ACT_TRASH),
                             cm.mk("downloads", "A cache", cm.REC, "r", paths=[H + "/.cache/x"])]}
        with stub_subprocess(which=("xdg-open",)) as calls:
            with terminal(True, ["o 1", "v 2", "", "o 2", "b"]) as out:
                cm.area_view(stub_ctx(), res, "downloads", {"dry": True})
        text = out.getvalue()
        assert [f.rec for f in res["downloads"]] == [cm.REC, cm.REV]
        assert text.index("RECOMMENDED  ") < text.index("v N = review") and "r cleans these" in text
        assert "works on REVIEW items only" in text
        assert "big.iso" in text and time.strftime("%Y-%m-%d") in text and "not touched for 90 days" in text
        assert text.index("big.iso") < text.index("small.txt")
        assert H + "/Downloads/course" in text
        assert ["xdg-open", H + "/Downloads"] in calls and len(calls) == 1, calls
        # a command item never lists its whole location folder as if it were being removed
        write(H + "/src/linux-headers-keep/f")
        cmd = cm.mk("packages", "headers", cm.REV, "r", size=5, action=cm.ACT_CMD, location=H + "/src",
                    cmds=[["apt-get", "purge", "linux-headers-old"]])
        with terminal(True) as out:
            cm.review_finding(1, cmd)
        assert "linux-headers-keep" not in out.getvalue() and "linux-headers-old" in out.getvalue()


def test_small_fixes_trash_dates_and_declined_commands():
    with sandbox() as (T, H):
        files, info = cm.TRASH_HOME + "/files", cm.TRASH_HOME + "/info"
        for name, when, days in (("oldfile", "2026-12-17T10:00:00", 400), ("newfile", "2020-01-01T10:00:00", 0)):
            write(files + "/" + name)
            age(files + "/" + name, days)
            write(info + "/%s.trashinfo" % name, "[Trash Info]\nPath=/x\nDeletionDate=%s\n" % when)
        why = cm.scan_trash(stub_ctx())[0].reason
        assert why.index("oldfile") < why.index("newfile"), why
        item = cm.mk("duppkgs", "x", cm.REV, "r", size=10**9, action=cm.ACT_CMD, interactive=True,
                     cmds=[["flatpak", "uninstall", "--user", "a.b"]])
        saved, cm.disk_free = cm.disk_free, lambda: (0, 0)
        cm.PHASE = "exec"            # sandbox() restores it; every program is stubbed
        try:
            with stub_subprocess({("flatpak", "uninstall"): (0, "")}), terminal(True):
                assert cm.Executor(stub_ctx(), False)._commands(item)[0] == 0
        finally:
            cm.disk_free = saved


def test_b3_colima_is_information_only():
    with sandbox() as (T, H):
        colima_home(H)
        fake_proc(T + "/proc", 101, "limactl", ["limactl", "hostagent", "--pidfile", "/x", "colima"])
        with stub_subprocess(CANNED, which=WHICH + ("colima",)):
            found = cm.scan_docker(stub_ctx())
        for start in ("Colima container data disk", "Colima VM"):
            item = [f for f in found if f.title.startswith(start)][0]
            assert item.rec == cm.KEEP and item.action == cm.ACT_NONE and not item.cmds
        assert not any("--force" in str(f.cmds) + f.reason + f.impact for f in found)
        cmd = cm.mk("docker", "c", cm.KEEP, "r", size=1, action=cm.ACT_CMD, cmds=[["colima", "delete"]])
        with stub_subprocess() as calls, terminal(True):
            cm.PHASE = "exec"
            try:
                assert cm.Executor(stub_ctx(), False)._commands(cmd)[1] == 1
            finally:
                cm.PHASE = "scan"
        assert calls == []


def test_h1_ignore_entries_protect_folders_containing_a_match():
    with sandbox() as (T, H):
        d = H + "/Downloads/oldcourse"
        write(d + "/disk.iso"); write(d + "/important-notes.txt"); write(H + "/Downloads/plain/x")
        for pats in (["*.iso"], ["important-notes"], ["~/Downloads/oldcourse/deep/*.txt"]):
            write(d + "/deep/n.txt")
            assert cm.is_protected(d, pats), pats
            assert not cm.is_protected(H + "/Downloads/plain", pats)
        assert cm.is_ignored(d, ["~/Downloads/oldcourse/deep/*.txt"])       # glob protects its parents
        old = cm.IGNORE_WALK_BUDGET
        cm.IGNORE_WALK_BUDGET = 1
        try:
            assert cm.is_protected(d, ["zzz-no-match"])                   # too big to check: refuse
        finally:
            cm.IGNORE_WALK_BUDGET = old
        ctx = stub_ctx()
        ctx.ignore = ["*.iso"]
        item = cm.mk("downloads", "Old download: oldcourse", cm.REV, "r", paths=[d, H + "/Downloads/plain"],
                     action=cm.ACT_TRASH)
        assert cm.finalize(ctx, item).paths == [H + "/Downloads/plain"]
        item = cm.mk("downloads", "Old download", cm.REV, "r", paths=[d], action=cm.ACT_TRASH)
        with stub_subprocess() as calls, terminal(False):
            cm.execute(ctx, [item], dry_run=False, assume_yes=True)
        assert os.path.exists(d + "/disk.iso") and not os.path.exists(cm.TRASH_HOME + "/files/oldcourse")


def test_h2_x_never_writes_a_broad_parent():
    with sandbox() as (T, H):
        small = cm.mk("caches", "Other small caches", cm.REC, "r", paths=[H + "/.cache/a", H + "/.cache/b"],
                      location=H + "/.cache", size=5)
        assert cm.ignore_candidates(small) == [H + "/.cache/a", H + "/.cache/b"]
        gpu = cm.mk("caches", "GPU shader caches", cm.REC, "r", paths=[], location=H + "/.cache", size=5)
        assert cm.ignore_candidates(gpu) == []
        assert cm.ignore_candidates(cm.mk("x", "cmd", cm.REC, "r", size=1, location="/boot")) == []
        dup = cm.mk("dupes", "Duplicate x2: f", cm.REV, "r", paths=[H + "/b/f"], location=H + "/a/f", size=5)
        assert cm.ignore_candidates(dup) == [H + "/b/f"]
        for p in ("a", "b"):
            write(H + "/.cache/" + p + "/blob", os.urandom(2000))
        res = {"caches": [small]}
        with stub_subprocess(CANNED, which=WHICH):
            with terminal(True, ["2", "x 1", "1", "b", "q"]):
                cm.interactive(cm.default_opts(dry_run=True, area=None))
        lines = open(cm.IGNORE_FILE).read().splitlines() if os.path.exists(cm.IGNORE_FILE) else []
        assert "~/.cache" not in lines and "~/.cache/" not in lines, lines


def test_h3_clean_all_leaves_personal_files_and_trash_alone():
    with sandbox() as (T, H):
        write(H + "/.local/share/Trash/files/precious.txt", "p")
        write(H + "/.local/share/Trash/info/precious.txt.trashinfo", "[Trash Info]\n")
        found = cm.scan_trash(stub_ctx())
        assert found[0].rec == cm.REV and "precious.txt" in found[0].reason
        music = cm.mk("large", "Large file: song", cm.REV, "r", paths=[H + "/Music/s.flac"], action=cm.ACT_TRASH)
        dupe = cm.mk("dupes", "Duplicate", cm.REV, "r", paths=[H + "/Downloads/d"], action=cm.ACT_TRASH)
        doc = cm.mk("clutter", "Old", cm.REV, "r", paths=[H + "/Documents/x/y"], action=cm.ACT_TRASH)
        lms = cm.mk("dev", "LM Studio model: m", cm.REV, "r",
                    paths=[H + "/.lmstudio/models/p/m"], action=cm.ACT_TRASH)
        ok = cm.mk("downloads", "Old download", cm.REV, "r", paths=[H + "/Downloads/z"], action=cm.ACT_TRASH)
        for f in (found[0], music, dupe, doc, lms):
            assert cm.clean_all_excluded(f), f.title
        assert cm.clean_all_excluded(ok) == ""
        write(H + "/Music/s.flac", "m"); write(H + "/Downloads/z", "z" * 100)
        age(H + "/Downloads/z", 400)
        with stub_subprocess(CANNED, which=WHICH), terminal(False) as out:
            cm.main(["--clean", "all", "-y", "--area", "trash,large,dupes"])
        assert os.path.exists(H + "/.local/share/Trash/files/precious.txt") and os.path.exists(H + "/Music/s.flac")


def test_medium_fixes_m1_to_m4():
    with sandbox() as (T, H):
        # M1: evolution-data-server's cache is never offered
        write(H + "/.cache/evolution/calendar/cache.db", os.urandom(3_000_000))
        write(H + "/.cache/someapp/blob", os.urandom(3_000_000))
        with stub_subprocess(CANNED, which=WHICH):
            ctx = cm.Ctx(cm.default_opts())
            res = cm.scan_all(ctx, {"caches"}, quiet=True)
        assert not any(p.startswith(H + "/.cache/evolution") for f in all_findings(res) for p in f.paths)
        # M2: only real kernel versions are removable module folders
        saved = cm.CTX_KERNEL
        cm.CTX_KERNEL = ("7.0.0-44-generic", {"7.0.0-44-generic"})
        try:
            assert not cm._modules_dir_removable("kernel") and not cm._modules_dir_removable("updates")
            assert cm._modules_dir_removable("6.8.0-94-generic")
        finally:
            cm.CTX_KERNEL = saved
        # M3: a profile written recently is "in use", not a leftover
        prof = H + "/.config/BraveSoftware/Brave-Browser"
        write(prof + "/Default/History", "h")
        f = cm._leftover_browser(stub_ctx(), "Brave", [], [prof], prof)
        assert "in use" in f[0].title and f[0].action == cm.ACT_NONE and "leftover" not in f[0].title
        age(prof, 200)
        f = cm._leftover_browser(stub_ctx(), "Brave", [], [prof], prof)
        assert "leftover profile" in f[0].title
        # M4: a downloaded folder with a kubeconfig is flagged
        write(H + "/Downloads/k8s/kubeconfig", "apiVersion: v1")
        age(H + "/Downloads/k8s", 400)
        item = cm._download_finding(stub_ctx(), H + "/Downloads/k8s", {}, set())
        assert item and "information only" in item.reason and item.rec == cm.KEEP and item.action == cm.ACT_NONE
        write(H + "/Downloads/keys/id_rsa", "k")
        age(H + "/Downloads/keys", 400)
        other = cm._download_finding(stub_ctx(), H + "/Downloads/keys", {}, set())
        assert other and "key/login files" in other.reason and other.rec == cm.REV
        assert cm.contains_credentials(H + "/Downloads/k8s")


def test_r1_hyphenated_kernel_flavours_are_never_purged():
    v = "7.0.0-44-generic-64k"
    ks = {"running": v, "installed": [v]}
    with sandbox() as (T, H):
        ctx = stub_ctx()
        ctx.kernel_state = ks
        names = ("linux-image-" + v, "linux-image-unsigned-" + v, "linux-image-unversioned", "plain")
        ctx.dpkg = cm.parse_dpkg("".join("rc \t%s\t1\tamd64\n" % n for n in names))
        write(T + "/linux-image-unversioned.postrm", "version=%s\n" % v)      # only the script names it
        saved, cm.DPKG_INFO = cm.DPKG_INFO, T
        try:
            with stub_subprocess(CANNED, which=WHICH):
                found = cm.scan_packages(ctx)
        finally:
            cm.DPKG_INFO = saved
        purge = [f for f in found if f.cmds and f.title.startswith("Settings")]
        assert purge[0].cmds[0][-1] == "plain" and "linux-" not in " ".join(purge[0].cmds[0])
        keep = [f for f in found if f.rec == cm.KEEP and "not safe to purge" in f.title][0]
        assert all(n in keep.reason for n in names[:3])
        assert cm.purge_shared_resources("plain", info_dir=T + "/missing")   # unreadable: fail closed


def test_r2_two_picks_never_remove_every_copy():
    with sandbox() as (T, H):
        ctx = stub_ctx()
        a, b = [cm._dup_flatpak("org.a.App", inst, "app:org.a.App", 2, "other") for inst in ("system", "user")]
        with stub_subprocess(), terminal(True):
            cm.execute(ctx, [a], dry_run=True)
            cm.execute(ctx, [b], dry_run=True)
        assert a.status == "dry" and b.status == "skipped", (a.status, b.status)


def test_r3_git_tracked_through_a_symlinked_parent():
    with sandbox() as (T, H):
        write(H + "/repo/sub/target/T.class")
        write(H + "/repo/sub/other/x")
        write_git_index(H + "/repo", ["sub/target/T.class"])
        os.symlink(H + "/repo/sub", H + "/link")
        assert cm.git_tracked(H + "/link/target") and cm.git_tracked(H + "/link/target/T.class")
        assert not cm.git_tracked(H + "/link/other")


def test_small_leftovers_are_review_only():
    with sandbox() as (T, H):
        dirs = [".config/tinygone", ".config/libvirt", ".config/jgit", ".local/share/gstreamer-1.0",
                ".local/share/opentui", ".config/freshgone", ".config/keysgone"]
        for d in dirs:
            write(os.path.join(H, d, "credentials.json" if d.endswith("keysgone") else "f"))
            if not d.endswith("freshgone"):
                age(os.path.join(H, d), 90)
        ctx = stub_ctx()
        ctx.apps = type("Apps", (), {"names": {}, "owner": staticmethod(lambda n: "orphan")})()
        found = [f for f in cm.scan_leftovers(ctx) if f.paths[0].startswith((H + "/.config/", H + "/.local/share/"))
                 and os.path.basename(f.paths[0]) in {os.path.basename(d) for d in dirs}]
        assert [f.paths[0] for f in found] == [H + "/.config/tinygone"], [f.paths for f in found]
        assert found[0].rec == cm.REV and found[0].action == cm.ACT_TRASH


# ------------------------------------------------------------------ installed applications

DEMO_PKGS = {  # package: (priority, essential, packages apt would remove with it)
    "demo": ("optional", "no", ["demo"]), "metaapp": ("optional", "no", ["metaapp", "zorin-os-desktop"]),
    "ess": ("optional", "yes", ["ess"]), "prio": ("important", "no", ["prio"]),
    "runner": ("optional", "no", ["runner"]), "term": ("optional", "no", ["term"]),
    "writer": ("optional", "no", ["writer"]), "calc": ("optional", "no", ["calc"]),
    "claude-desktop": ("optional", "no", ["claude-desktop"]), "python3-tool": ("optional", "no", ["python3-tool"]),
    "zorin-os-desktop": ("optional", "no", ["zorin-os-desktop"]),
}
FLAT = "org.example.Flat"


def desktop_entry(path, name, exec_line, extra=""):
    write(path, "[Desktop Entry]\nType=Application\nName=%s\nExec=%s\n%s" % (name, exec_line, extra))


@contextlib.contextmanager
def apps_machine(**stub):
    """A fake machine with apt, flatpak and hand-installed apps. `state` is what is installed now."""
    saved = (cm.APP_DESKTOP_DIRS, cm.APP_FLATPAK_EXPORTS, cm.APP_OPT_DIR, cm.APP_SYSTEM_BIN, cm.DPKG_INFO,
             cm.APT_LOCKS, cm.APP_LOCAL_ROOT, cm.APP_EXEC_DIRS, cm.APP_SYSTEM_ROOTS, cm.APP_FLATPAK_OVERRIDES)
    with sandbox() as (T, H):
        apps = T + "/usr/applications"
        cm.APP_DESKTOP_DIRS, cm.APP_OPT_DIR, cm.APP_SYSTEM_BIN = [apps], T + "/opt", T + "/usr/localbin"
        cm.APP_FLATPAK_EXPORTS, cm.DPKG_INFO = T + "/fp-exports", T + "/dpkg-info"
        cm.APT_LOCKS = [write(T + "/dpkg-lock")]
        cm.APP_LOCAL_ROOT, cm.APP_EXEC_DIRS = T + "/usr/local", [T + "/usr/bin"]
        cm.APP_SYSTEM_ROOTS = [T + "/etc", T + "/varlib", T + "/varcache", T + "/varlog"]
        cm.APP_FLATPAK_OVERRIDES = T + "/fp-overrides"
        mkdirs(apps, cm.APP_OPT_DIR, cm.APP_SYSTEM_BIN, cm.DPKG_INFO)
        desktop_entry(apps + "/demo.desktop", "Demo", "demo %U", "StartupWMClass=DemoWM\n")
        for pkg, name, extra in (("metaapp", "Meta", ""), ("ess", "Ess", ""), ("prio", "Prio", ""),
                                 ("runner", "Runner", ""), ("term", "Term", "Categories=System;TerminalEmulator;\n"),
                                 ("claude-desktop", "Claude", ""), ("python3-tool", "PyTool", "")):
            desktop_entry("%s/%s.desktop" % (apps, pkg), name, pkg, extra)
        desktop_entry(apps + "/writer.desktop", "Writer", "suite --writer")
        desktop_entry(apps + "/calc.desktop", "Calc", "env A=1 suite --calc")
        desktop_entry(apps + "/hidden.desktop", "Hidden", "demo", "NoDisplay=true\n")
        desktop_entry(apps + "/handmade.desktop", "Hand Made", cm.APP_OPT_DIR + "/handmade/run.sh")
        write(cm.APP_OPT_DIR + "/handmade/run.sh")
        write(H + "/.local/bin/kubectl")
        fake_proc(T + "/proc", 100, "runner", "runner", "/usr/bin/runner")
        for rel in (".config/demo/settings", ".config/demo-extra/f", ".config/dem/f", ".config/mydemo/f",
                    ".cache/DemoWM/f", ".demo/f", ".local/share/demo/Login Data", ".config/suite/f",
                    ".config/handmade/f", ".config/autostart/demo.desktop", ".claude/history",
                    ".config/Claude/f", ".var/app/%s/data/f" % FLAT, ".config/Flat/f", "Documents/demo/thesis"):
            write(os.path.join(H, rel), "")        # empty files are disposable: these flows run without a question
        state = {"pkgs": set(DEMO_PKGS), "flat": True, "ran": [], "extra": {}}

        def owners():
            return "".join("%s: %s/%s.desktop\n" % (p, apps, p) for p in DEMO_PKGS)

        def canned():
            c = {("dpkg-query",): (0, "ii \tdemo\t1.0\tamd64\n"),
                 ("dpkg-query", "-S"): (1, owners()), ("flatpak", "ps"): (0, ""),
                 ("dpkg-query", "-S", "/usr/bin/runner"): (0, "runner: /usr/bin/runner\n"),
                 ("dpkg-query", "-W", cm.APP_DPKG_FMT): (0, "".join(
                     "ii \t%s\t1.0\t100\t%s\t%s\tno\t%s\n" % (p, pr, es, p)
                     for p, (pr, es, _) in DEMO_PKGS.items() if p in state["pkgs"])),
                 tuple(cm.FLATPAK_VERSION_CMD): (0, FLAT + "\t2.0\tuser\n" if state["flat"] else ""),
                 ("flatpak", "list", "--app", "--columns=application,name,installation"):
                     (0, FLAT + "\tFlat\tuser\n" if state["flat"] else "")}
            for p, (_, _, removed) in DEMO_PKGS.items():
                out = "".join("Remv %s [1.0]\n" % r for r in removed)
                c[("apt-get", "-s", "purge", p)] = (0, out.replace("Remv", "Purg"))
                c[("dpkg-query", "-W", "-f=${db:Status-Abbrev}", p)] = \
                    (0, "ii ") if p in state["pkgs"] else (1, "")
            c.update(state["extra"])
            return c

        table = canned()
        stub.setdefault("which", ("flatpak",))
        with stub_subprocess(table, **stub) as calls:
            def refresh():
                table.clear()
                table.update(canned())
            state.update(calls=calls, refresh=refresh)
            try:
                yield T, H, state
            finally:
                (cm.APP_DESKTOP_DIRS, cm.APP_FLATPAK_EXPORTS, cm.APP_OPT_DIR, cm.APP_SYSTEM_BIN, cm.DPKG_INFO,
                 cm.APT_LOCKS, cm.APP_LOCAL_ROOT, cm.APP_EXEC_DIRS, cm.APP_SYSTEM_ROOTS,
                 cm.APP_FLATPAK_OVERRIDES) = saved


def apps_ctx(**opts):
    ctx = stub_ctx(**opts)
    ctx.refresh_running()
    ctx.flatpak = cm.flatpak_list_apps()
    return ctx


def inventory(ctx):
    return {a.name: a for a in cm.apps_inventory(ctx)}


def a_flatpak_uninstall(cmd):
    return "uninstall" in cmd and "--unused" not in cmd


def fake_uninstall(state, succeed=True):
    """Stands in for the terminal command: record it, and really 'remove' the package when told to."""
    def run_tty(cmd, interactive):
        state["ran"].append(list(cmd))
        assert interactive
        if succeed:
            if "rm" in cmd:
                shutil.rmtree(cmd[-1])
            elif "flatpak" in cmd:
                if a_flatpak_uninstall(cmd):
                    state["flat"] = False
            else:
                state["pkgs"] -= set(cmd)
            state["refresh"]()
        return 0
    return run_tty


def uninstall(ctx, state, name, answers, dry=False, succeed=True, tty=True):
    saved = cm._run_tty
    cm._run_tty = fake_uninstall(state, succeed)
    try:
        app = inventory(ctx)[name]
        with terminal(tty, answers) as out:
            changed = cm.uninstall_app(ctx, ctx.opts, 1, app, dry)
        return changed, out.getvalue()
    finally:
        cm._run_tty = saved


def test_apps_refusals():
    with apps_machine() as (T, H, st):
        apps = inventory(apps_ctx())
        assert "Hidden" not in apps and {"Demo", "Flat", "Hand Made", "kubectl"} <= set(apps), sorted(apps)
        why = {n: a.blocked for n, a in apps.items()}
        assert "would also remove: zorin-os-desktop" in why["Meta"], why["Meta"]
        assert "essential" in why["Ess"] and "important" in why["Prio"]
        assert "running" in why["Runner"] and apps["Runner"].running
        assert "terminal" in why["Term"] and why["PyTool"]
        assert "container" in why["kubectl"]
        assert why["Demo"] == why["Flat"] == why["Writer"] == why["Claude"] == "", why
        assert apps["Hand Made"].source == "manual" and apps["Hand Made"].status() == "manual"
        assert any("sudo rm -rf" in c and c.endswith("/opt/handmade") for c in apps["Hand Made"].manual_cmds)
        # a refused or hand-installed app never gets as far as the name prompt
        for name in ("Meta", "Ess", "Runner", "Hand Made", "kubectl"):
            changed, out = uninstall(apps_ctx(), st, name, [])
            assert not changed and "type the app" not in out and not st["ran"], (name, out)
        # apt that would install something instead
        DEMO_PKGS["demo"][2].append("replacement")
        try:
            st["refresh"]()
            assert inventory(apps_ctx())["Demo"].blocked
        finally:
            DEMO_PKGS["demo"][2].remove("replacement")


def test_apps_data_is_matched_by_exact_name_only():
    with apps_machine() as (T, H, st):
        apps = inventory(apps_ctx())
        data = {d.path[len(H) + 1:]: d for d in apps["Demo"].data}
        assert set(data) == {".config/demo", ".cache/DemoWM", ".demo", ".local/share/demo",
                             ".config/autostart/demo.desktop", ".config/demo-extra"}, sorted(data)
        # Exec and StartupWMClass words (DemoWM) are not the app's own name: offered, never selected
        assert {r for r, d in data.items() if d.selected} == set(data) - {".config/demo-extra", ".cache/DemoWM"}
        assert data[".cache/DemoWM"].addable and "similar" in data[".cache/DemoWM"].why
        assert data[".local/share/demo"].logins and not data[".local/share/demo"].asks()
        assert data[".config/demo-extra"].addable and "similar" in data[".config/demo-extra"].why
        # the same program name behind two apps: shared, so neither selects it
        for name in ("Writer", "Calc"):
            d = {x.path[len(H) + 1:]: x for x in apps[name].data}.get(".config/suite")
            assert d is None or (not d.selected and d.shared), d      # an Exec word two apps share: not offered
        claude = {d.path[len(H) + 1:]: d for d in apps["Claude"].data}
        assert claude[".claude"].stays and claude[".config/Claude"].stays
        assert not any(d.selected for d in claude.values())
        flat = {d.path[len(H) + 1:]: d for d in apps["Flat"].data}
        assert flat[".var/app/" + FLAT].selected and set(flat) == {".var/app/" + FLAT, ".config/Flat"}
        assert not flat[".config/Flat"].selected and flat[".config/Flat"].addable
        assert not any(d.selected for d in apps["Hand Made"].data)
        # an app that keeps your own work in its data folder
        cm.APP_DATA_HOLDS_WORK[FLAT] = "may hold your notes"
        try:
            d = [x for x in inventory(apps_ctx())["Flat"].data if x.path.endswith(FLAT)][0]
            assert d.asks() and d.work == "may hold your notes"
        finally:
            del cm.APP_DATA_HOLDS_WORK[FLAT]


def test_apps_uninstall_needs_the_typed_name():
    with apps_machine() as (T, H, st):
        before = snapshot(H, skip=[H + "/.local/state"])
        for answer in ("", "y", "demo", "Dem"):
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", answer])
            assert not changed and not st["ran"] and "nothing was changed" in out, (answer, out)
        assert snapshot(H, skip=[H + "/.local/state"]) == before
        # no terminal, or -y: not even the question
        for kw, tty in (({}, False), ({"yes": True}, True)):
            changed, out = uninstall(apps_ctx(**kw), st, "Flat", [], tty=tty)
            assert not changed and not st["ran"], out
        # a declined / failed uninstall (exit code 0 but still installed) keeps the data
        changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat"], succeed=False)
        assert st["ran"] == [["flatpak", "uninstall", "--user", FLAT]], st["ran"]
        assert os.path.isdir(H + "/.var/app/" + FLAT) and "not confirmed uninstalled" in out, out
        # typed name: flatpak without --delete-data, then the data is deleted for good (not to the Trash)
        del st["ran"][:]
        changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", ""])
        assert "permanently" in out and "cannot be undone" in out, out
        assert changed and st["ran"] == [["flatpak", "uninstall", "--user", FLAT]], (st["ran"], out)
        assert not os.path.exists(H + "/.var/app/" + FLAT)
        assert not os.path.exists(H + "/.local/share/Trash/files/" + FLAT)
        assert os.path.exists(H + "/.config/Flat/f")


def test_apps_apt_purge_then_only_selected_data():
    with apps_machine(allow_sudo=True) as (T, H, st):
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
        assert changed, out
        assert st["ran"] == [["sudo", "--", "apt-get", "purge"] + cm.APT_ASK + cm.APP_APT_OPTS + ["demo"]], st["ran"]
        for gone in (".config/demo", ".demo", ".config/autostart/demo.desktop", ".local/share/demo"):
            assert not os.path.lexists(os.path.join(H, gone)), gone
        for kept in (".cache/DemoWM", ".config/demo-extra/f", ".config/dem/f", ".config/mydemo/f", ".config/suite/f", "Documents/demo/thesis", ".claude/history"):
            assert os.path.exists(os.path.join(H, kept)), kept
    with apps_machine(allow_sudo=True) as (T, H, st):    # "no" to administrator rights: nothing at all
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "n"])
        assert not st["ran"] and os.path.isdir(H + "/.config/demo"), out


def test_apps_dry_run_changes_nothing():
    with apps_machine() as (T, H, st):
        before = snapshot(H, skip=[H + "/.local/state"])
        for name in ("Demo", "Flat"):
            changed, out = uninstall(apps_ctx(), st, name, [], dry=True)
            assert not changed and "DRY-RUN" in out and "would" in out and not st["ran"], out
        assert snapshot(H, skip=[H + "/.local/state"]) == before
        assert not any(c[0] == "sudo" or "uninstall" in c or ("apt-get" in c[0] and "-s" not in c)
                       for c in st["calls"]), st["calls"]


def test_apps_unknown_removal_script_is_not_offered():
    with apps_machine() as (T, H, st):
        for kind in ("postrm", "prerm"):
            path = write(cm.DPKG_INFO + "/demo." + kind, "#!/bin/sh\nset -e\nexit 0\n")
            assert not inventory(apps_ctx())["Demo"].blocked
            write(path, "#!/bin/sh\nrm -rf /var/lib/demo\n")
            a = inventory(apps_ctx())["Demo"]
            assert "unrecognised" in a.blocked and "rm -rf" in a.blocked and kind in a.blocked, a.blocked
            changed, out = uninstall(apps_ctx(), st, "Demo", [])
            assert not changed and not st["ran"], out
            os.unlink(path)


def test_apps_are_unreachable_from_clean_and_list_apps_only_reads():
    with apps_machine() as (T, H, st):
        assert not any(k == "apps" for k, _, _ in cm.AREAS)
        before = snapshot(H, skip=[H + "/.local/state"])
        with terminal(False) as out:
            assert cm.main(["--list-apps", "--clean", "all", "--yes", "--no-color"]) == 0
        text = out.getvalue()
        assert "Demo" in text and "removable" in text and "protected: essential" in text, text
        assert snapshot(H, skip=[H + "/.local/state"]) == before and cm.PHASE == "scan"
        saved = (cm.apps_inventory, cm.uninstall_app)

        def boom(*a, **k):
            raise AssertionError("the uninstaller was reached from --clean")
        cm.apps_inventory = cm.uninstall_app = boom
        try:
            for how in ("recommended", "all"):
                with terminal(False):
                    assert cm.main(["--clean", how, "--yes", "--no-color"]) == 0
        finally:
            cm.apps_inventory, cm.uninstall_app = saved
        assert os.path.isdir(H + "/.config/demo")
        assert not any("uninstall" in c or (("purge" in c or "remove" in c) and "-s" not in c)
                       for c in st["calls"]), [c[:4] for c in st["calls"]]


def test_apps_menu_review_filter_and_back():
    with apps_machine() as (T, H, st):
        ctx = apps_ctx()
        num = [a.name for a in cm.apps_inventory(ctx)].index("Demo") + 1
        with terminal(True, ["/demo", "v %d" % num, "", "r 999", "/", "b"]) as out:
            assert cm.apps_view(ctx, ctx.opts, {"dry": True}) is False
        text = out.getvalue()
        assert "shown for 'demo'" in text and "~/.config/demo" in text and "[x]" in text, text
        assert not st["ran"]


def test_apps_similar_names_code_vs_codex_and_added_items():
    assert not cm._is_similar(".codex", {"code"}) and not cm._is_similar("mydemo", {"demo"})
    assert cm._is_similar(".stacher", {"stacher7"}) and cm._is_similar("demo-extra", {"demo"})
    with apps_machine(allow_sudo=True) as (T, H, st):
        write(H + "/.codex/history")
        write(H + "/.config/code/f")
        desktop_entry(cm.APP_DESKTOP_DIRS[0] + "/demo.desktop", "Demo", "code %U")
        demo = inventory(apps_ctx())["Demo"]
        rel = {d.path[len(H) + 1:]: d for d in demo.data}
        assert ".config/code" in rel and ".codex" not in rel, sorted(rel)
        # "+1" adds the similar folder; it then goes with the rest
        write(H + "/.config/demo-extra/f", "notes")
        addable = [d.path for d in inventory(apps_ctx())["Demo"].data if d.addable]
        assert H + "/.config/demo-extra" in addable
        pick = str(addable.index(H + "/.config/demo-extra") + 1)
        changed, out = uninstall(apps_ctx(), st, "Demo", [pick, "Demo", "y", "d", ""])
        assert changed and not os.path.exists(H + "/.config/demo-extra") and os.path.exists(H + "/.codex/history"), out
        assert "you added it yourself" in out and "permanently" in out, out


def test_apps_user_files_and_keys_need_an_explicit_choice():
    def plant(H):
        write(H + "/.config/demo/a/b/c/d/credentials-config.json")
        return [write(H + "/.config/demo/x/Scripts/a.sql", "select 1"), write(H + "/.config/demo/a/b/c/d/tls.pem"),
                write(H + "/.config/demo/w/General/data-sources.json"),
                H + "/.config/demo/a/b/c/d/credentials-config.json"]

    def run(answer, setup=None):
        with apps_machine(allow_sudo=True) as (T, H, st):
            files = plant(H)
            if setup:
                setup(H)
            d = [x for x in inventory(apps_ctx())["Demo"].data if x.path == H + "/.config/demo"][0]
            assert d.selected and d.logins and d.asks() and sorted(files) == sorted(d.files), d.files
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", answer, ""])
            kept = os.path.isfile(H + "/.config/demo/x/Scripts/a.sql")
            saved = glob.glob(H + "/app-backups/Demo/*/.config/demo/x/Scripts/a.sql")
            assert not os.path.exists(H + "/.local/share/demo")          # the rest still goes
            return kept, saved, out

    for answer in ("", "y", "yes", "q", "k", "keep", "dd", "x"):          # only the letter b or d does anything
        kept, saved, out = run(answer)
        assert kept and not saved and "a.sql" in out and "tls.pem" in out and "kept at your request" in out, (answer, out)
    for answer in ("d", "delete"):
        kept, saved, out = run(answer)
        assert not kept and not saved, out
    for answer in ("b", "backup"):
        kept, saved, out = run(answer)
        assert not kept and len(saved) == 1, out
    kept, saved, out = run("backup", lambda H: write(H + "/app-backups", "a file in the way"))
    assert kept and not saved and "Backup failed" in out, out


def test_apps_choice_fails_closed_and_executor_rechecks():
    with apps_machine() as (T, H, st):
        folder = H + "/.config/demo"
        saved = cm.APP_SCAN_BUDGET
        try:
            cm.APP_SCAN_BUDGET = 0
            assert cm.app_scan(folder).problem
        finally:
            cm.APP_SCAN_BUDGET = saved
        if os.geteuid():
            locked = folder + "/locked"
            mkdirs(locked)
            os.chmod(locked, 0)
            try:
                assert cm.app_scan(folder).problem
                assert "could not be fully checked" in cm.app_data_verdict(apps_ctx(), folder)
            finally:
                os.chmod(locked, 0o700)
        # a work folder of a known app asks even when no file name gives it away
        cm.clear_git_caches()
        cm.APP_DATA_HOLDS_WORK["demo"] = "collections"
        try:
            d = [x for x in inventory(apps_ctx())["Demo"].data if x.path == folder][0]
            assert d.asks() and d.work
        finally:
            del cm.APP_DATA_HOLDS_WORK["demo"]
        # something new appeared after the choice: the permanent delete refuses it (any name that is not disposable)
        write(folder + "/new.db", "SQLite format 3")
        ctx = apps_ctx()
        ctx.app_ok = {folder: frozenset()}
        f = cm.mk("apps", "data", cm.REV, "t", paths=[folder], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert os.path.isfile(folder + "/new.db") and f.status == "skipped", f.status
        # no other area can delete an app folder for good
        assert not cm.is_safe(folder, "delete")[0] and cm.is_safe(folder, cm.ACT_APPDEL)[0]
        assert not cm.is_safe(H + "/.ssh", cm.ACT_APPDEL)[0] and not cm.is_safe(H + "/.claude", cm.ACT_APPDEL)[0]


def test_apps_allow_list_of_disposable_things_is_tight():
    with sandbox() as (T, H):
        d = H + "/.config/x"
        for rel in ("Cache/a.png", "Code Cache/js/0123456789abcdef_0", "GPUCache/data_0", "ShaderCache/index",
                    "GrShaderCache/f_00000a", "DawnCache/0123456789abcdef0123", "logs/x.log", "Logs/y.log.1",
                    "Crashpad/c.dmp", "Crashpad/settings.dat", "crash-reports/r.meta", "Crashes/r.dmp",
                    "thumbnails/t.png", "Cache/Cache_Data/index", "Cache/Cache_Data/the-real-index",
                    "sub/CACHE/deep/er/f_00000a", "run.log", "a.lock", "lock", "LOCK", "app.pid", "empty", "sub/empty2"):
            write(d + "/" + rel, "" if rel in ("empty", "sub/empty2", "lock", "LOCK") else "some content")
        os.symlink("host-123", d + "/SingletonLock")
        sock = socket.socket(socket.AF_UNIX)
        sock.bind(d + "/app.sock")
        try:
            got = cm.app_scan(d)
        finally:
            sock.close()
        assert got.files == [] and not got.problem, got.files
        # everything else is "may be yours", and the biggest come first
        sizes = {"Preferences": 3, "Default/Bookmarks": 5, "Default/Login Data": 7, "a.db": 11, "a.json": 13,
                 "Local Storage/leveldb/000003.ldb": 17, "x.torrent": 19, "settings.ini": 23, "unknown": 29,
                 "Cachey/f": 31, "logs.txt": 37, "crash.json": 41, "crashplan/backup.db": 3, "Cache/user.db": 2}
        for rel, n in sizes.items():
            write(d + "/" + rel, "x" * n)
        got = cm.app_scan(d)
        assert sorted(got.files) == sorted(d + "/" + r for r in sizes), got.files
        assert got.files[0].endswith("crash.json") and got.sizes[got.files[0]] == 41
        # a key is found even inside a disposable folder
        write(d + "/Cache/deep/er/id_rsa")
        assert d + "/Cache/deep/er/id_rsa" in cm.app_scan(d).files
        write(d + "/.ssh/empty-in-key-dir", "")
        assert d + "/.ssh/empty-in-key-dir" in cm.app_scan(d).files


def test_apps_unknown_data_asks_for_the_whole_folder_and_enter_keeps():
    def run(answer):
        with apps_machine() as (T, H, st):
            v = H + "/.var/app/" + FLAT
            lib = write(v + "/data/komikku/komikku.db", "SQLite format 3" * 100)
            bm = write(v + "/config/BraveSoftware/Brave-Browser/Default/Bookmarks", "{}" * 10)
            for i in range(6):
                write(v + "/data/f%d.json" % i, "y" * (50 + i))
            write(v + "/cache/0123456789abcdef", "z" * 99999)
            d = [x for x in inventory(apps_ctx())["Flat"].data if x.path == v][0]
            assert d.selected and d.asks() and d.files[0] == lib and v + "/cache/0123456789abcdef" not in d.files
            changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", answer, ""])
            if answer == "d":
                assert not os.path.exists(v), out
                return
            assert os.path.exists(lib) and os.path.exists(bm) and not os.path.exists(H + "/app-backups"), out
            assert "backup, delete or keep" in out and "Folder size" in out and "kept at your request" in out, out
            asked = out.split("Largest files")[1].split("b = backup")[0]
            assert asked.count("/data/f") == 4 and "komikku.db" in asked, asked      # the 5 largest, not more
            assert "still on this computer" in out and "permanently" in out
    for answer in ("", "q", "x", "k", "d"):
        run(answer)


def test_apps_backup_is_the_whole_folder_and_verified():
    def run(answer, check, patch=None):
        with apps_machine() as (T, H, st):
            v = H + "/.var/app/" + FLAT
            write(v + "/.pki/nssdb/key4.db", "k")
            write(v + "/config/BraveSoftware/Brave-Browser/Default/Bookmarks", "{}")
            write(v + "/data/a.log", "log lines")
            write(v + "/data/empty", "")
            write(v + "/cache/0123456789abcdef", "c" * 5000)
            write(v + "/Code Cache/js/0123456789abcdef_0", "c")
            outside = T + "/outside"
            write(outside + "/secret.txt", "do not follow me")
            os.symlink(outside, v + "/data/link-to-dir")
            os.symlink("nowhere", v + "/data/dead-link")
            saved = (shutil.copy2, cm.filecmp.cmp)
            if patch:
                patch()
            try:
                changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", answer, ""])
            finally:
                shutil.copy2, cm.filecmp.cmp = saved
            check(H, v, outside, out)

    def good(H, v, outside, out):
        assert not os.path.exists(v), out
        root = glob.glob(H + "/app-backups/Flat/*")[0]
        b = root + "/.var/app/" + FLAT
        for rel in (".pki/nssdb/key4.db", "config/BraveSoftware/Brave-Browser/Default/Bookmarks", "data/a.log",
                    "data/empty"):
            assert os.path.isfile(b + "/" + rel), (rel, out)
        assert os.path.islink(b + "/data/link-to-dir") and os.readlink(b + "/data/link-to-dir") == outside
        assert os.path.islink(b + "/data/dead-link")
        assert not os.path.exists(b + "/cache") and not os.path.exists(b + "/Code Cache"), out
        assert os.path.exists(outside + "/secret.txt") and "Backed up" in out
    run("b", good)
    run("backup", good)
    copy = shutil.copy2

    def drop_one():              # one file silently not copied: the count differs, so the folder is kept
        def sloppy(src, dest, **kw):
            return dest if src.endswith("Bookmarks") else copy(src, dest, **kw)
        shutil.copy2 = sloppy
        cm.filecmp.cmp = lambda *a, **k: True

    def kept(H, v, outside, out):
        assert os.path.isdir(v) and "Backup failed" in out and "holds" in out, out
        assert os.listdir(H + "/app-backups/Flat") == [], out
    run("b", kept, drop_one)


def test_apps_units_and_launchers_are_copied_before_they_go_and_kept_if_that_fails():
    for fail in (False, True):
        with apps_machine(allow_sudo=True) as (T, H, st):
            u = write(H + "/.config/systemd/user/helper.service", "[Service]\nExecStart=%s/usr/bin/demo --bg\n" % T)
            desktop_entry(H + "/.local/share/applications/my-shortcut.desktop", "Mine", "demo --x")
            launcher = H + "/.local/share/applications/my-shortcut.desktop"
            if fail:
                write(H + "/app-backups", "a file in the way")
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
            if fail:
                assert os.path.exists(u) and os.path.exists(launcher) and "Backup failed" in out, out
            else:
                saved = glob.glob(H + "/app-backups/Demo/*/.config/systemd/user/helper.service")
                assert not os.path.exists(u) and not os.path.exists(launcher) and saved, out
                assert glob.glob(H + "/app-backups/Demo/*/.local/share/applications/my-shortcut.desktop")


def test_apps_added_and_rescan_items_always_ask_and_vendor_folders_are_never_offered():
    with apps_machine() as (T, H, st):
        write(H + "/.config/Flat/BraveSoftware/Brave-Browser/Default/Bookmarks", "{}")
        db = write(H + "/.config/Flat/storage/stacher.db", "SQLite format 3")
        changed, out = uninstall(apps_ctx(), st, "Flat", ["1", "Flat", "", "", "", "", ""])
        assert os.path.exists(db) and "backup, delete or keep" in out and "PERMANENTLY" in out, out
    with apps_machine() as (T, H, st):      # a folder holding nothing but empty files still asks when you add it
        write(H + "/.config/Flat/empty", "")
        changed, out = uninstall(apps_ctx(), st, "Flat", ["1", "Flat", "", "", "", ""])
        assert "you added it yourself" in out and os.path.isdir(H + "/.config/Flat"), out
    with apps_machine() as (T, H, st):      # picked at the rescan
        write(H + "/.config/Flat/Default/Bookmarks", "{}")
        changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", "1", "", "", ""])
        assert "backup, delete or keep" in out and os.path.exists(H + "/.config/Flat/Default/Bookmarks"), out
        assert "Remove any of these PERMANENTLY" in out
    with apps_machine() as (T, H, st):      # a vendor folder is not offered, from the plan or the rescan
        write(H + "/.config/BraveSoftware/Brave-Browser/Default/Bookmarks", "{}")
        cm.APP_RELATED_NAMES[FLAT] = "BraveSoftware"
        try:
            a = inventory(apps_ctx())["Flat"]
            v = [x for x in a.data if x.path.endswith("BraveSoftware")][0]
            assert not v.addable and not v.selected and "never offered" in v.why, v
            changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", "d", ""])
            assert os.path.isfile(H + "/.config/BraveSoftware/Brave-Browser/Default/Bookmarks"), out
            assert all("add with" not in l and not l.strip().startswith("1 ") for l in out.splitlines()
                       if "BraveSoftware" in l) and "BraveSoftware" in out, out
        finally:
            del cm.APP_RELATED_NAMES[FLAT]


def test_apps_executor_refuses_a_file_added_after_planning():
    with apps_machine() as (T, H, st):
        folder = H + "/.config/demo"
        ctx = apps_ctx()
        ctx.app_ok = {folder: frozenset()}
        write(folder + "/Bookmarks", "{}")
        f = cm.mk("apps", "data", cm.REV, "t", paths=[folder], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert os.path.isfile(folder + "/Bookmarks") and f.status == "skipped"
        ctx.app_ok = {folder: frozenset(cm.app_scan(folder).files)}      # the same function: now agreed
        f = cm.mk("apps", "data", cm.REV, "t", paths=[folder], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert not os.path.exists(folder)


def test_apps_timer_path_and_socket_units_go_with_the_service():
    with apps_machine(allow_sudo=True) as (T, H, st):
        tool = write(H + "/.local/bin/mytool", "\x7fELF")
        u = H + "/.config/systemd/user/"
        write(u + "mytool-sync.service", "[Service]\nExecStart=%s --sync\n" % tool)
        sib = [write(u + "mytool-sync" + e, "[Unit]\n") for e in (".timer", ".path", ".socket")]
        os.makedirs(u + "timers.target.wants")
        os.symlink(sib[0], u + "timers.target.wants/mytool-sync.timer")
        other = write(u + "mytool-other.timer", "[Unit]\n")
        a = inventory(apps_ctx())["mytool"]
        assert {os.path.basename(d.path) for d in a.data if d.kind == "unit"} == \
            {"mytool-sync.service", "mytool-sync.timer", "mytool-sync.path", "mytool-sync.socket"}
        changed, out = uninstall(apps_ctx(), st, "mytool", ["mytool", ""])
        left = [os.path.basename(x) for x in glob.glob(u + "*") + glob.glob(u + "*/*")]
        assert left == ["mytool-other.timer", "timers.target.wants"] or sorted(left) == \
            ["mytool-other.timer", "timers.target.wants"], left
        off = [c for c in st["calls"] if c[:4] == ["systemctl", "--user", "disable", "--now"]]
        assert sorted(c[4] for c in off) == ["mytool-sync.path", "mytool-sync.service", "mytool-sync.socket",
                                              "mytool-sync.timer"], off
        assert "no traces of mytool" in out and os.path.exists(other), out
        # a link that is still there is reported by the rescan
        os.makedirs(u + "default.target.wants", exist_ok=True)
        os.symlink(T + "/gone", u + "default.target.wants/mytool-sync.service")
        assert cm._unit_links({"mytool-sync.service"}) == [u + "default.target.wants/mytool-sync.service"]


def test_apps_mount_points_are_refused_and_mounts_are_read_again():
    with apps_machine() as (T, H, st):
        v = H + "/.var/app/" + FLAT
        saved = cm.MOUNT_POINTS
        cm.MOUNT_POINTS = saved + [v]
        try:
            assert not cm.is_safe(v, cm.ACT_APPDEL)[0] and cm.app_data_verdict(apps_ctx(), v)
            cm.MOUNT_POINTS = saved
            assert cm.app_data_verdict(apps_ctx(), v) == ""
            # a mount that appeared after the plan: the Executor reads the mounts again
            real = cm.read_mounts
            cm.read_mounts = lambda *a, **k: real(*a, **k) + [(v, "ext4")]
            try:
                write(v + "/data/f", "")
                ctx = apps_ctx()
                ctx.app_ok = {v: frozenset()}
                f = cm.mk("apps", "data", cm.REV, "t", paths=[v], action=cm.ACT_APPDEL)
                with terminal(True):
                    cm.execute(ctx, [f], False)
                assert os.path.isfile(v + "/data/f") and f.status == "skipped"
            finally:
                cm.read_mounts = real
        finally:
            cm.MOUNT_POINTS = saved


def test_apps_system_leftovers_only_for_the_app_and_its_own_source():
    with apps_machine() as (T, H, st):
        a = inventory(apps_ctx())["Demo"]
        a.siblings = {"demo"}
        a.packages = {"demo", "demo-lib"}
        for n in ("demo", "demo-lib"):
            write(T + "/etc/%s/conf" % n, "")
        assert cm._system_leftover_reason(a, T + "/etc/demo") == ""
        assert "not a leftover" in cm._system_leftover_reason(a, T + "/etc/demo-lib")   # other source: not offered
        assert not any(d.path.endswith("/etc/demo-lib") for d in cm._app_data(apps_ctx(), a, {}, {}))
        # another package's install script names the folder
        write(cm.DPKG_INFO + "/other.postinst", "chown root %s/etc/demo/conf\n" % T)
        assert "install scripts of other" in cm._system_leftover_reason(a, T + "/etc/demo")
        os.remove(cm.DPKG_INFO + "/other.postinst")
        write(cm.DPKG_INFO + "/other.postinst", "rm %s/etc/demo-extra\n" % T)           # a longer name is not the folder
        assert cm._system_leftover_reason(a, T + "/etc/demo") == ""
        st["extra"][("dpkg-query", "-S", T + "/etc/demo/*")] = (0, "x: %s/etc/demo/conf\n" % T)
        st["refresh"]()
        assert "owns files in it" in cm._system_leftover_reason(a, T + "/etc/demo")


def test_apps_survivors_dconf_and_default_apps_are_reported():
    with apps_machine() as (T, H, st):
        a = inventory(apps_ctx())["Demo"]
        write(H + "/.config/mimeapps.list", "[Default Applications]\ntext/x-demo=demo.desktop;other.desktop;\n"
                                            "text/plain=other.desktop;\n")
        st["extra"][("dconf", "list", "/org/gnome/demo/")] = (0, "window-size\n")
        st["refresh"]()
        got = cm._survivors(a)
        assert any("1 default-app entry" in l for l in got) and any("/org/gnome/demo/" in l for l in got), got


def test_apps_app_backups_is_protected_from_every_scan():
    with sandbox() as (T, H):
        blob = os.urandom(60000)
        for stamp in ("20260101-000000", "20260102-000000"):
            write(H + "/app-backups/Demo/%s/.config/demo/big.bin" % stamp, blob)
            write(H + "/app-backups/Demo/%s/.config/demo/old.log" % stamp, "x" * 70000)
            write(H + "/app-backups/Demo/%s/.cache/demo/thumb" % stamp, blob)
        age(H + "/app-backups", 400)
        for kind in ("delete", "trash", cm.ACT_APPDEL, cm.ACT_CONTENTS):
            for p in (H + "/app-backups", H + "/app-backups/Demo", H + "/app-backups/Demo/20260101-000000"):
                assert not cm.is_safe(p, kind)[0], (kind, p)
        assert cm.in_protected_tree(H + "/app-backups/Demo/x")
        cm.HOG_MIN = 1000
        ctx = stub_ctx(large_mb=0.001, dupe_mb=0.001)
        ctx.apps.owner = lambda n: "orphan"
        with stub_subprocess():
            res = cm.scan_all(ctx, quiet=True)
        listed = [p for fs in res.values() for f in fs for p in f.paths + [f.location]]
        assert not [p for p in listed if p and "app-backups" in p], [p for p in listed if "app-backups" in p]
        assert not [f.title for fs in res.values() for f in fs if "app-backups" in f.title]


def test_apps_autoremove_extras_only_when_every_one_passes():
    for lib, ok in (("libdemo", True), ("python3-libdemo", False)):
        with apps_machine(allow_sudo=True) as (T, H, st):
            DEMO_PKGS[lib] = ("optional", "no", [lib])
            try:
                st["pkgs"].add(lib)
                both = " ".join(sorted(["demo", lib])).split()
                st["extra"].update({
                    ("apt-get", "-s", "autoremove"): (0, "Remv oldlib [1]\n"),
                    ("apt-get", "-s", "purge", "--auto-remove", "demo"):
                        (0, "Purg demo [1]\nPurg %s [1]\nPurg oldlib [1]\n" % lib),
                    ("apt-get", "-s", "purge") + tuple(both): (0, "".join("Purg %s [1]\n" % p for p in both)),
                })
                st["refresh"]()
                a = inventory(apps_ctx())["Demo"]
                assert not a.blocked and a.extras == ([lib] if ok else []), (a.blocked, a.extras)
                changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
                cmd = st["ran"][0]
                assert changed and cmd[-1] == (lib if ok else "demo") and "oldlib" not in cmd \
                    and "--auto-remove" not in cmd, (cmd, out)
            finally:
                del DEMO_PKGS[lib]


def test_apps_program_in_another_package_is_purged_or_keeps_its_data():
    for clean in (True, False):
        with apps_machine(allow_sudo=True) as (T, H, st):
            DEMO_PKGS["demo-bin"] = ("optional", "no", ["demo-bin"])
            try:
                st["pkgs"].add("demo-bin")
                exe = write(T + "/usr/bin/demo")
                st["extra"].update({
                    ("dpkg-query", "-S", exe): (0, "demo-bin: %s\n" % exe),
                    ("apt-get", "-s", "purge", "demo", "demo-bin"):
                        (0, "Purg demo [1]\nPurg demo-bin [1]\n" + ("" if clean else "Purg other [1]\n")),
                })
                st["refresh"]()
                a = inventory(apps_ctx())["Demo"]
                if clean:
                    assert a.packages == {"demo", "demo-bin"} and not a.stays_installed, a
                else:
                    assert a.packages == {"demo"} and a.stays_installed == "demo-bin", a
                    assert not any(d.selected for d in a.data), a.data
                    with terminal(True) as out:
                        cm.app_plan(1, a)
                    assert "stays installed (package demo-bin)" in out.getvalue()
            finally:
                del DEMO_PKGS["demo-bin"]


def test_apps_manual_links_into_shared_usr_local_folders():
    with apps_machine() as (T, H, st):
        lib = cm.APP_LOCAL_ROOT + "/lib/node_modules/foo/cli.js"
        share = cm.APP_LOCAL_ROOT + "/share/thing/run"
        cm.APP_SYSTEM_BIN = cm.APP_LOCAL_ROOT + "/bin"
        mkdirs(cm.APP_SYSTEM_BIN)
        for name, target in (("foo", write(lib)), ("thing", write(share))):
            os.symlink(target, cm.APP_SYSTEM_BIN + "/" + name)
        apps = inventory(apps_ctx())
        cmds = [c for a in apps.values() for c in a.manual_cmds]
        assert "npm uninstall -g foo" in cmds, cmds
        for bad in ("lib", "share", "bin"):
            assert not any("rm -rf" in c and c.endswith("/local/" + bad) for c in cmds), cmds


def test_apps_system_leftovers_and_rescan():
    with apps_machine(allow_sudo=True) as (T, H, st):
        etc = os.path.dirname(write(T + "/etc/demo/conf"))
        owned = os.path.dirname(write(T + "/varlib/demo/state"))
        other = os.path.dirname(write(T + "/etc/demo-extra/conf"))
        write(H + "/.config/demo-extra/f")
        st["extra"][("dpkg-query", "-S", owned)] = (0, "base: %s\n" % owned)
        st["refresh"]()
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "d", "y", ""])
        assert not os.path.exists(etc) and os.path.isdir(owned) and os.path.isdir(other), out
        assert "Rescan: still on this computer" in out and "a package still owns it" in out, out
        assert ".config/demo-extra" in out and "similar name" in out, out
        rm = [c for c in st["ran"] if "rm" in c]
        assert rm == [["sudo", "--", "rm", "-rf", "--one-file-system", "--", etc]], rm


def test_apps_launchers_icons_and_services_go_too():
    with apps_machine(allow_sudo=True) as (T, H, st):
        mine = [write(H + "/.local/share/icons/hicolor/48x48/apps/demo.png"),
                write(H + "/.config/systemd/user/helper.service", "[Service]\nExecStart=%s/usr/bin/demo --bg\n" % T),
                write(H + "/.local/state/demo/s")]
        desktop_entry(H + "/.local/share/applications/my-shortcut.desktop", "Mine", "demo --x")
        mine.append(H + "/.local/share/applications/my-shortcut.desktop")
        other = write(H + "/.config/systemd/user/other.service", "[Service]\nExecStart=/usr/bin/demolition\n")
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "d", ""])
        assert changed and not any(os.path.exists(p) for p in mine) and os.path.exists(other), (out, mine)
        assert any(c[:4] == ["systemctl", "--user", "disable", "--now"] for c in st["calls"])


def test_apps_local_tools_are_removable_except_containers():
    with apps_machine() as (T, H, st):
        tool = write(H + "/.local/bin/mytool", "\x7fELF")
        script = write(H + "/.local/bin/myscript", "#!/bin/sh\n")
        write(H + "/.config/mytool/f")
        apps = inventory(apps_ctx())
        assert apps["mytool"].status() == "removable" and apps["kubectl"].blocked
        changed, out = uninstall(apps_ctx(), st, "mytool", ["mytool", ""])        # Enter: keep the folder
        assert changed and not os.path.exists(tool) and os.path.isdir(H + "/.config/mytool"), out
        assert "kept at your request" in out, out
        write(tool, "\x7fELF")
        changed, out = uninstall(apps_ctx(), st, "mytool", ["mytool", "d"])
        assert changed and not os.path.exists(tool) and not os.path.exists(H + "/.config/mytool"), out
        changed, out = uninstall(apps_ctx(), st, "myscript", ["myscript", ""])
        assert not changed and os.path.isfile(script) and "you may have written" in out, out
        changed, out = uninstall(apps_ctx(), st, "myscript", ["myscript", "backup"])
        assert changed and not os.path.exists(script) and \
            glob.glob(H + "/app-backups/myscript/*/.local/bin/myscript"), out


def test_apps_flatpak_unused_runtimes_spare_nvidia():
    runtimes = "org.freedesktop.Platform.GL.nvidia-1-2/x86_64/1.4\tuser\n"
    for listed, offered in ((runtimes, False), ("org.x.Platform/x86_64/1\tuser\n", True)):
        with apps_machine() as (T, H, st):
            st["extra"].update({
                ("flatpak", "--help"): (0, "permission-reset  Reset app permissions\n"),
                ("flatpak", "list", "--runtime", "--columns=ref,installation"): (0, listed),
                ("flatpak", "pin"): (0, ""),
            })
            # a runtime nothing uses, next to the listed one
            st["extra"][("flatpak", "list", "--runtime", "--columns=ref,installation")] = \
                (0, listed + "org.gone.Platform/x86_64/1\tuser\n")
            st["refresh"]()
            changed, out = uninstall(apps_ctx(), st, "Flat", ["", "Flat", ""])
            assert ["flatpak", "permission-reset", FLAT] in st["ran"], (st["ran"], out)
            assert (["flatpak", "uninstall", "--unused", "--user"] in st["ran"]) is offered, (st["ran"], out)


def test_apps_generic_program_names_are_not_matched():
    for name in ("gjs", "gapplication", "perl", "ruby", "mono", "dotnet", "steam", "snap"):
        assert name in cm.APP_GENERIC_IDS
    assert cm.APP_DATA_HOLDS_WORK["steam"]


def test_apps_shared_vendor_root_and_protected_stores_stay():
    with apps_machine(allow_sudo=True) as (T, H, st):
        write(H + "/.config/BraveSoftware/x/f")
        write(H + "/.config/remmina/demo.remmina")
        cm.APP_RELATED_NAMES["demo"], cm.APP_RELATED_NAMES["writer"] = "BraveSoftware", "BraveSoftware"
        try:
            d = [x for x in inventory(apps_ctx())["Demo"].data if x.path.endswith("BraveSoftware")][0]
            assert not d.selected and not d.addable and "shared" in d.why, d
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
            assert changed and os.path.isfile(H + "/.config/BraveSoftware/x/f"), out
            assert os.path.isfile(H + "/.config/remmina/demo.remmina") and os.path.isfile(H + "/.claude/history")
        finally:
            del cm.APP_RELATED_NAMES["demo"], cm.APP_RELATED_NAMES["writer"]


def test_apps_listing_and_dry_run_with_your_files_only_read():
    with apps_machine() as (T, H, st):
        write(H + "/.config/demo/notes/todo.txt")
        write(T + "/etc/demo/conf")
        before = snapshot(T, skip=[H + "/.local/state"])
        with terminal(False) as out:
            assert cm.main(["--list-apps", "--no-color"]) == 0
        changed, out = uninstall(apps_ctx(), st, "Demo", [], dry=True)
        assert not changed and "Would ask (backup / delete / keep)" in out and "todo.txt" in out, out
        assert "delete permanently" in out and "only if no package owns them" in out, out
        assert snapshot(T, skip=[H + "/.local/state"]) == before and not st["ran"] and cm.PHASE == "scan"
        assert not os.path.exists(H + "/app-backups")


def test_apps_backup_never_leaves_half_a_copy_or_fills_the_disk():
    with apps_machine() as (T, H, st):
        for name in ("a.txt", "b.txt"):
            write(H + "/.config/demo/" + name)
        a = inventory(apps_ctx())["Demo"]
        d = [x for x in a.data if x.path == H + "/.config/demo"][0]
        saved, copy = cm._free_for_backup, shutil.copy2
        count = []

        def dies_on_the_second(src, dest, **kw):
            count.append(src)
            if len(count) > 1:
                raise OSError(28, "No space left on device")
            return copy(src, dest, **kw)

        try:
            shutil.copy2 = dies_on_the_second
            with terminal(True) as out:
                assert cm._backup(a, d) == ""
            assert len(count) == 2 and os.listdir(H + "/app-backups/Demo") == [], out.getvalue()
            shutil.copy2 = copy
            cm._free_for_backup = lambda: 1000
            with terminal(True) as out:
                assert cm._backup(a, d) == ""
            assert "needed" in out.getvalue() and os.listdir(H + "/app-backups/Demo") == []
        finally:
            cm._free_for_backup, shutil.copy2 = saved, copy
        assert os.path.isfile(H + "/.config/demo/a.txt")
        # what names itself as yours is listed before what only sits in a work folder
        write(H + "/.config/demo/workspace/.meta/aaa.prefs")
        write(H + "/.config/demo/workspace/z.sql", "x" * 20)
        files = cm.app_scan(H + "/.config/demo").files
        assert files[0] == H + "/.config/demo/workspace/z.sql" and len(files) == 4, files   # biggest first


def _cache_item(H, name="Demo", rel=".cache/demo", **kw):
    return [x for x in inventory(apps_ctx(**kw))[name].data if x.path == H + "/" + rel][0]


def test_apps_exact_cache_folder_goes_without_the_question():
    with apps_machine(allow_sudo=True) as (T, H, st):
        c = H + "/.cache/demo"
        for rel, n in (("index.json", 40), ("db/data.sqlite", 90), ("thumbs/a.png", 70), ("note.txt", 5)):
            write(c + "/" + rel, "x" * n)
        d = _cache_item(H)
        assert d.selected and d.files and d.cache_ok and not d.asks(), d
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
        assert changed and not os.path.lexists(c), out
        assert "backup, delete or keep" not in out and "cache of the app: deleted without asking" in out, out
        assert os.path.isfile(H + "/.config/demo-extra/f")                       # nothing else changed
    with apps_machine(allow_sudo=True) as (T, H, st):         # the other data of the app keeps asking as before
        write(H + "/.cache/demo/index.json", "x")
        write(H + "/.config/demo/Bookmarks", "{}")
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "", ""])
        assert not os.path.lexists(H + "/.cache/demo") and os.path.isfile(H + "/.config/demo/Bookmarks"), out
        assert out.count("backup, delete or keep") == 1, out


def test_apps_similar_cache_folder_and_added_ones_always_ask():
    with apps_machine(allow_sudo=True) as (T, H, st):         # "similar name": never selected, offered with +N only
        write(H + "/.cache/DemoWM/state.json", "x" * 9)
        write(H + "/.cache/demo-extra/f.json", "x" * 9)
        for rel in (".cache/DemoWM", ".cache/demo-extra"):
            d = _cache_item(H, rel=rel)
            assert d.addable and not d.selected and not d.cache_ok and "similar" in d.why, d
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
        assert os.path.isfile(H + "/.cache/DemoWM/state.json") and os.path.isfile(H + "/.cache/demo-extra/f.json")
    with apps_machine(allow_sudo=True) as (T, H, st):         # +N: asked, and Enter keeps it
        write(H + "/.cache/DemoWM/state.json", "x" * 9)
        order = [d.path for d in inventory(apps_ctx())["Demo"].data if d.addable]
        pick = str(order.index(H + "/.cache/DemoWM") + 1)
        changed, out = uninstall(apps_ctx(), st, "Demo", [pick, "Demo", "y", "", ""])
        assert "you added it yourself" in out and "backup, delete or keep" in out, out
        assert os.path.isfile(H + "/.cache/DemoWM/state.json"), out
    with apps_machine(allow_sudo=True) as (T, H, st):         # +N on a folder that would be exempt: still asked
        write(H + "/.cache/demo/index.json", "x")
        d = _cache_item(H)
        assert d.cache_ok and not d.asks()
        d.manual = True
        assert d.asks()
        cm._rescan_item(inventory(apps_ctx())["Demo"], d)
        assert not d.cache_ok and d.asks()
    with apps_machine() as (T, H, st):                        # flatpak: ~/.cache/<id> is only offered, then asked
        write(H + "/.cache/" + FLAT + "/index.json", "x")
        d = _cache_item(H, "Flat", ".cache/" + FLAT)
        assert d.addable and not d.selected and not d.cache_ok, d
        order = [x.path for x in inventory(apps_ctx())["Flat"].data if x.addable]
        pick = str(order.index(H + "/.cache/" + FLAT) + 1)
        changed, out = uninstall(apps_ctx(), st, "Flat", [pick, "Flat", "", "", "", ""])
        assert "backup, delete or keep" in out and os.path.isfile(H + "/.cache/" + FLAT + "/index.json"), out


def test_apps_cache_with_a_credential_file_inside_still_asks():
    plants = ("token.json", "sub/server.pem", "auth.json", "credentials", "sub/id_rsa", "x/y/api_key",
              ".ssh/known", "keyrings/a", "Login Data", "cert.p12")
    for plant in plants:
        for answer, gone in (("", False), ("d", True)):
            with apps_machine(allow_sudo=True) as (T, H, st):
                c = H + "/.cache/demo"
                write(c + "/index.json", "x" * 9)
                write(c + "/" + plant, "")
                d = _cache_item(H)
                assert d.selected and not d.cache_ok and d.asks(), (plant, d)
                changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", answer, ""])
                assert "backup, delete or keep" in out, (plant, out)
                assert os.path.lexists(c) is (not gone), (plant, answer, out)
    with apps_machine(allow_sudo=True) as (T, H, st):         # ... and the Executor's last check: a key that
        c = H + "/.cache/demo"                                 # appeared after the plan stops the delete
        write(c + "/index.json", "x" * 9)
        ctx = apps_ctx()
        d = _cache_item(H)
        ctx.app_ok, ctx.app_cache = {c: frozenset(d.files)}, {c}
        write(c + "/other.dat", "y" * 9)                       # not a key: agreed, because cache_exempt() still says yes
        f = cm.mk("apps", "data", cm.REV, "t", paths=[c], action=cm.ACT_APPDEL)
        write(c + "/new/server.pem", "k")
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert os.path.isfile(c + "/new/server.pem") and f.status == "skipped"
        os.remove(c + "/new/server.pem")
        f = cm.mk("apps", "data", cm.REV, "t", paths=[c], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert not os.path.lexists(c)
        write(c + "/index.json", "x")                          # not in app_cache and not agreed: refused
        ctx.app_cache = set()
        ctx.app_ok = {c: frozenset()}
        f = cm.mk("apps", "data", cm.REV, "t", paths=[c], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert os.path.isfile(c + "/index.json") and f.status == "skipped"


def test_apps_cache_exemption_is_only_the_exact_folder_itself():
    with apps_machine(allow_sudo=True) as (T, H, st):
        # ~/.cache itself, a folder inside the app's folder, a link and a folder outside ~/.cache: no exemption
        write(H + "/.cache/demo/sub/f.json", "x")
        write(H + "/.config/demo/f.json", "x")
        clean = cm.AppScan()
        assert cm.cache_exempt(H + "/.cache/demo", clean)
        assert not cm.cache_exempt(H + "/.cache", clean)
        assert not cm.cache_exempt(H + "/.cache/demo/sub", clean)
        assert not cm.cache_exempt(H + "/.config/demo", clean)
        assert not cm.cache_exempt(H + "/.cache/demo/sub/f.json", clean)
        assert not cm.cache_exempt(H + "/.cache/missing", clean)
        os.symlink(T, H + "/.cache/linked")
        assert not cm.cache_exempt(H + "/.cache/linked", clean)
        for flag in ("logins", "keys", "problem"):
            bad = cm.AppScan(**{flag: True if flag != "problem" else "unreadable"})
            assert not cm.cache_exempt(H + "/.cache/demo", bad), flag
        assert not _cache_item(H, rel=".config/demo").cache_ok
        # a link in the app's place: the Executor (as before this change) only removes the link itself and never
        # follows it; the planner refuses it earlier (see the ~/.cache/demo link case below)
        link = H + "/.cache/demo2"
        os.symlink(T + "/proc", link)
        ctx = apps_ctx()
        ctx.app_ok, ctx.app_cache = {link: frozenset()}, {link}
        f = cm.mk("apps", "data", cm.REV, "t", paths=[link], action=cm.ACT_APPDEL)
        with terminal(True):
            cm.execute(ctx, [f], False)
        assert os.path.isdir(T + "/proc"), f.status                        # the target is intact
        assert f.status == "skipped" or not os.path.lexists(link), f.status  # the link is skipped or gone
    with apps_machine(allow_sudo=True) as (T, H, st):         # shared/vendor folders are never selected, so never exempt
        write(H + "/.cache/BraveSoftware/Brave-Browser/f.json", "x")
        write(H + "/.cache/demo/index.json", "x")
        cm.APP_RELATED_NAMES["demo"] = "BraveSoftware"
        try:
            v = _cache_item(H, rel=".cache/BraveSoftware")
            assert not v.selected and not v.addable and not v.cache_ok and "never offered" in v.why, v
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
            assert os.path.isfile(H + "/.cache/BraveSoftware/Brave-Browser/f.json") and \
                not os.path.lexists(H + "/.cache/demo"), out
        finally:
            del cm.APP_RELATED_NAMES["demo"]
    with apps_machine(allow_sudo=True) as (T, H, st):         # ~/.cache/demo is a link: not exempt, target untouched
        write(T + "/elsewhere/f.json", "x")
        os.symlink(T + "/elsewhere", H + "/.cache/demo")
        d = _cache_item(H)
        assert d.stays and not d.cache_ok and "link" in d.why, d
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
        assert os.path.isfile(T + "/elsewhere/f.json") and os.path.islink(H + "/.cache/demo"), out
    with apps_machine(allow_sudo=True) as (T, H, st):         # the app's folder is a mount point: kept
        write(H + "/.cache/demo/index.json", "x")
        saved = cm.MOUNT_POINTS
        cm.MOUNT_POINTS = list(saved) + [H + "/.cache/demo"]
        try:
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
        finally:
            cm.MOUNT_POINTS = saved
        assert os.path.isfile(H + "/.cache/demo/index.json"), out


def test_idle_packagekitd_is_busy_only_with_the_apt_lock():
    with sandbox() as (T, H):
        saved = cm.APT_LOCKS
        try:
            lock = write(T + "/dpkg-lock")
            cm.APT_LOCKS = [lock]
            fake_proc(T + "/proc", 7, "packagekitd", "/usr/libexec/packagekitd")
            busy = lambda: cm.running_apps(T + "/proc", flatpak_ps="").busy
            assert cm.apt_lock_held(T + "/proc") is None and busy() == set()     # cannot tell: apt decides
            write(T + "/proc/locks", "1: POSIX  ADVISORY  WRITE 9 08:02:%d 0 EOF\n" % (os.stat(lock).st_ino + 1))
            assert busy() == set()
            write(T + "/proc/locks", "1: POSIX  ADVISORY  WRITE -1 08:02:%d 0 EOF\n" % os.stat(lock).st_ino)
            assert cm.apt_lock_held(T + "/proc") is True and busy() == {"packagekitd"}
            fake_proc(T + "/proc", 8, "apt-get", "apt-get upgrade")
            write(T + "/proc/locks", "")
            assert busy() == {"apt-get"}
        finally:
            cm.APT_LOCKS = saved


def _demo_mark(H, rel=".config/demo"):
    d = [x for x in inventory(apps_ctx())["Demo"].data if x.path == H + "/" + rel][0]
    return d, ("[ ]" if not d.selected else "[?]" if d.asks() else "[x]")


def test_apps_real_files_inside_disposable_named_folders_are_asked_about_and_backed_up():
    names = ("logs/history.sqlite", "Cache/Bookmarks", "cache/notes.md", "Logs/2025/diary.txt",
             "thumbnails/album.db", "crashreports-old/thesis.docx", "CrashPlan/backup.db",
             "Code Cache/project.json", "LOGS/chat.db", "deep/a/b/Cache/c/d/user.db", "Crashpad/library.sqlite")
    for rel in names:
        with apps_machine(allow_sudo=True) as (T, H, st):
            f = write(H + "/.config/demo/" + rel, "SQLite format 3" + "x" * 5000)
            d, mk = _demo_mark(H)
            assert mk == "[?]" and f in d.files, (rel, mk, d.files)
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "", "", ""])      # Enter = keep
            assert os.path.exists(f) and "backup, delete or keep" in out, (rel, out)
    with apps_machine(allow_sudo=True) as (T, H, st):                      # b copies them, even inside Cache
        c = H + "/.config/demo"
        a1 = write(c + "/logs/diary.txt", "mine" * 10)
        a2 = write(c + "/sub/Cache/user.sqlite", "mine" * 10)
        write(c + "/Cache/0123456789abcdef", "junk")
        changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "b", "", ""])
        assert not os.path.exists(c), out
        saved = sorted(os.path.relpath(os.path.join(dp, n), H + "/app-backups") for dp, dn, fn in
                       os.walk(H + "/app-backups") for n in fn)
        assert any(x.endswith("logs/diary.txt") for x in saved) and any(x.endswith("sub/Cache/user.sqlite") for x in saved)
        assert not any(x.endswith("Cache/0123456789abcdef") for x in saved), saved
    with apps_machine(allow_sudo=True) as (T, H, st):                      # a real Chromium cache stays [x]
        c = H + "/.config/demo"
        for rel in ("Cache/Cache_Data/index", "Cache/Cache_Data/data_0", "Cache/Cache_Data/f_00000a",
                    "Cache/Cache_Data/0123456789abcdef_0", "Code Cache/js/index-dir/the-real-index",
                    "Crashpad/settings.dat", "Crashpad/pending/x.dmp", "logs/app.log", "GPUCache/index"):
            write(c + "/" + rel, "cache bytes")
        d, mk = _demo_mark(H)
        assert mk == "[x]" and d.files == [], (mk, d.files)
        assert not cm.disposable_dir("crashplan") and not cm.disposable_dir("crashreports-old")
        assert all(cm.disposable_dir(x) for x in ("Crashpad", "Crashes", "Crash Reports", "crashdumps", "CACHE"))


def test_apps_executor_refuses_real_files_added_inside_disposable_folders():
    for rel in ("new.db", "Cache/new.db", "logs/new-diary.txt", "sub/Cache/user.sqlite"):
        with apps_machine(allow_sudo=True) as (T, H, st):
            c = H + "/.config/demo"
            write(c + "/settings.conf", "x")
            ctx = apps_ctx()
            ctx.app_ok, ctx.app_cache = {c: frozenset(cm.app_scan(c).files)}, set()
            f2 = write(c + "/" + rel, "real" * 100)
            f = cm.mk("apps", "data", cm.REV, "t", paths=[c], action=cm.ACT_APPDEL)
            with terminal(True):
                cm.execute(ctx, [f], False)
            assert os.path.exists(f2) and f.status == "skipped", (rel, f.status)


def test_apps_log_lock_pid_files_are_disposable_only_when_small():
    reg = stat.S_IFREG | 0o644
    assert cm.disposable_file("a.log", reg, 4096) and cm.disposable_file("a.lock", reg, 100)
    assert cm.disposable_file("pid", reg, 10) and cm.disposable_file("x.pid", reg, 256)
    assert not cm.disposable_file("vault.lock", reg, 9000) and not cm.disposable_file("server.pid", reg, 9000)
    assert not cm.disposable_file("lock", reg, 1000) and not cm.disposable_file("#ubuntu.log", reg, 9000)
    assert not cm.disposable_file("me.LOG", reg, 9000) and cm.disposable_file("x", reg, 0)
    with sandbox() as (T, H):
        d = H + "/.config/x"
        write(d + "/chat/#ubuntu.log", "x" * 9000)
        write(d + "/vault.lock", "x" * 9000)
        assert sorted(cm.app_scan(d).files) == [d + "/chat/#ubuntu.log", d + "/vault.lock"]
    for n in ("hexchat", "io.github.Hexchat", "pidgin", "im.pidgin.Pidgin", "org.gnome.Polari", "weechat", "irssi",
              "org.kde.konversation"):
        assert cm.APP_DATA_HOLDS_WORK.get(n) == "chat history", n
    with apps_machine(allow_sudo=True) as (T, H, st):         # a HexChat-style folder: asked, because of the app
        write(H + "/.config/demo/logs/libera/#chan.log", "x" * 50)
        cm.APP_DATA_HOLDS_WORK["demo"] = cm.APP_DATA_HOLDS_WORK["hexchat"]
        try:
            d, mk = _demo_mark(H)
            assert mk == "[?]" and d.work == "chat history", (mk, d.work)
        finally:
            del cm.APP_DATA_HOLDS_WORK["demo"]


def test_apps_tool_named_like_a_shared_cache_does_not_take_it_along():
    for tool in ("thumbnails", "huggingface", "uv", "deno", "go-build", "torch", "pre-commit", "fontconfig"):
        assert tool in cm.APP_SHARED_DATA, tool
        with apps_machine(allow_sudo=True) as (T, H, st):
            write(H + "/.local/bin/" + tool, "\x7fELF")
            write(H + "/.cache/%s/blob" % tool, "x" * 50)
            a = inventory(apps_ctx()).get(tool)
            for d in (a.data if a else []):
                if d.path == H + "/.cache/" + tool:
                    assert not d.selected and not d.cache_ok and "shared" in d.why, (tool, d.why)


def test_apps_cache_folder_with_credential_like_names_still_asks():
    for rel in ("accounts.json", "creds.json", "keyring", "auth/session.json", "gh/hosts.yml", "deep/auth.yml",
                "sub/credentials/x"):
        with apps_machine(allow_sudo=True) as (T, H, st):
            write(H + "/.cache/demo/index.json", "x")
            write(H + "/.cache/demo/" + rel, "t" * 20)
            d = _cache_item(H)
            assert d.selected and not d.cache_ok and d.asks(), (rel, d.cache_ok)
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "", ""])
            assert os.path.isfile(H + "/.cache/demo/" + rel) and "backup, delete or keep" in out, (rel, out)


def test_apps_cache_name_match_is_case_sensitive():
    for name in ("Demo", "DEMO"):
        with apps_machine(allow_sudo=True) as (T, H, st):
            write(H + "/.cache/%s/index.json" % name, "x")
            d = _cache_item(H, rel=".cache/" + name)
            assert not d.selected and not d.cache_ok and d.addable and "similar" in d.why, (name, d.why)
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", ""])
            assert os.path.isfile(H + "/.cache/%s/index.json" % name), out


def test_apps_backup_compares_content_and_prints_the_real_numbers():
    real = shutil.copy2
    with apps_machine(allow_sudo=True) as (T, H, st):         # a same-size change after a file was copied
        c = H + "/.config/demo"
        write(c + "/a.db", "AAAA")
        write(c + "/b.db", "BBBB")
        calls = []

        def sneaky(src, dst, **kw):
            if src.endswith(".db"):
                calls.append(src)
            if src.endswith(".db") and len(calls) == 2:
                with open(calls[0], "r+b") as fh:
                    fh.write(b"NEW!")
            return real(src, dst, **kw)
        shutil.copy2 = sneaky
        try:
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "b", "", ""])
        finally:
            shutil.copy2 = real
        assert os.path.isdir(c) and "Backup failed" in out and "changed during the backup" in out, out
        assert not glob.glob(H + "/app-backups/Demo/*/.config/demo"), out         # no half copy of the folder
    with apps_machine(allow_sudo=True) as (T, H, st):         # one file removed, another of the same size added
        c = H + "/.config/demo"
        write(c + "/a.db", "AAAA")
        write(c + "/b.db", "BBBB")

        def swap(src, dst, **kw):
            r = real(src, dst, **kw)
            if src.endswith("a.db") and os.path.exists(c + "/b.db"):
                os.remove(c + "/b.db")
                write(c + "/z.db", "ZZZZ")
            return r
        shutil.copy2 = swap
        try:
            changed, out = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "b", "", ""])
        finally:
            shutil.copy2 = real
        assert os.path.isdir(c) and "Backup failed" in out, out


def test_file_names_with_control_characters_cannot_fake_plan_lines():
    assert cm.short("/x/a\nb") == "/x/a\\nb" and "\x1b" not in cm.short("/x/\x1b[31mred")
    with apps_machine(allow_sudo=True) as (T, H, st):
        write(H + "/.config/demo/innocent\n      [x]       0 B  ~/.cache/nothing", "data")
        with terminal(True, []) as out:
            cm.app_plan(1, inventory(apps_ctx())["Demo"])
        text = out.getvalue()
        assert "\n      [x]       0 B  ~/.cache/nothing" not in text and "innocent\\n" in text, text
        changed, out2 = uninstall(apps_ctx(), st, "Demo", ["", "Demo", "y", "", ""])
        assert "innocent\n      [x]" not in out2


# ------------------------------------------------------------------ Docker / Colima drill-in

def _df(images, containers, volumes):
    return json.dumps({"Images": images, "Containers": containers, "Volumes": volumes, "BuildCache": []})


def _img(i, repo, tag, size, users):
    return {"ID": "sha256:" + ("%x" % i) * 64 if False else "sha256:" + (("%02x" % i) * 32), "Repository": repo,
            "Tag": tag, "Size": size, "Containers": str(users)}


def _ctr(i, name, image, state, labels=""):
    return {"ID": ("%02x" % i) * 32, "Names": name, "Image": image, "State": state, "Status": state.title(),
            "Size": "250kB", "Labels": labels}


IMG_USED, IMG_OLD, IMG_KIND = _img(1, "web", "1", "600MB", 1), _img(2, "old", "1", "300MB", 0), \
    _img(3, "kindest/node", "v1.33.1", "1GB", 1)
CTRS = [_ctr(10, "dead-db", IMG_OLD["ID"], "exited"), _ctr(11, "runner", IMG_USED["ID"], "running"),
        _ctr(12, "kind-cluster-worker", IMG_KIND["ID"], "exited", "io.x-k8s.kind.cluster=kind-cluster")]
VOLS = [{"Name": "dbdata", "Size": "3.8GB", "Links": "0"}, {"Name": "busy", "Size": "10MB", "Links": "1"}]
DF_JSON = _df([IMG_USED, IMG_OLD, IMG_KIND], CTRS, VOLS)


def _pod(ns, name, owner=None):
    md = {"namespace": ns, "name": name}
    if owner:
        md["ownerReferences"] = [{"kind": owner}]
    return {"metadata": md, "status": {"phase": "Running"}}


PODS_JSON = json.dumps({"items": [_pod("default", "web-abc", "ReplicaSet"), _pod("default", "lonely"),
                                  _pod("kube-system", "coredns-1", "ReplicaSet")]})


def colima_up(T, H, df=DF_JSON, pods=PODS_JSON, ctx="kind-kind-cluster", rm_rc=0):
    colima_home(H)
    fake_proc(T + "/proc", 101, "limactl", ["limactl", "hostagent", "--pidfile", "/x", "colima"])
    sock = H + "/.colima/default/docker.sock"
    u = "unix://" + sock
    canned = dict(CANNED)
    canned[("docker", "--host", u, "system", "df", "-v")] = (0, df)
    canned[("docker", "--host", u, "system", "df", "--format")] = (0, "Images|2GB|1GB (50%)\n")
    for verb in (("rmi",), ("rm",), ("volume", "rm")):
        canned[("docker", "--host", u) + verb] = (rm_rc, "")
    canned[("kubectl", "config", "current-context")] = (0, ctx + "\n")
    canned[("kubectl", "--context", ctx, "get", "pods")] = (0, pods) if pods is not None else (1, "")
    canned[("kubectl", "--context", ctx, "delete")] = (rm_rc, "")
    return sock, canned


def mutating(calls):
    return [a for a in calls if (a[:3] == ["docker", "--host", a[2] if len(a) > 2 else ""] and
                                 a[3:4] in (["rmi"], ["rm"]) or a[3:5] == ["volume", "rm"])
            or (a[:1] == ["kubectl"] and "delete" in a)]


WH = WHICH + cm.CONTAINER_TOOLS


def test_docker_area_shows_disk_sizes_always_and_queries_only_while_colima_runs():
    with sandbox() as (T, H):
        colima_home(H)
        with stub_subprocess(CANNED, which=WH) as calls, terminal(False) as out:
            ctx = cm.Ctx(cm.default_opts())
            res = cm.scan_all(ctx, quiet=True)
            cm.dashboard(ctx, res, False)
        # stopped: only file sizes and a note (no docker/colima/kubectl call), and the row is on the dashboard
        assert res["docker"] and all(f.rec == cm.KEEP and f.action == cm.ACT_NONE for f in res["docker"])
        assert not any(f.title.startswith("Docker ") for f in res["docker"]) and not tools(calls)
        assert any("stopped" in f.title for f in res["docker"]) and "Docker / Colima" in out.getvalue()
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        with stub_subprocess(canned, which=WH) as calls, terminal(True, ["b"]) as out:
            ctx = cm.Ctx(cm.default_opts())
            res = cm.scan_all(ctx, quiet=True)
            titles = " | ".join(f.title for f in res["docker"])
            assert "data disk" in titles and "VM system disk" in titles
            assert all(f.action == cm.ACT_NONE and not f.cmds for f in res["docker"])
            cm.area_view(ctx, res, "docker", {"dry": False})
        assert "open Colima" in out.getvalue()
        assert not mutating(calls)


def test_colima_drill_lists_images_containers_volumes_pods():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        with stub_subprocess(canned, which=WH) as calls, terminal(True, ["b"]) as out:
            assert cm.colima_drill(stub_ctx(), {"dry": False}) is False
        text = out.getvalue()
        for want in ("old:1", "web:1", "dead-db", "runner", "dbdata", "default/web-abc", "kind-kind-cluster",
                     "in use by 1 container", "stop it yourself first", "kind Kubernetes cluster",
                     "system namespace"):
            assert want in text, want
        assert not mutating(calls)
        inv = cm.docker_inventory(sock)
        with stub_subprocess(canned, which=WH):
            inv = cm.docker_inventory(sock)
            ctxn, pods, _ = cm.kube_pods("default")
        byl = {i.label: i for i in inv["image"] + inv["container"] + inv["volume"] + pods}
        assert not byl["old:1"].blocked and byl["old:1"].size == 300_000_000
        assert byl["web:1"].blocked and byl["kindest/node:v1.33.1"].blocked
        assert not byl["dead-db"].blocked and byl["runner"].blocked.startswith("running")
        assert byl["kind-cluster-worker"].blocked == cm.KIND_WARNING          # stopped, still not selectable
        assert not byl["dbdata"].blocked and cm.VOLUME_WARNING in byl["dbdata"].note
        assert byl["busy"].blocked and ctxn == "kind-kind-cluster"
        assert byl["default/web-abc"].note.startswith("owned by ReplicaSet")
        assert "gone for good" in byl["default/lonely"].note
        assert byl["kube-system/coredns-1"].blocked and not byl["default/lonely"].blocked


def test_colima_remove_needs_typed_yes_and_never_forces():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        u = "unix://" + sock
        with stub_subprocess(canned, which=WH) as calls:
            inv = cm.docker_inventory(sock)
            _, pods, _ = cm.kube_pods("default")
        pick = {i.label: i for i in inv["image"] + inv["container"] + inv["volume"] + pods}
        sel = [pick[k] for k in ("old:1", "dead-db", "dbdata", "default/lonely")]
        for answer in ("", "y", "no", "YESS"):
            with stub_subprocess(canned, which=WH) as calls, terminal(True, [answer]):
                assert cm.colima_remove(sel, sock, "kind-kind-cluster", "default", False) == 0
            assert not mutating(calls), answer
        with stub_subprocess(canned, which=WH) as calls, terminal(True, ["yes"]) as out:
            assert cm.colima_remove(sel, sock, "kind-kind-cluster", "default", False) == 4
        assert mutating(calls) == [["docker", "--host", u, "rmi", "old:1"],
                                   ["docker", "--host", u, "rm", "0a" * 32],
                                   ["docker", "--host", u, "volume", "rm", "dbdata"],
                                   ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "lonely", "-n",
                                    "default"]]
        assert not any(x.startswith("-") and x not in ("--host", "--context", "-n") for a in mutating(calls)
                       for x in a) and not any("-f" in a or "--force" in a for a in calls)
        text = out.getvalue()
        assert "cannot be undone" in text and "gone for good" in text and "freed about" in text
        log = open(cm.LOG_FILE).read()
        assert log.count("removed ") == 4 and "removed image old:1" in log and "docker system df" in log
        assert not cm._MUTATION_ARMED


def test_colima_remove_dry_run_mutates_nothing():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        with stub_subprocess(canned, which=WH):
            inv = cm.docker_inventory(sock)
            _, pods, _ = cm.kube_pods("default")
        sel = [i for i in inv["image"] + inv["volume"] + pods if not i.blocked]
        with stub_subprocess(canned, which=WH) as calls, terminal(True, []) as out:     # no answer is ever asked
            assert cm.colima_remove(sel, sock, "kind-kind-cluster", "default", True) == 0
        assert not mutating(calls) and not calls and "DRY-RUN" in out.getvalue() and "rmi old:1" in out.getvalue()
        assert "DRYRUN" in open(cm.LOG_FILE).read()


def test_colima_remove_rechecks_and_reports_docker_refusal():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        with stub_subprocess(canned, which=WH):
            inv = cm.docker_inventory(sock)
        sel = [i for i in inv["image"] + inv["volume"] if not i.blocked]
        # meanwhile the image got used and the volume vanished
        now = _df([IMG_USED, dict(IMG_OLD, Containers="1"), IMG_KIND], CTRS, [VOLS[1]])
        _, canned2 = colima_up(T, H, df=now)
        with stub_subprocess(canned2, which=WH) as calls, terminal(True, ["yes"]) as out:
            assert cm.colima_remove(sel, sock, "kind-kind-cluster", "default", False) == 0
        assert not mutating(calls) and "in use by 1" in out.getvalue() and "no longer exists" in out.getvalue()
        # Docker itself refuses (rc 1): reported, not counted
        _, canned3 = colima_up(T, H, rm_rc=1)
        with stub_subprocess(canned3, which=WH) as calls, terminal(True, ["yes"]) as out:
            assert cm.colima_remove(sel, sock, "kind-kind-cluster", "default", False) == 0
        assert len(mutating(calls)) == 2 and "refused" in out.getvalue()


def test_colima_pods_quiet_when_cluster_unreachable_or_not_local():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H, pods=None)
        with stub_subprocess(canned, which=WH):
            assert cm.kube_pods("default") == ("", [], "")
        sock, canned = colima_up(T, H, ctx="prod-eks")
        with stub_subprocess(canned, which=WH) as calls:
            ctxn, pods, note = cm.kube_pods("default")
        assert pods == [] and "prod-eks" in note and not [a for a in calls if "prod-eks" in a[1:3]]


def test_colima_names_are_validated_and_nothing_else_can_run():
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        u = ["docker", "--host", "unix://" + sock]
        ok = [u + ["rmi", "old:1"], u + ["rm", "ab" * 32], u + ["volume", "rm", "dbdata"],
              ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "p-1", "-n", "default"]]
        assert all(cm._mutation_ok(a, sock, "kind-kind-cluster") for a in ok)
        bad = [u + ["rmi", "-f", "old:1"], u + ["rmi", "--force", "x"], u + ["rm", "-f", "ab" * 32],
               u + ["rm", "-fv", "ab" * 32], u + ["rm", "ab" * 32, "-f"], u + ["volume", "rm", "-f", "dbdata"],
               u + ["volume", "rm", "a;b"], u + ["volume", "rm", "$(x)"], u + ["volume", "rm", "-x"],
               u + ["rmi", "a b"], u + ["rm", "ABC"], u + ["system", "prune"], u + ["system", "prune", "-a"],
               u + ["volume", "prune"], u + ["rmi", "../x"],
               ["docker", "--host", "unix:///other.sock", "rmi", "old:1"], ["sudo"] + u + ["rmi", "old:1"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "p", "-n", "kube-system"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "p", "-n", "kube-foo"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "-A"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "--all", "-n", "default"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "ns", "default"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "node", "n", "-n", "default"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "P_x", "-n", "default"],
               ["kubectl", "--context", "prod", "delete", "pod", "p", "-n", "default"],
               ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "p", "-n", "default", "--force"],
               ["colima", "delete"], ["kind", "delete", "cluster"]]
        assert not any(cm._mutation_ok(a, sock, "kind-kind-cluster") for a in bad), \
            [a for a in bad if cm._mutation_ok(a, sock, "kind-kind-cluster")]
        # not armed / not at a terminal: refused even for a valid command
        with stub_subprocess(canned, which=WH) as calls, terminal(True):
            for a in ok:
                try:
                    cm._run_mutation(a, sock, "kind-kind-cluster")
                    assert False, a
                except cm.ScanPurityError:
                    pass
        assert not calls
        cm._MUTATION_ARMED = True
        try:
            with stub_subprocess(canned, which=WH) as calls, terminal(False):
                try:
                    cm._run_mutation(ok[0], sock, "kind-kind-cluster")
                    assert False
                except cm.ScanPurityError:
                    pass
            assert not calls
        finally:
            cm._MUTATION_ARMED = False


def test_colima_scan_stays_read_only_and_drill_is_unreachable_without_terminal():
    import inspect
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        u = ["docker", "--host", "unix://" + sock]
        with stub_subprocess(canned, which=WH) as calls, terminal(False):
            for bad in (u + ["rmi", "old:1"], u + ["rm", "ab" * 32], u + ["volume", "rm", "dbdata"],
                        u + ["system", "prune"], u + ["images"], u + ["ps", "-a"],
                        ["kubectl", "--context", "kind-kind-cluster", "delete", "pod", "p", "-n", "default"],
                        ["kubectl", "--context", "prod", "get", "pods", "-A", "-o", "json", "--request-timeout=8s"],
                        ["kubectl", "--context", "kind-kind-cluster", "get", "secrets", "-A", "-o", "json",
                         "--request-timeout=8s"]):
                assert refused(bad), bad
            for good in (u + ["system", "df", "-v", "--format", "{{json .}}"], ["kubectl", "config", "current-context"],
                         ["kubectl", "--context", "kind-kind-cluster", "get", "pods", "-A", "-o", "json",
                          "--request-timeout=8s"]):
                assert not refused(good), good
            # --clean all -y, --scan, and a non-terminal run of the menu never remove anything
            cm.main(["--clean", "all", "-y", "--area", "docker"])
            cm.main(["--scan"])
            assert cm.colima_drill(stub_ctx(), {"dry": False}) is False
        with stub_subprocess(canned, which=WH) as calls, terminal(True, []) as out:
            assert cm.colima_drill(stub_ctx(yes=True), {"dry": False}) is False        # -y: refused
        assert not mutating(calls) and not calls
        assert "never with -y" in out.getvalue()
        for fn in (cm.Executor, cm.main, cm.interactive, cm.scan_all, cm.scan_docker, cm.execute):
            assert "colima_drill(" not in inspect.getsource(fn) and "colima_remove(" not in inspect.getsource(fn)
        assert "colima_drill(" in inspect.getsource(cm.area_view)


def test_colima_drill_end_to_end_stopped_says_start_colima():
    with sandbox() as (T, H):
        colima_home(H)
        with stub_subprocess(CANNED, which=WH) as calls, terminal(True) as out:
            assert cm.colima_drill(stub_ctx(), {"dry": False}) is False
        assert "Start Colima" in out.getvalue() and not calls
    with sandbox() as (T, H):
        sock, canned = colima_up(T, H)
        # number 1 is the only selectable image (old:1); then yes; Enter; back
        with stub_subprocess(canned, which=WH) as calls, terminal(True, ["1", "yes", "", "b"]) as out:
            assert cm.colima_drill(stub_ctx(), {"dry": False}) is True
        assert mutating(calls) == [["docker", "--host", "unix://" + sock, "rmi", "old:1"]]


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_") and callable(fn):
            fn()
            print("ok ", name)
    print("ALL TESTS PASSED")
