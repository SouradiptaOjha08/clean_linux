<div align="center">

```
        _                             _  _
  ___  | |  ___   __ _  _ __         | |(_) _ __   _   _ __  __
 / __| | | / _ \ / _` || '_ \        | || || '_ \ | | | |\ \/ /
| (__  | ||  __/| (_| || | | |       | || || | | || |_| | >  <
 \___| |_| \___| \__,_||_| |_| _____ |_||_||_| |_| \__,_|/_/\_\
                              |_____|
```

### A deep cleaner for Linux that shows you everything before it touches anything

**27 areas scanned · a recommendation for every item · nothing deleted without your OK**

![Linux](https://img.shields.io/badge/Linux-Ubuntu%20based-FCC624?logo=linux&logoColor=black)
![Python](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)
![Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen)
![Status](https://img.shields.io/badge/status-beta-orange)
![License](https://img.shields.io/badge/license-MIT-blue)

[Quick start](#quick-start) · [What it cleans](#what-it-cleans-27-areas) · [Safety](#safety-first) · [Usage](#usage) · [Uninstaller](#installed-applications-uninstaller) · [Ignore list](#ignore-list) · [Limitations](#honest-limitations) · [Help test it](#help-test-it)

</div>

---

> **Status: beta.** clean_linux was developed and tried mainly on one machine (Zorin OS 18.2, which is based on Ubuntu 24.04, with Python 3.12), using scan and dry-run runs plus the author's own cleaning runs and a test suite that works on fake home folders. Other distributions and other setups are untested. Read the list before you let it remove anything, and keep a backup.

## Why clean_linux?

Most cleaners either delete a fixed list of folders blindly, or hide what they do behind a big "Clean" button.
clean_linux shows you what it finds, tells you *why* it looks like junk and what happens after you remove it, and lets you decide.

| | |
|---|---|
| **Looks past a fixed list** | Looks for leftovers of uninstalled apps by matching your config and data folders against what is installed (dpkg, Flatpak, `.desktop` files, `PATH`). |
| **A verdict for every item** | Each finding is tagged **✔ RECOMMENDED**, **? REVIEW** or **■ KEEP**, with a reason and an "after" note. |
| **Guarded** | Protected locations, no symlink following, personal files go to the Trash, running apps are skipped, actions are logged. |
| **Built for developers too** | node_modules, venvs, build outputs, Gradle/Maven/npm/pip caches, Docker and Colima (sizes shown while Colima runs; you remove images/containers/volumes/pods yourself), JetBrains, VS Code family, local AI models. |
| **No dependencies** | One Python file using only the standard library. No installer, no background daemon, no telemetry. |

It is the Linux counterpart of [clean_mac](https://github.com/SouradiptaOjha08/clean_mac); see [What the macOS version has that Linux doesn't](#what-the-macos-version-has-that-linux-doesnt).

---

## What it looks like

An illustration of the dashboard (sizes and counts are placeholders; yours depend on your machine):

```
══════════════════════════════════════════════════════════════════════════════════
  clean_linux 1.0.0 — Linux cleaner for <your distribution>
══════════════════════════════════════════════════════════════════════════════════
  Disk /: <free> GB free of <total> GB (<used>% used)
  Running apps are protected · personal files go to the Trash · system items need your sudo password at the terminal · every action is logged

   #  Area                                      Recommended       Review   Items
   1  Trash                                               —            —       ·
   2  User Caches                                   120 MB            —       4
   3  Logs, Journal & Crash Reports                  35 MB            —       3
   …
  ────────────────────────────────────────────────────────────────────────────────
      TOTAL                                          1.2 GB       2.4 GB      28

  [1-27] open an area   S smart-clean all RECOMMENDED   F full report   E export JSON
  D toggle dry-run   W ignore list   R re-scan   Q quit
```

Opening an area lists every item with its verdict, where it is, why it was flagged and what happens after:

```
── 2. User Caches ── ~/.cache and other regenerable caches
    1. ✔ RECOMMENDED  Cache: example-app                                                 80 MB
        ~/.cache/example-app  (3 items)
        Why: Cache files the app re-creates automatically.
        After: The app may be a little slower the first time.
```

---

## Quick start

> **Requirements:** Linux and Python 3.10 or newer. The package features need a Debian/Ubuntu-style system (`dpkg`, `apt`); Flatpak and Snap are used when present. Only an Ubuntu 24.04 based system (Zorin OS) with Python 3.12 has been tried.

```bash
# 1. Download
curl -fsSL https://raw.githubusercontent.com/SouradiptaOjha08/clean_linux/main/clean_linux.py -o clean_linux.py

# 2. Look first. This removes nothing
python3 clean_linux.py --scan

# 3. See what Smart Clean would do, including the root commands
python3 clean_linux.py --dry-run --clean recommended --print-sudo

# 4. Clean interactively
python3 clean_linux.py
```

<details>
<summary><b>Or clone the repository</b></summary>

```bash
git clone https://github.com/SouradiptaOjha08/clean_linux.git
cd clean_linux
python3 clean_linux.py --scan
```
</details>

Do **not** run it with `sudo`. It refuses to start as root, and asks for your password itself when a system item needs it.

Optional: make it available everywhere.

```bash
mkdir -p ~/.local/bin && ln -s "$PWD/clean_linux.py" ~/.local/bin/clean_linux
```

---

## What it cleans (27 areas)

| # | Area | Key | Highlights |
|--:|---|---|---|
| 1 | **Trash** | `trash` | Your home Trash and Trash folders on other drives |
| 2 | **User Caches** | `caches` | `~/.cache`, including caches of apps that are no longer installed |
| 3 | **Logs, Journal & Crash Reports** | `logs` | App logs, rotated `/var/log` files, systemd journal, crash dumps |
| 4 | **Temporary Files** | `temp` | Stale files you own in `/tmp` and `/var/tmp` |
| 5 | **Browsers** | `browsers` | Brave, Chrome, Chromium, Edge, Vivaldi, Opera, Firefox (native and Flatpak): caches, on-device AI models, leftovers of browsers you removed |
| 6 | **App Internal Caches** | `appcache` | Electron/Chromium app caches, Flatpak app caches |
| 7 | **Old Versions & Update Leftovers** | `updates` | Old JetBrains version folders, versions behind `current` links, updater downloads, `*.old` binaries, unpacked archives, older AppImages |
| 8 | **Uninstalled App Leftovers** | `leftovers` | `~/.config`, `~/.local/share` and dot-folders of apps that are gone, small ones included |
| 9 | **Startup Items & Launchers** | `startup` | Broken autostart entries, user services and menu launchers |
| 10 | **Unused Applications** | `unused` | Flatpak apps you have not used in 120+ days |
| 11 | **Code Editors** | `editors` | VS Code, VSCodium, Cursor, Windsurf and relatives: old extensions, caches, state of deleted projects |
| 12 | **Developer Tools & Package Caches** | `dev` | npm, Yarn, pnpm, pip, Poetry, uv, Go, Cargo, Maven, Gradle, Sonar, NVM, local AI models and LM Studio engines |
| 13 | **Project Junk** | `projects` | `node_modules`, venvs, `target/`, `build/`, `__pycache__`, rated by how long the project has been untouched |
| 14 | **Docker / Colima** | `docker` | Always shows how much space Colima's disks and logs take; Docker and Kubernetes usage only while Colima runs (sizes are information). Key `c` opens Colima: list its images, containers, volumes and pods and remove the ones you pick, one confirmed batch at a time |
| 15 | **Wine & Bottles** | `wine` | Wine prefix, Bottles templates and runners, Wine caches |
| 16 | **Hidden Space Hogs** | `hogs` | Huge files inside app data and dot-folders, plus info on swap and system Flatpak size |
| 17 | **Downloads Folder** | `downloads` | Used installers, partial and old downloads |
| 18 | **Large Files** | `large` | The biggest files in your home folder |
| 19 | **Duplicate Files** | `dupes` | Identical files stored more than once |
| 20 | **Duplicate Packages** | `duppkgs` | The same app as `.deb` and Flatpak (or Flatpak system and user), installers of installed packages, two NVIDIA drivers or JDKs |
| 21 | **Clutter** | `clutter` | `.DS_Store`, `._` files, `Thumbs.db`, lock files, broken links, empty folders, old screenshots |
| 22 | **APT Packages & Kernels** | `packages` | apt cache, autoremove, config left by removed packages, old kernels and headers |
| 23 | **Flatpak** | `flatpak` | Unused runtimes, removed deployments, data of uninstalled apps |
| 24 | **Snap** | `snap` | Disabled snap revisions, snapd cache |
| 25 | **GPU Shader Caches** | `shaders` | NVIDIA and Mesa shader caches (native and Flatpak) |
| 26 | **Backups & Snapshots** | `snapshots` | Timeshift status, information only |
| 27 | **Maintenance Tasks** | `maint` | Font cache, menu database, search index, DNS, RAM caches, TRIM, startup applications |

An area shows nothing when its tool or folder is absent. `clean_linux --list-areas` prints the same keys.

---

## How to read the verdicts

| Verdict | Meaning | Smart Clean touches it? |
|---|---|:-:|
| **✔ RECOMMENDED** | Regenerated automatically, or plain junk. | Yes |
| **? REVIEW** | Probably not needed, but it is your data or your choice (old downloads, leftovers, duplicates, AI models, Maven and Gradle caches). | No, only if you pick it |
| **■ KEEP** | Shown for information. Many cannot be acted on at all (a browser profile with your passwords, the swap file). The few that can (for example `~/.wine`) need you to type `yes`. | No |

Every item also says **Why** it was flagged and what happens **After** you remove it.

**"Empty the Trash" is REVIEW**, so Smart Clean never does it. Emptying is permanent; look in the Trash first.

---

## Safety first

**Never deleted or trashed:**

- **Credential stores:** `~/.ssh`, `~/.gnupg`, `~/.pki`, `~/.password-store`, `~/.local/share/keyrings`, `~/.local/share/kwalletd`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.config/gh`, `~/.config/github-copilot`, `~/.config/docker-secrets-engine`, `~/.config/goa-1.0`.
- **Mail, remote desktop and photo databases:** `~/.thunderbird`, `~/.config/evolution`, `~/.local/share/evolution`, `~/.config/remmina`, `~/.local/share/remmina`, `~/.local/share/shotwell`, `~/.local/share/gnome-photos`.
- **AI agent data:** `~/.claude`, `~/.codex`, `~/.copilot`, `~/.gemini`, `~/.junie`, `~/.cline`, `~/.cagent`, `~/.config/cagent`, `~/.config/Codex`, `~/.config/opencode`, `~/.local/share/opencode`, the opencode Flatpak's data and config.
- **Claude desktop** (`~/.config/Claude`): protected, except its internal caches, crash dumps and old bundled Claude Code versions.
- **LM Studio:** conversations, credentials and settings are protected. Only downloaded models (Trash only) and old inference engines are ever offered.
- **Files that look like secrets** (keys, tokens, `.env`, `.netrc`, browser login and cookie files and the like), and anything inside `.git`, `.svn` or `.hg`. The large-file and duplicate searches do not list or hash them.
- **The top level of your home folder:** your standard folders and the dotfiles in it. A folder directly inside `~`, `~/.config`, `~/.local/share` or `~/.var/app` can only be moved to the Trash, never deleted outright.
- **Live sessions:** the X11 and ICE socket folders, `/run/user/<uid>`, and `/tmp/claude-<uid>` (session folder of a running AI agent).
- **System folders and other users' homes:** `/etc`, `/usr`, `/boot`, `/opt`, `/var/lib`, `/var/cache` and the rest. There are a few narrow exceptions: rotated logs in `/var/log`, crash reports, removed Flatpak deployments, the snapd cache, module folders of kernels that are no longer installed, and broken links in `/usr/local/bin`. Package clean-up goes through `apt`, `flatpak` and `snap` themselves.

**How it behaves:**

- **Symlinks are never followed**, and a symlinked parent cannot be used to get around the protected list.
- **Your files go to the Trash:** downloads, large files, duplicates, leftovers, AI models. Caches and other regenerable junk are deleted permanently.
- **Folders holding keys or login files** are not deleted permanently, even inside an allowed location.
- **Running apps are skipped**, unless you pass `--force-running`.
- **sudo is never run silently.** Scan and dry-run never use sudo. System items run only when you confirm at the terminal and type your password into sudo's own prompt; `--print-sudo` shows the commands instead. With `--yes`, or without a terminal, they are skipped.
- **apt and flatpak show their own confirmation** before removing packages or apps (clean_linux never passes `-y`, and sets `APT::Get::Assume-Yes=false` for its apt commands). clean_linux asks its own `[y/N]` first either way.
- **Dry-run** (`D` in the menu, or `--dry-run`) shows what would happen. No file is changed; only the log file is appended to.
- **`--clean all` leaves some things out** and prints them: large files, duplicate files and packages, files in Music/Pictures/Videos/Documents, LM Studio models and "Empty the Trash" (which is REVIEW, not RECOMMENDED). Pick those by number in the menu.
- **Git, in every area:** no folder that contains a `.git` (or is itself a bare repository) is deleted or trashed, and no file or folder tracked by an enclosing repository (the `.git/index` is read directly; an unreadable index counts as tracked). "Empty the Trash" leaves items holding a repository in the Trash. Bare "dotfiles" repositories with HOME as work tree are recognised at `~/.dotfiles`, `~/.cfg`, `~/.dots` and yadm's location only; one kept elsewhere is **not** detected.
- **Removed packages with leftovers:** an `rc` package is offered for purge only when every line of its removal script is on a short list of known-harmless lines and its kernel version (if any) is neither installed nor running. All others (for example old NVIDIA driver packages) are listed as KEEP.
- **Colima, Docker, Kubernetes: sizes are information, removals are yours.** The area always shows the size of Colima's disks and logs (just files). Docker and Kubernetes are queried only while Colima runs (checked through `/proc`; while it is stopped nothing is queried, and clean_linux never starts it). No scan, `--clean`, `-y` or Smart Clean ever removes anything there, and `~/.kube`, `~/.kind`, `~/.minikube`, `~/.colima`, `~/.config/colima`, `~/.lima`, `~/.local/share/lima`, `~/.cache/{lima,colima}`, `/var/lib/docker`, `/var/lib/containerd` and `/opt/containerd` are protected from every area. Scans run only read-only queries (`docker system df`, `kubectl get pods`). In the interactive area view, key `c` opens a read-only list of the images, containers, volumes and Kubernetes pods (current kubectl context; local `kind-*` / `colima` clusters only). You pick items by number and remove them as one batch: the exact commands and sizes are listed, you must type `yes` (Enter cancels), a dry-run (`d`) only prints the commands, and each item is re-checked right before its command. Commands: `docker rmi <image>`, `docker rm <stopped container>`, `docker volume rm <volume>`, `kubectl delete pod <pod> -n <namespace>`, never with `-f`/`--force`, never through a shell, no sudo. Docker refuses anything in use, which is shown. Running containers, kind cluster node containers, pods in `kube-system` and other system namespaces are not selectable. Volumes may hold database data and cannot be recovered; pods owned by a Deployment/ReplicaSet/StatefulSet are recreated, unmanaged pods are gone for good. Nodes, clusters, namespaces, the Colima VM and its disks, `docker system prune` and `colima delete` are never run. Needs a terminal; refused with `-y` and in scripts. A downloaded folder holding a `colima.yaml` or kubeconfig is information only too.
- **Duplicate packages** are REVIEW or information, never RECOMMENDED, and never part of `--clean all` or `a`. A `.deb` is offered for removal only if `apt-get -s remove` shows that nothing else changes; you cannot remove every copy of an app, in one pick or several; Flatpak data is never deleted.
- **Home folder:** it comes from the account database (`pwd`), not from `$HOME`. `XDG_CONFIG_HOME` and `XDG_STATE_HOME` are honoured.
- **Log:** `~/.local/state/clean_linux/clean_linux.log` records what was done and what the safety rules refused. It contains file paths.
- **Ignore list:** paths, globs or keywords in `~/.clean_linux_ignore` are never touched; see [Ignore list](#ignore-list).

A guard is code, and code can have mistakes. Keep a backup.

---

## Usage

The examples assume the optional symlink above; otherwise use `python3 clean_linux.py`.

```bash
clean_linux                               # interactive dashboard
clean_linux --scan                        # full report, removes nothing
clean_linux --clean recommended           # clean every RECOMMENDED item (asks first)
clean_linux --clean all                   # RECOMMENDED + REVIEW items
clean_linux --area caches,logs --scan     # only some areas
clean_linux --dry-run --clean all         # simulate everything
clean_linux --scan --print-sudo           # report, plus root commands to run yourself
clean_linux --json report.json            # export the findings
clean_linux --list-areas                  # show all area keys
clean_linux --list-apps                   # list installed applications (read-only)
```

<details>
<summary><b>All options</b></summary>

| Option | Description |
|---|---|
| `--scan` / `--report` | Print the full report and exit |
| `--clean recommended\|all` | Clean without the menu |
| `--area a,b,c` | Limit to specific areas (see `--list-areas`) |
| `--dry-run` | Simulate; change no files (the log is still appended) |
| `-y`, `--yes` | Don't ask for confirmation. Items that need sudo or your answer at the terminal are skipped |
| `--print-sudo` | Never run root commands; print them for you to run |
| `--force-running` | Also clean items of running apps |
| `--large-mb N` | Large-file threshold (default 200 MB) |
| `--dupe-mb N` | Minimum size for duplicate detection (default 1 MB) |
| `--old-days N` | Age of an "old download" (default 90 days) |
| `--unused-days N` | Age of an "unused app" (default 120 days) |
| `--keep-kernels N` | Fallback kernels to keep besides the running and the newest one (default 1) |
| `--journal-mb N` | Size to shrink the systemd journal to; it is only offered when larger (default 200) |
| `--json FILE` | Write the report as JSON |
| `--list-areas` | List area keys and exit |
| `--list-apps` | List installed applications and whether each can be uninstalled, then exit |
| `--no-color` | Plain output |
| `--version` | Print the version |
| `-h`, `--help` | Show the help |

</details>

<details>
<summary><b>Interactive keys</b></summary>

**Dashboard:** `1-27` open area · `A` installed applications · `S` Smart Clean (all RECOMMENDED) · `F` full report · `E` export JSON · `D` dry-run · `W` ignore list · `R` re-scan · `Q` quit

**Inside an area:** `r` clean RECOMMENDED · `a` clean RECOMMENDED + REVIEW · `1,3-5` clean selected · `i 2` details of item 2 · `x 2` always ignore · `b` back

Items are grouped under RECOMMENDED, REVIEW and KEEP. For REVIEW items only: `v 2` reviews what is inside (biggest entries with dates, and why) and `o 2` prints where it is and opens the containing folder.

**Installed applications (`A`):** `v 4` review the removal plan · `o 4` where it is · `r 4` uninstall that app · `/text` filter (`/` clears) · `b` back

</details>

---

## Ignore list

Anything that matches a line in `~/.clean_linux_ignore` is never touched. That includes folders that **contain** a match: a folder with an ignored file inside is never trashed or deleted as a whole. Open the list with `W` in the dashboard, or press `x N` on an item to add it (this only writes a specific path, never a broad folder such as `~/.cache`).

One entry per line, in three forms:

| Form | Looks like | Matches |
|---|---|---|
| **path** | starts with `/` or `~`, no `*?[` | that path, everything inside it, and its parent folders |
| **glob** | contains `*`, `?` or `[` | with a leading `/` or `~`: the full path; otherwise the file name (and the full path). `*` also matches across `/` |
| **keyword** | any other text | any path that contains it, ignoring case |

A line is a comment only when it starts with `#`; do not put a comment after an entry.

```
# ~/.clean_linux_ignore
~/Downloads/keep-this.deb
~/Videos/*
*.iso
my-project-workspace
```

The four lines are an exact path, a glob on the full path, a glob on file names, and a keyword.

---

## Installed Applications (uninstaller)

Press `A` on the dashboard, or run `clean_linux --list-apps` for a read-only list. It shows every application with a menu entry, every Flatpak app and the programs installed by hand (`/opt`, `~/.local/bin`, `/usr/local/bin`), biggest first.

| Key | What it does |
|---|---|
| `v 4` | Review the removal plan: the uninstall step, every place with data and whether it is selected, your files in it, and what stays and why |
| `o 4` | Print where it is and open the folder |
| `r 4` | Uninstall that one app: shows the plan, lets you add `+` items, then you type the app's name. apt and Flatpak still ask their own questions |
| `/text` | Filter the list (`/` clears); `b` goes back |

**Removing an app deletes its data permanently.** It does not go to the Trash. That includes its saved logins, cookies, caches and settings (the plan flags folders that hold logins or keys). It is not part of `--clean`, Smart Clean, `-y` or the report, and with dry-run on, `r` only shows what would happen.

- **What is looked at:** `~/.config`, `~/.local/share`, `~/.local/state`, `~/.cache`, the app's dot folder, `~/.var/app/<id>`, Flatpak overrides, autostart entries, your own launchers, icons, user services that start the app (with their `.timer`, `.path` and `.socket` units), and after an apt purge the folders in `/etc`, `/var/lib`, `/var/cache` and `/var/log` named exactly like the app's package or a package of the same source, owned by no package and named by no other package's install scripts (sudo). The rescan also reports dconf settings and default-app (`mimeapps.list`) entries that stay.
- **Exact names are selected.** Only the package name, the Flatpak id or a reverse-DNS desktop id count as exact. Look-alike names, a word from the `Exec` line or `StartupWMClass`, and `~/<AppName>` are listed with a `+` number and removed only if you add them. A shared vendor folder (`~/.config/BraveSoftware`, JetBrains ...) or a shared cache name (`thumbnails`, `huggingface`, `uv`, `go-build` ...) is never offered from one app's plan.
- **Deleted without asking:** only things that are certainly disposable.
  - Folders named `Cache`, `Code Cache`, `GPUCache`, `ShaderCache`, `GrShaderCache`, `DawnCache`, `logs`, `Crashpad`, `Crashes`, `Crash Reports`, `thumbnails`, but **inside them only files whose names look like cache content** (Chromium cache indexes and blocks, `*.log`, `*.dmp`, hashed names, images and the like). A database, note or document inside such a folder is **not** disposable: it is listed, asked about and included in the backup.
  - `*.log` files up to 4 KiB, lock and pid files up to 256 bytes, sockets, and zero-byte files (bigger ones may be a chat history or hold something, so they are asked about).
  - The app's own `~/.cache/<name>` folder, when the name matches case-sensitively. It must be that folder itself (a real folder directly inside `~/.cache`, never `~/.cache`, a link, a mount point, a git repository or a shared/vendor folder), with no credential-looking file in it (keys, tokens, `.pem`, `accounts.json`, `creds.json`, `keyring`, `auth/`, `hosts.yml`, logins, `.ssh`/`.gnupg`-type folders) and nothing unreadable; otherwise it is asked about.
- **Everything else asks.** Databases, `.json`, leveldb, `Preferences`, `Bookmarks`, `Login Data`, `*.torrent`, settings, unknown names, keys anywhere, and apps known to keep your work or chat history (for example HexChat, Pidgin, WeeChat, Obsidian) make the whole folder a question: `backup`, `delete` or `keep`. The question shows the folder size and its largest files that are not on the disposable list. **Enter keeps**; `b` or `d` must be typed. A folder you add with `+N` or pick at the rescan is always asked about. The last check before the delete uses the same rules, so a file added after you chose is refused.
- **A backup is the whole folder** in `~/app-backups/<app>/<time>/` (only cache-content files inside Cache, logs and similar folders are left out), links copied as links and never followed. Free space is checked first (size plus 1 GB). Afterwards the same files with the same sizes and modification times must be in the plan, in the source and in the copy; any mismatch keeps the folder and removes the half copy. User-written menu entries, launchers and systemd units that are removed are copied there first (if that copy fails, they stay). `~/app-backups` is protected: no scan (large files, duplicates, leftovers, `--clean`) can offer it.
- **Then it looks again** and lists whatever is still there, with the reason.
- **Stays:** `~/.ssh`, `~/.gnupg`, keyrings and keyring entries, `~/.aws`, `~/.kube`, password-store, agent data such as `~/.claude` and `~/.codex`, git repositories, your documents, folders shared with other software.
- **Never offered:** essential, required, important and standard packages; anything whose removal would also remove or install other packages (which protects desktop meta-packages such as `zorin-*` or `ubuntu-desktop`); the shell, terminals, Files, Settings, Software, package tools, drivers and kernels; container tools (Colima, Docker, kubectl, kind, Lima); running apps.
- **apt apps** are offered only when every line of their `postrm` and `prerm` scripts is on the known-harmless list. The step is `apt-get purge` of the app plus, when every one passes the same rules, the dependencies nothing else would need (named one by one, shown in the plan). If the program itself lives in a package that cannot be purged too, no data is deleted. This is strict: many ordinary packages are refused; use the Software app for those.
- **Flatpak apps** are uninstalled without `--delete-data` (the data is handled above), their permissions are reset, and `flatpak uninstall --unused` is offered unless it might touch an NVIDIA extension.
- **Tools in `~/.local/bin`** can be removed (a script is treated as possibly yours and asked about). Not the container tools.
- **Programs under `/opt` and other hand installs** (npm, pipx, uv, ...): their commands are printed; clean_linux removes nothing of them.

---

## How it decides

1. **Indexes what is installed:** dpkg packages, Flatpak apps, `.desktop` entries, commands in your `PATH`, folders under `/opt`, `/usr/lib` and `/usr/share`, and user services.
2. **Runs specific scanners first** (packages, Flatpak, browsers, editors, Docker, Wine, developer tools and so on) that know which sub-folders are safe.
3. **Runs generic scanners afterwards** (app caches, caches, leftovers, downloads, the home-folder walk) that skip what is already handled.
4. **Compares config and data folders against the index:** system plumbing is ignored, installed apps are kept, a matching vendor means REVIEW at most, no owner means leftover. Recently modified folders are assumed to be in use. If `dpkg-query` or `flatpak list` fails, nothing is treated as a leftover.
5. **Re-checks running apps and the safety rules** right before anything is removed.

---

## Honest limitations

clean_linux is **beta software** and it is not magic:

- **Tested mainly on one machine** (Zorin OS 18.2 on an Ubuntu 24.04 base, Python 3.12), with scan and dry-run runs plus the author's own cleaning runs and the test suite. Other distributions are untested; without `apt` and `dpkg` the package and leftover features will not work properly.
- **Leftover detection is heuristic.** It matches folder names to installed software, so it can be wrong. That is why leftovers are REVIEW and go to the Trash.
- **The uninstaller knows names, not programs.** A folder named differently from the app may not be listed at all; check with `o`. File names cannot tell a chat history from a debug log: small `.log` files are treated as disposable, apart from the known chat apps. Whatever is not on the disposable list is asked about, so most apps ask.
- **Timeshift is information only.** Snapshots are never deleted.
- **Docker and Kubernetes are only queried while Colima runs, and the area is hidden otherwise.** A native Docker engine is not queried; the scan starts nothing.
- **The count of unused Flatpak runtimes is an estimate.** Flatpak shows its own exact list before removing anything.
- **Cleaning never uninstalls `.deb` apps** except a duplicate of a Flatpak app that you pick by number, and "Unused Applications" covers Flatpak apps only. Uninstalling is done one app at a time under `A`.
- **Some things are list-only:** packages no repository offers any more, a second NVIDIA driver, broken system services, the profile of a browser that is no longer installed, an old Codex release inside `~/.codex`.
- **Browsers:** only those listed in the table above. Others, such as Zen, LibreWolf or Waterfox, have no dedicated handling.
- **Cloud-sync folders are not specially protected** (there is no iCloud on Linux). Put them on the [ignore list](#ignore-list).
- **Deliberately not done:** other users' accounts, `/var/lib/apt/lists`, Windows (BitLocker) partitions, apps under `/opt`, Bottles' bottles.

**Always run `--scan` or a dry-run first, and keep a backup.** The software is provided as is under the MIT license.

---

## What the macOS version has that Linux doesn't

clean_linux follows [clean_mac](https://github.com/SouradiptaOjha08/clean_mac) area by area. Of clean_mac's 23 areas, 21 exist here; clean_linux adds 6 of its own (Wine & Bottles, Duplicate Packages, APT Packages & Kernels, Flatpak, Snap, GPU Shader Caches). What has **no Linux counterpart**, and why:

| macOS feature | Why there is none on Linux |
|---|---|
| **Xcode & Simulators** (DerivedData, DeviceSupport, simulators, archives) | Xcode is macOS-only. Android SDK and Gradle caches are covered in Developer Tools. |
| **Apple Apps & Devices** (iPhone/iPad backups, `.ipsw` firmware, Mail downloads, Aerial videos, GarageBand and Photos libraries, Siri/Apple Intelligence assets) | These belong to Apple apps and device sync. Linux mail and photo databases are protected by path instead. |
| **APFS local snapshots** (Time Machine "purgeable" space) | An APFS/Time Machine feature. Linux has Timeshift: it is reported (information only), never changed. |
| **Full Disk Access** tip | Linux has no such permission system. Unreadable folders are simply counted and skipped. |
| **Receipts, privileged helpers and plug-ins** (`pkgutil`, LaunchDaemons helpers, prefPanes, audio drivers, QuickLook/Spotlight plug-ins) | Replaced by dpkg/apt: config left by removed packages is handled in APT Packages & Kernels. |
| **macOS-style leftover places** (Preferences, Saved Application State, HTTPStorages, WebKit, Containers, `/Library`, `/Users/Shared`) | macOS storage conventions. System folders are left to the package manager. |
| **Mac updaters** (Keystone, Google Updater, Sparkle, Microsoft AutoUpdate) | macOS-only. The Linux equivalents (updater downloads, `*.old` binaries) are in Old Versions. |
| **`.app` bundles, `.dmg`/`.pkg` installers, duplicate `.app` copies** | No app bundles on Linux. The counterparts are `.deb`/Flatpak/AppImage (Duplicate Packages, Downloads). |
| **Safari**, CocoaPods, Carthage | macOS and Apple platforms only. |
| **iCloud Drive protection** and cloud-only ("dataless") file detection | No iCloud on Linux; other sync folders are not special-cased (use the ignore list). |
| **`chflags` / immutable-flag handling** | Linux uses `chattr +i`, which needs root; such files are simply reported as failed. |
| **Spotlight (`mdfind`) app index** | Replaced by a dpkg/Flatpak/`.desktop` index and `/proc`. |
| **LaunchAgents/LaunchDaemons (`launchctl`)** | Replaced by systemd user units and autostart `.desktop` files. |
| **`--sudo` flag** | Not offered: root items run only interactively, or print with `--print-sudo`. |

Short Mac → Linux area mapping:

| clean_mac area | clean_linux |
|---|---|
| Trash, Caches, Logs, Temp, Browsers, App Internal Caches, Old Versions, Uninstalled App Leftovers, Unused Apps, Code Editors, Developer Tools, Project Junk, Docker/Colima, Hidden Space Hogs, Downloads, Large Files, Duplicates, Clutter | Same names and keys (`trash`, `caches`, `logs`, `temp`, `browsers`, `appcache`, `updates`, `leftovers`, `unused`, `editors`, `dev`, `projects`, `docker`, `hogs`, `downloads`, `large`, `dupes`, `clutter`) |
| Startup Items, Plug-ins & Receipts | Startup Items & Launchers (`startup`); receipts become APT Packages & Kernels (`packages`) |
| Xcode & Simulators, Apple Apps & Devices | none |
| APFS Local Snapshots | Backups & Snapshots (`snapshots`, Timeshift status only) |
| Maintenance Tasks | Maintenance Tasks (`maint`): Quick Look and LaunchServices resets become the thumbnail cache and `update-desktop-database`; DNS flush becomes `resolvectl flush-caches`; `purge` becomes dropping RAM caches |

---

## Troubleshooting

- **"Another package manager is running".** `apt`, `dpkg`, unattended upgrades or the software center is busy (the idle `packagekitd` daemon counts only while the apt/dpkg lock is held). Wait and try again; package and snap items are skipped until then.
- **"needs you at the terminal" / "needs administrator rights".** Run it interactively without `--yes`, or use `--print-sudo`.
- **An app's caches are skipped because it is running.** Quit the app (and any terminal started from inside it) and run again, or pass `--force-running`. Flatpak apps are detected through `flatpak ps`; truncated process names such as `tracker-miner-f` are normal (Linux cuts them at 15 characters).
- **Free space did not grow.** Items moved to the Trash still take space until you empty it.
- **Sizes differ from `du -h`.** clean_linux counts in units of 1000, like GNOME Files; `du -h` counts in units of 1024. A sparse file such as a VM disk also shows its larger "apparent" size.
- **Something you expected is missing.** It may be protected, ignored, claimed by another area or too small. The log may have `GUARD` lines saying what the safety rules filtered out.

---

## Help test it

This is a beta, and feedback makes it better. Please [open an issue](https://github.com/SouradiptaOjha08/clean_linux/issues) with:

- your distribution (`cat /etc/os-release`), kernel (`uname -r`) and `python3 --version`
- what went wrong, or what it flagged that it should not have (or missed)
- the relevant lines of the `--scan` output

> **Reports and logs contain file paths from your computer** (folder names, app names, sometimes project names). Remove anything private before sharing.

### Contributing and tests

Changing the code? Run the self-checks first. They touch only a temporary folder under `/var/tmp` with a fake home and stubbed commands, never your real files:

```bash
python3 tests/test_clean_linux.py
```

---

## License

MIT License, see [LICENSE](LICENSE).
