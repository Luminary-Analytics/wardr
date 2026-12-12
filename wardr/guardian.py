"""Unified Machine Guard: intruder/remote-access audit, hidden scripts & stealth process hunter."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import platform
import plistlib
import re
import stat
import subprocess
from xml.parsers.expat import ExpatError

from . import egress, watermarks


_MAX_FILE_BYTES = 256 * 1024
_MAX_PROCESSES = 2000

# Known remote-control, RMM, screen-sharing, and reverse-tunnel tools.
# Maps lowercase binary/process token -> (Friendly name, category, severity)
_REMOTE_ACCESS_PROCS: dict[str, tuple[str, str, str]] = {
    "screensharingd": ("macOS Screen Sharing", "Screen Sharing", "medium"),
    "ardagent": ("Apple Remote Desktop (ARD)", "Remote Management", "medium"),
    "teamviewer": ("TeamViewer Remote Control", "Remote Access App", "high"),
    "teamviewerd": ("TeamViewer Daemon", "Remote Access App", "high"),
    "teamviewer_service": ("TeamViewer Service", "Remote Access App", "high"),
    "anydesk": ("AnyDesk Remote Desktop", "Remote Access App", "high"),
    "rustdesk": ("RustDesk Remote Desktop", "Remote Access App", "high"),
    "remoting_host": ("Chrome Remote Desktop", "Remote Access App", "medium"),
    "chrome_remote_desktop_host": ("Chrome Remote Desktop", "Remote Access App", "medium"),
    "splashtop": ("Splashtop Remote Access", "Remote Access App", "high"),
    "sragent": ("Splashtop Streamer", "Remote Access App", "high"),
    "screenconnect": ("ScreenConnect / ConnectWise", "RMM Remote Tool", "high"),
    "connectwise": ("ConnectWise Control", "RMM Remote Tool", "high"),
    "logmein": ("LogMeIn Remote Access", "Remote Access App", "high"),
    "gotomypc": ("GoToMyPC Remote Access", "Remote Access App", "high"),
    "parsec": ("Parsec Remote Desktop", "Remote Access App", "medium"),
    "parsecd": ("Parsec Daemon", "Remote Access App", "medium"),
    "nxserver": ("NoMachine Remote Desktop", "Remote Access App", "medium"),
    "x11vnc": ("x11vnc Screen Server", "Screen Sharing", "high"),
    "xrdp": ("xRDP Remote Desktop Server", "Remote Desktop", "medium"),
    "wayvnc": ("WayVNC Screen Server", "Screen Sharing", "high"),
    "vncserver": ("VNC Server", "Screen Sharing", "high"),
    "xvnc": ("VNC Server", "Screen Sharing", "high"),
    "meshagent": ("MeshCentral Remote Agent", "RMM Remote Tool", "high"),
    "dwagent": ("DWService Remote Agent", "RMM Remote Tool", "high"),
    "tacticalrmm": ("Tactical RMM Agent", "RMM Remote Tool", "high"),
    "ngrok": ("ngrok Reverse Tunnel", "Reverse Tunnel", "high"),
    "cloudflared": ("Cloudflare Tunnel", "Reverse Tunnel", "medium"),
    "chisel": ("Chisel TCP Tunnel", "Reverse Tunnel", "high"),
    "frpc": ("FRP Reverse Proxy Client", "Reverse Tunnel", "high"),
    "bore": ("Bore TCP Tunnel", "Reverse Tunnel", "high"),
    "rathole": ("Rathole Reverse Tunnel", "Reverse Tunnel", "high"),
    "tmate": ("tmate Shared Terminal", "Reverse Tunnel", "high"),
}

_MULTIPLEXER_PROCS = frozenset({"tmux", "screen"})

# High-signal suspicious patterns for shell RC files, cron jobs, LaunchAgents, and git hooks.
_SCRIPT_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:sudo\s+)?(?:ba|z|da|k|c)?sh\b", re.I),
     "Remote download piped straight into a shell", "high"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,220}\|\s*(?:python3?|perl|ruby|node)\b", re.I),
     "Remote download piped into a script interpreter", "high"),
    (re.compile(r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,160}\|\s*(?:ba|z|da)?sh\b", re.I),
     "Base64-encoded payload decoded and executed by shell", "high"),
    (re.compile(r"\beval\s+[\"']?\$\(\s*(?:curl|wget|base64)\b", re.I),
     "Dynamic eval of downloaded or base64-decoded payload", "high"),
    (re.compile(r"/dev/(?:tcp|udp)/[0-9a-zA-Z.:-]+/[0-9]{1,5}", re.I),
     "Bash /dev/tcp or /dev/udp reverse-shell redirection", "critical"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}(?:\s-e\s|\s-c\s|/bin/(?:ba|z)?sh)", re.I),
     "Netcat interactive shell execution", "critical"),
    (re.compile(r"\bmkfifo\b[^\n]{0,160}\b(?:nc|ncat|telnet|openssl)\b", re.I),
     "Named-pipe reverse shell command", "critical"),
    (re.compile(r"\bpython3?\s+-c\s+['\"][^'\"]{0,300}(?:pty\.spawn|socket\.socket|urllib\.request|base64\.b64decode)", re.I),
     "Inline Python network/shell one-liner", "high"),
    (re.compile(r"\bosascript\b[^\n]{0,200}do\s+shell\s+script[^\n]{0,200}(?:curl|wget|base64|/tmp/)", re.I),
     "AppleScript invoking hidden download or encoded shell script", "high"),
    (re.compile(r"(?:^|[;\s])(?:export\s+)?(?:DYLD_INSERT_LIBRARIES|LD_PRELOAD)\s*=", re.M),
     "Dynamic library injection (LD_PRELOAD / DYLD_INSERT_LIBRARIES)", "high"),
    (re.compile(r"^\s*alias\s+(?:sudo|su|ssh|scp|gpg|aws|kubectl)\s*=", re.M),
     "Shell alias hijacking a security-sensitive command", "high"),
    (re.compile(r"\b(?:nohup|sh|bash|zsh)\s+(?:/tmp/|/var/tmp/|/dev/shm/|/Users/Shared/|\$HOME/\.[a-z0-9_-]+/)", re.I),
     "Hidden or temporary-folder background script launch", "medium"),
    (re.compile(r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,160}(?:-enc(?:odedcommand)?\b|-w\s+hidden\b|-windowstyle\s+hidden\b)", re.I),
     "Hidden or Base64-encoded PowerShell execution", "high"),
    (re.compile(r"\b(?:mshta|wscript|cscript|regsvr32)\b[^\n]{0,160}(?:https?://|%TEMP%|\\Temp\\)", re.I),
     "Windows LOLBin executing remote or temporary-folder script", "high"),
    (re.compile(r"\bPROMPT_COMMAND\s*=[^\n]{0,180}\b(?:curl|wget|nc|python|base64)\b", re.I),
     "Shell PROMPT_COMMAND hook executing network or encoded code", "high"),
)

# High-signal live running process patterns (command line).
_PROCESS_PATTERNS: tuple[tuple[re.Pattern[str], str, str], ...] = (
    (re.compile(r"/dev/(?:tcp|udp)/[0-9a-zA-Z.:-]+/[0-9]{1,5}", re.I),
     "Active reverse shell (/dev/tcp)", "critical"),
    (re.compile(r"\b(?:bash|sh|zsh)\s+-i\b[^\n]{0,80}>&", re.I),
     "Interactive redirected reverse shell", "critical"),
    (re.compile(r"\b(?:nc|ncat|netcat)\b[^\n]{0,120}(?:\s-e\s|\s-c\s)", re.I),
     "Active Netcat shell bridge", "critical"),
    (re.compile(r"\bsocat\b[^\n]{0,120}\bexec:", re.I),
     "Active Socat command-execution relay", "critical"),
    (re.compile(r"\bpython3?\s+-c\b[^\n]{0,240}\b(?:pty\.spawn|socket\.socket)\b", re.I),
     "Inline Python socket/PTY reverse shell", "critical"),
    (re.compile(r"\b(?:xmrig|minerd|cpuminer|ethminer|nbminer|t-rex)\b|stratum\+tcp://", re.I),
     "Cryptocurrency miner process signature", "high"),
    (re.compile(r"\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?)\b[^\n]{0,160}(?:-enc(?:odedcommand)?\s+[A-Za-z0-9+/=]{20,}|-windowstyle\s+hidden\b)", re.I),
     "Obfuscated or hidden PowerShell process", "high"),
    (re.compile(r"\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:ba|z|da)?sh\b", re.I),
     "Live remote script piped to shell", "high"),
    (re.compile(r"\bosascript\b[^\n]{0,180}do\s+shell\s+script[^\n]{0,180}(?:curl|wget|base64)", re.I),
     "AppleScript running hidden remote/encoded shell command", "high"),
)

# Legitimate temp-path substrings used by standard developer tools/compilers.
_BENIGN_TEMP_EXEC_TOKENS = (
    "go-build", "pytest", "cargo", "rustup", "esbuild", "tsx", "vite", "webpack",
    "homebrew", "pip-build", "uv-", "claude", "codex", "cursor", "vscode", "antigravity",
    "wardr", "python", "node_modules", ".app/contents/",
)

_SHELL_RC_REL_PATHS = (
    ".zshrc",
    ".zshenv",
    ".zprofile",
    ".bashrc",
    ".bash_profile",
    ".profile",
    ".config/fish/config.fish",
)

_WINDOWS_PROCS_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$procs = @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Select-Object -First @LIMIT@ ProcessId,ParentProcessId,Name,CommandLine | ForEach-Object {
        @{ pid = [int]$_.ProcessId; ppid = [int]$_.ParentProcessId; comm = [string]$_.Name; args = [string]$_.CommandLine }
    })
$runs = @()
foreach ($key in @('HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run')) {
    try {
        $props = Get-ItemProperty $key -ErrorAction SilentlyContinue
        if ($props) {
            foreach ($p in $props.PSObject.Properties) {
                if ($p.Name -notlike 'PS*') {
                    $runs += @{ source = $key; name = [string]$p.Name; value = [string]$p.Value }
                }
            }
        }
    } catch {}
}
@{ processes = $procs; runs = $runs } | ConvertTo-Json -Depth 4 -Compress
""".replace("@LIMIT@", str(_MAX_PROCESSES))


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _run_cmd(*args: str, timeout: float = 5.0) -> str | None:
    env = {**os.environ, "LC_ALL": "C"}
    try:
        res = subprocess.run(
            args,
            stdin=subprocess.DEVNULL,
            capture_output=True,
            env=env,
            timeout=timeout,
            check=False,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        return None
    if res.returncode == 0:
        return res.stdout.decode("utf-8-sig", errors="replace")
    return None


def _sanitize(value: str | None, limit: int = 200) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def _read_text_bounded(path: Path, limit: int = _MAX_FILE_BYTES) -> str | None:
    try:
        flags = os.O_RDONLY
        if os.name == "posix":
            flags |= os.O_NOFOLLOW | os.O_NONBLOCK
        else:
            flags |= os.O_BINARY
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            return handle.read(limit).decode("utf-8", errors="replace")
    except OSError:
        return None


def _read_bytes_bounded(path: Path, limit: int = 128 * 1024) -> bytes | None:
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except OSError:
        return None
    try:
        with os.fdopen(fd, "rb") as handle:
            info = os.fstat(handle.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
                return None
            return handle.read(limit)
    except OSError:
        return None


def _list_processes() -> tuple[list[dict], list[dict]]:
    """Return (processes, windows_run_entries) read-only and bounded."""
    system = platform.system()
    if system in ("Darwin", "Linux"):
        # Query args last (4 columns) so macOS paths containing spaces in `comm`
        # never corrupt column splitting or shift tokens into `args`.
        out = _run_cmd("/bin/ps", "-axo", "pid=,ppid=,user=,args=", timeout=5)
        if out is None:
            out = _run_cmd("/bin/ps", "-eo", "pid=,ppid=,user=,args=", timeout=5)
        if out is None:
            out = _run_cmd("ps", "-axo", "pid=,ppid=,user=,args=", timeout=5)
        if not out:
            return [], []
        procs: list[dict] = []
        for line in out.splitlines()[:_MAX_PROCESSES]:
            parts = line.strip().split(None, 3)
            if len(parts) < 4:
                continue
            try:
                pid = int(parts[0])
                ppid = int(parts[1])
            except ValueError:
                continue
            user = _sanitize(parts[2], 64)
            args = _sanitize(parts[3], 400)
            first_token = parts[3].split()[0] if parts[3].strip() else ""
            if ".app/Contents/MacOS/" in parts[3]:
                after_macos = parts[3].split(".app/Contents/MacOS/", 1)[1]
                comm_raw = after_macos.split(" -", 1)[0].split(" --", 1)[0].strip()
            else:
                comm_raw = Path(first_token).name if first_token else ""
            comm = _sanitize(comm_raw or first_token, 128)
            procs.append({"pid": pid, "ppid": ppid, "user": user, "comm": comm, "args": args})
        return procs, []

    if system == "Windows":
        powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
        encoded = base64.b64encode(_WINDOWS_PROCS_SCRIPT.encode("utf-16-le")).decode("ascii")
        out = _run_cmd(str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded, timeout=10)
        if not out:
            return [], []
        try:
            parsed = json.loads(out)
        except ValueError:
            return [], []
        raw_procs = parsed.get("processes")
        if isinstance(raw_procs, dict):
            raw_procs = [raw_procs]
        raw_runs = parsed.get("runs")
        if isinstance(raw_runs, dict):
            raw_runs = [raw_runs]
        procs = [p for p in (raw_procs or []) if isinstance(p, dict)]
        runs = [r for r in (raw_runs or []) if isinstance(r, dict)]
        return procs[:_MAX_PROCESSES], runs[:200]

    return [], []


def _remote_origin(host: str) -> bool:
    if not host or host in ("localhost", "console") or re.fullmatch(r":\d+(?:\.\d+)?|seat\d+|tmux", host):
        return False
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return True
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        address = address.ipv4_mapped
    return not address.is_loopback


def _parse_who_output(output: str) -> list[dict]:
    """Parse POSIX `who` output into structured local/remote login sessions."""
    sessions: list[dict] = []
    for raw_line in output.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        remote_host = ""
        host_match = re.search(r"\(([^()]+)\)\s*$", line)
        if host_match:
            remote_host = host_match.group(1).strip()
            line_wo_host = line[:host_match.start()].strip()
        else:
            line_wo_host = line
        parts = line_wo_host.split()
        if len(parts) < 2:
            continue
        user = _sanitize(parts[0], 64)
        tty = _sanitize(parts[1], 64)
        started = _sanitize(" ".join(parts[2:5]), 64)

        sessions.append({
            "user": user,
            "tty": tty,
            "started": started,
            "remote_host": remote_host,
            "is_remote": _remote_origin(remote_host),
        })
    return sessions


def _parse_quser_output(output: str) -> list[dict]:
    """Parse Windows `quser` / `query user` output."""
    sessions: list[dict] = []
    lines = output.splitlines()
    for line in lines[1:]:
        parts = line.lstrip("> ").split()
        if len(parts) < 3:
            continue
        user = _sanitize(parts[0], 64)
        session_name = _sanitize(parts[1], 64)
        is_remote = session_name.lower().startswith("rdp-tcp")
        sessions.append({
            "user": user,
            "tty": session_name,
            "started": "",
            "remote_host": "RDP" if is_remote else "",
            "is_remote": is_remote,
        })
    return sessions


def _collect_sessions_with_status() -> tuple[list[dict], bool]:
    system = platform.system()
    if system in ("Darwin", "Linux"):
        out = _run_cmd("/usr/bin/who", timeout=4)
        if out is None:
            out = _run_cmd("who", timeout=4)
        if out is None:
            return [], False
        sessions = _parse_who_output(out)
        return sessions, len(sessions) == sum(bool(line.strip()) for line in out.splitlines())
    if system == "Windows":
        out = _run_cmd("quser", timeout=4)
        if out is None:
            return [], False
        sessions = _parse_quser_output(out)
        return sessions, bool(sessions) and len(sessions) == sum(bool(line.strip()) for line in out.splitlines()[1:])
    return [], False


def _collect_sessions() -> list[dict]:
    sessions, _ = _collect_sessions_with_status()
    return sessions


def _audit_authorized_keys(home: Path) -> dict:
    """Inspect ~/.ssh/authorized_keys contents for remote login keys and forced-command backdoors."""
    keys: list[dict] = []
    backdoor_commands: list[dict] = []
    weak_keys: list[dict] = []
    for fname in ("authorized_keys", "authorized_keys2"):
        path = home / ".ssh" / fname
        text = _read_text_bounded(path, limit=128 * 1024)
        if not text:
            continue
        for line_no, raw in enumerate(text.splitlines(), start=1):
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            # Match key type anywhere (to support options prefix like command="...",no-pty ssh-ed25519 ...)
            key_match = re.search(
                r"\b(ssh-ed25519|ssh-rsa|ssh-dss|ecdsa-sha2-nistp(?:256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\s+(\S+)(?:\s+(.*))?$",
                stripped,
            )
            if not key_match:
                continue
            key_type = key_match.group(1)
            comment = _sanitize(key_match.group(3) or "(no comment)", 80)
            options_prefix = stripped[:key_match.start()].strip()
            has_forced_cmd = bool(re.search(r'\bcommand\s*=\s*"', options_prefix, re.I))
            entry = {
                "file": f"~/.ssh/{fname}",
                "line": line_no,
                "type": key_type,
                "comment": comment,
                "has_forced_command": has_forced_cmd,
            }
            keys.append(entry)
            if has_forced_cmd:
                backdoor_commands.append(entry)
            if key_type == "ssh-dss":
                weak_keys.append(entry)
    return {
        "key_count": len(keys),
        "keys": keys[:40],
        "forced_command_keys": backdoor_commands[:10],
        "weak_keys": weak_keys[:10],
    }


def _audit_uid_zero_accounts(passwd_path: Path | None = None) -> list[str]:
    if passwd_path is None:
        if platform.system() not in ("Darwin", "Linux"):
            return []
        passwd_path = Path("/etc/passwd")
    text = _read_text_bounded(passwd_path, limit=256 * 1024)
    if not text:
        return []
    extra: list[str] = []
    for line in text.splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split(":")
        if len(fields) >= 3 and fields[2] == "0":
            name = fields[0].strip()
            if name and name not in ("root",):
                extra.append(_sanitize(name, 64))
    return extra


def audit_intruders(
    *,
    processes: list[dict] | None = None,
    sessions: list[dict] | None = None,
    home: Path | None = None,
    passwd_path: Path | None = None,
) -> dict:
    """Answer 'Is anyone on my machine messing around?' across sessions, remote apps, SSH keys, and root accounts."""
    resolved_home = Path(home) if home is not None else Path.home()
    proc_list = processes if processes is not None else _list_processes()[0]
    if sessions is not None:
        sess_list = sessions
        sessions_available = True
    else:
        sess_list, sessions_available = _collect_sessions_with_status()

    remote_sessions = [s for s in sess_list if s.get("is_remote")]
    distinct_users = sorted({s["user"] for s in sess_list if s.get("user")})

    remote_tools: list[dict] = []
    multiplexers: list[dict] = []
    seen_tools: set[str] = set()
    my_pid = os.getpid()

    for proc in proc_list:
        if proc.get("pid") == my_pid:
            continue
        raw_comm = str(proc.get("comm") or "").replace("\\", "/")
        comm = Path(raw_comm).name.lower()
        if comm.endswith(".exe"):
            comm = comm[:-4]
        args_str = str(proc.get("args") or "")
        args_low = args_str.lower()
        first_arg = args_low.split()[0] if args_low.strip() else ""
        first_arg_base = Path(first_arg.replace("\\", "/")).name
        if first_arg_base.endswith(".exe"):
            first_arg_base = first_arg_base[:-4]
        matched_spec = _REMOTE_ACCESS_PROCS.get(comm) or _REMOTE_ACCESS_PROCS.get(first_arg_base)
        if matched_spec is not None and comm not in _REMOTE_ACCESS_PROCS and first_arg_base in _REMOTE_ACCESS_PROCS:
            comm = first_arg_base
        if matched_spec is None:
            for token, spec in _REMOTE_ACCESS_PROCS.items():
                if re.search(rf"(?:^|[\\/]){re.escape(token)}(?:\.exe)?(?:\s|$)", first_arg):
                    matched_spec = spec
                    comm = token
                    break
        if matched_spec is not None and comm not in seen_tools:
            seen_tools.add(comm)
            friendly, kind, sev = matched_spec
            remote_tools.append({
                "name": friendly,
                "kind": kind,
                "severity": sev,
                "process": proc.get("comm"),
                "pid": proc.get("pid"),
                "user": proc.get("user", ""),
                "detail": f"{friendly} is currently running (PID {proc.get('pid')}).",
            })
        elif comm in _MULTIPLEXER_PROCS:
            multiplexers.append({
                "process": comm,
                "pid": proc.get("pid"),
                "user": proc.get("user", ""),
            })

    ssh_keys = _audit_authorized_keys(resolved_home)
    extra_uid0 = _audit_uid_zero_accounts(passwd_path)

    high_remote_tools = [t for t in remote_tools if t["severity"] in ("critical", "high")]
    if remote_sessions or extra_uid0 or ssh_keys["forced_command_keys"] or high_remote_tools:
        verdict = "red"
    elif not sessions_available or remote_tools or ssh_keys["weak_keys"] or len(distinct_users) > 1:
        verdict = "amber"
    else:
        verdict = "green"

    return {
        "checked_at": _utc_now(),
        "verdict": verdict,
        "sessions_available": sessions_available,
        "sessions": sess_list[:40],
        "remote_sessions": remote_sessions[:20],
        "distinct_users": distinct_users,
        "remote_tools": remote_tools[:30],
        "multiplexers": multiplexers[:15],
        "ssh_authorized_keys": ssh_keys,
        "extra_uid0_accounts": extra_uid0,
        "summary": {
            "total_sessions": len(sess_list),
            "remote_session_count": len(remote_sessions),
            "remote_tool_count": len(remote_tools),
            "high_risk_tool_count": len(high_remote_tools),
            "authorized_key_count": ssh_keys["key_count"],
            "forced_command_count": len(ssh_keys["forced_command_keys"]),
            "extra_uid0_count": len(extra_uid0),
        },
    }


def _scan_text_for_script_patterns(text: str, source: str, category: str) -> list[dict]:
    hits: list[dict] = []
    for line_no, raw_line in enumerate(text.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        for regex, reason, sev in _SCRIPT_PATTERNS:
            if regex.search(stripped):
                hits.append({
                    "category": category,
                    "severity": sev,
                    "source": source,
                    "line": line_no,
                    "title": reason,
                    "snippet": _sanitize(stripped, 140),
                })
                break
        if len(hits) >= 12:
            break
    return hits


def _safe_is_dir(path: Path) -> bool:
    try:
        return path.is_dir()
    except OSError:
        return False


def _safe_is_regular(path: Path) -> bool:
    try:
        return path.is_file() and not path.is_symlink()
    except OSError:
        return False


def _audit_cron_jobs() -> tuple[int, list[dict]]:
    if platform.system() not in ("Darwin", "Linux"):
        return 0, []
    findings: list[dict] = []
    job_count = 0

    user_cron = _run_cmd("/usr/bin/crontab", "-l", timeout=4)
    if user_cron:
        active_lines = [ln.strip() for ln in user_cron.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        job_count += len(active_lines)
        findings.extend(_scan_text_for_script_patterns(user_cron, "user crontab", "Scheduled Cron"))

    for cron_path in (Path("/etc/crontab"),):
        content = _read_text_bounded(cron_path, limit=64 * 1024)
        if content:
            active_lines = [ln.strip() for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#")]
            job_count += len(active_lines)
            findings.extend(_scan_text_for_script_patterns(content, str(cron_path), "System Cron"))

    cron_d = Path("/etc/cron.d")
    if _safe_is_dir(cron_d):
        try:
            for entry in sorted(cron_d.iterdir())[:40]:
                if _safe_is_regular(entry):
                    content = _read_text_bounded(entry, limit=64 * 1024)
                    if content:
                        job_count += sum(1 for ln in content.splitlines() if ln.strip() and not ln.strip().startswith("#"))
                        findings.extend(_scan_text_for_script_patterns(content, str(entry), "System Cron"))
        except OSError:
            pass
    return job_count, findings


def _audit_macos_launch_plists(home: Path) -> tuple[int, list[dict]]:
    if platform.system() != "Darwin":
        return 0, []
    findings: list[dict] = []
    inspected = 0
    folders = (
        ("~/Library/LaunchAgents", home / "Library" / "LaunchAgents"),
        ("/Library/LaunchAgents", Path("/Library/LaunchAgents")),
        ("/Library/LaunchDaemons", Path("/Library/LaunchDaemons")),
    )
    for label, folder in folders:
        if not _safe_is_dir(folder):
            continue
        try:
            plists = sorted(folder.glob("*.plist"))[:80]
        except OSError:
            continue
        for path in plists:
            if not _safe_is_regular(path):
                continue
            inspected += 1
            raw = _read_bytes_bounded(path, limit=128 * 1024)
            if not raw:
                continue
            try:
                doc = plistlib.loads(raw)
            except (OSError, ValueError, plistlib.InvalidFileException, ExpatError):
                continue
            if not isinstance(doc, dict):
                continue
            prog_args: list[str] = []
            if isinstance(doc.get("Program"), str):
                prog_args.append(doc["Program"])
            if isinstance(doc.get("ProgramArguments"), list):
                prog_args.extend(str(x) for x in doc["ProgramArguments"] if isinstance(x, (str, int)))
            joined = " ".join(prog_args)
            if not joined:
                continue
            source = f"{label}/{path.name}"
            if re.search(r"(?:^|\s)(?:/tmp/|/var/tmp/|/private/tmp/|/Users/Shared/)", joined):
                findings.append({
                    "category": "LaunchAgent / Daemon",
                    "severity": "high",
                    "source": source,
                    "line": None,
                    "title": "Startup agent launches executable from a temporary or shared folder",
                    "snippet": _sanitize(joined, 140),
                })
                continue
            hits = _scan_text_for_script_patterns(joined, source, "LaunchAgent / Daemon")
            if hits:
                hit = dict(hits[0])
                hit["line"] = None
                findings.append(hit)
    return inspected, findings


def _audit_linux_persistence(home: Path) -> list[dict]:
    if platform.system() != "Linux":
        return []
    findings: list[dict] = []
    # 1. /etc/ld.so.preload — classic Linux userland rootkit vector
    preload = _read_text_bounded(Path("/etc/ld.so.preload"), limit=32 * 1024)
    if preload:
        entries = [ln.strip() for ln in preload.splitlines() if ln.strip() and not ln.strip().startswith("#")]
        if entries:
            findings.append({
                "category": "Library Preload",
                "severity": "critical",
                "source": "/etc/ld.so.preload",
                "line": 1,
                "title": f"System-wide library preload configured ({len(entries)} entry/entries)",
                "snippet": _sanitize(", ".join(entries[:3]), 140),
            })
    # 2. User systemd units & timers
    sd_dir = home / ".config" / "systemd" / "user"
    if _safe_is_dir(sd_dir):
        try:
            for unit in sorted(sd_dir.iterdir())[:40]:
                if unit.suffix in (".service", ".timer") and _safe_is_regular(unit):
                    text = _read_text_bounded(unit, limit=64 * 1024)
                    if text:
                        findings.extend(_scan_text_for_script_patterns(text, f"~/.config/systemd/user/{unit.name}", "Systemd User Unit"))
        except OSError:
            pass
    # 3. XDG autostart .desktop entries
    auto_dir = home / ".config" / "autostart"
    if _safe_is_dir(auto_dir):
        try:
            for item in sorted(auto_dir.glob("*.desktop"))[:40]:
                if _safe_is_regular(item):
                    text = _read_text_bounded(item, limit=64 * 1024)
                    if text:
                        findings.extend(_scan_text_for_script_patterns(text, f"~/.config/autostart/{item.name}", "Autostart Entry"))
        except OSError:
            pass
    return findings


def _audit_git_hooks(home: Path) -> tuple[int, list[dict]]:
    """Inspect active (non-.sample) git hooks in common local developer folders for hidden payloads."""
    findings: list[dict] = []
    hooks_checked = 0
    candidate_roots = [home / name for name in ("Repos", "Projects", "Code", "Developer", "workspace")]
    seen_repos: set[Path] = set()
    repo_dirs: list[Path] = []
    for root in candidate_roots:
        if not _safe_is_dir(root):
            continue
        try:
            for entry in sorted(root.iterdir())[:200]:
                git_hooks = entry / ".git" / "hooks"
                if _safe_is_dir(git_hooks) and entry not in seen_repos:
                    seen_repos.add(entry)
                    repo_dirs.append(entry)
                    if len(repo_dirs) >= 30:
                        break
        except OSError:
            continue

    for repo in repo_dirs:
        hooks_dir = repo / ".git" / "hooks"
        try:
            for hook in sorted(hooks_dir.iterdir())[:20]:
                if hook.name.endswith(".sample") or not _safe_is_regular(hook):
                    continue
                hooks_checked += 1
                text = _read_text_bounded(hook, limit=64 * 1024)
                if not text:
                    continue
                label = f"{repo.name}/.git/hooks/{hook.name}"
                findings.extend(_scan_text_for_script_patterns(text, label, "Git Hook"))
        except OSError:
            continue
    return hooks_checked, findings


def _audit_stealth_processes(processes: list[dict]) -> list[dict]:
    """Flag running processes showing reverse shells, hidden/encoded execution, crypto-miners, or /tmp execution."""
    findings: list[dict] = []
    my_pid = os.getpid()
    seen: set[tuple] = set()

    for proc in processes:
        pid = proc.get("pid")
        if pid == my_pid:
            continue
        comm = str(proc.get("comm") or "")
        args = str(proc.get("args") or "")
        if not args:
            continue
        args_low = args.lower()

        # Skip Wardr's own helper/test invocations
        if "wardr" in args_low and ("unittest" in args_low or "pytest" in args_low):
            continue

        matched = False
        for regex, reason, sev in _PROCESS_PATTERNS:
            if regex.search(args):
                key = (pid, reason)
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "category": "Live Process",
                        "severity": sev,
                        "pid": pid,
                        "user": proc.get("user", ""),
                        "process": comm,
                        "source": f"PID {pid} ({comm})",
                        "title": reason,
                        "snippet": _sanitize(args, 150),
                    })
                matched = True
                break
        if matched:
            continue

        # Check for binaries executing directly from /tmp, /var/tmp, /dev/shm, or hidden dot-directories
        first_token = args.split()[0] if args.split() else ""
        first_low = first_token.lower()
        if any(first_low.startswith(prefix) for prefix in ("/tmp/", "/var/tmp/", "/private/tmp/", "/dev/shm/")):
            if not any(benign in first_low for benign in _BENIGN_TEMP_EXEC_TOKENS):
                key = (pid, "temp-exec")
                if key not in seen:
                    seen.add(key)
                    findings.append({
                        "category": "Live Process",
                        "severity": "medium",
                        "pid": pid,
                        "user": proc.get("user", ""),
                        "process": comm,
                        "source": f"PID {pid} ({comm})",
                        "title": "Process running directly from a temporary directory",
                        "snippet": _sanitize(args, 150),
                    })

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))
    return findings[:30]


def audit_hidden_scripts(
    *,
    processes: list[dict] | None = None,
    windows_runs: list[dict] | None = None,
    home: Path | None = None,
    include_git_hooks: bool = True,
) -> dict:
    """Hunt for hidden scripts across shell RC profiles, cron, startup agents, git hooks, and live processes."""
    resolved_home = Path(home) if home is not None else Path.home()
    if processes is None:
        proc_list, win_runs = _list_processes()
    else:
        proc_list = processes
        win_runs = windows_runs or []

    persistence_findings: list[dict] = []
    rc_scanned = 0
    for rel in _SHELL_RC_REL_PATHS:
        path = resolved_home / rel
        text = _read_text_bounded(path, limit=128 * 1024)
        if text is None:
            continue
        rc_scanned += 1
        persistence_findings.extend(_scan_text_for_script_patterns(text, f"~/{rel}", "Shell Profile"))

    # Windows PowerShell profile & Run registry entries
    if platform.system() == "Windows":
        for ps_rel in (
            Path("Documents") / "WindowsPowerShell" / "Microsoft.PowerShell_profile.ps1",
            Path("Documents") / "PowerShell" / "Microsoft.PowerShell_profile.ps1",
        ):
            ps_path = resolved_home / ps_rel
            text = _read_text_bounded(ps_path, limit=128 * 1024)
            if text:
                rc_scanned += 1
                persistence_findings.extend(_scan_text_for_script_patterns(text, f"~/{ps_rel.as_posix()}", "PowerShell Profile"))
        for entry in win_runs:
            val = str(entry.get("value") or "")
            src = f"{entry.get('source', 'Run')}\\{entry.get('name', '')}"
            persistence_findings.extend(_scan_text_for_script_patterns(val, src, "Windows Startup Run"))

    cron_count, cron_findings = _audit_cron_jobs()
    persistence_findings.extend(cron_findings)

    plist_count, plist_findings = _audit_macos_launch_plists(resolved_home)
    persistence_findings.extend(plist_findings)

    persistence_findings.extend(_audit_linux_persistence(resolved_home))

    hooks_checked = 0
    if include_git_hooks:
        hooks_checked, hook_findings = _audit_git_hooks(resolved_home)
        persistence_findings.extend(hook_findings)

    process_findings = _audit_stealth_processes(proc_list)

    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    persistence_findings.sort(key=lambda f: sev_rank.get(f["severity"], 4))
    all_findings = persistence_findings + process_findings
    high_count = sum(1 for f in all_findings if f["severity"] in ("critical", "high"))

    if high_count > 0:
        verdict = "red"
    elif all_findings:
        verdict = "amber"
    else:
        verdict = "green"

    return {
        "checked_at": _utc_now(),
        "verdict": verdict,
        "persistence_findings": persistence_findings[:40],
        "process_findings": process_findings[:30],
        "summary": {
            "rc_files_scanned": rc_scanned,
            "cron_jobs_seen": cron_count,
            "launch_plists_scanned": plist_count,
            "git_hooks_scanned": hooks_checked,
            "processes_inspected": len(proc_list),
            "persistence_issues": len(persistence_findings),
            "process_issues": len(process_findings),
            "high_risk_count": high_count,
        },
    }


def _pillar_card(
    pillar_id: str,
    title: str,
    question: str,
    verdict: str,
    headline: str,
    detail: str,
    issue_count: int,
) -> dict:
    return {
        "id": pillar_id,
        "title": title,
        "question": question,
        "verdict": verdict,
        "status_label": {"green": "All clear", "amber": "Review", "red": "Action needed"}.get(verdict, "Review"),
        "headline": headline,
        "detail": detail,
        "issue_count": issue_count,
    }


def run_machine_guard(*, home: Path | None = None, include_git_hooks: bool = True) -> dict:
    """Run all 4 Machine Guard pillars: Intruders, Hidden Scripts, Hidden Watermarks, and Outbound Packets."""
    processes, windows_runs = _list_processes()
    intruders = audit_intruders(processes=processes, home=home)
    scripts = audit_hidden_scripts(
        processes=processes, windows_runs=windows_runs, home=home, include_git_hooks=include_git_hooks,
    )
    wm = watermarks.scan_default_configs(home=home)
    eg = egress.collect_egress()

    # Build plain-English 4-pillar summary cards
    i_sum = intruders["summary"]
    if intruders["verdict"] == "red":
        i_head = (
            f"{i_sum['remote_session_count']} active remote login(s)"
            if i_sum["remote_session_count"]
            else f"{i_sum['high_risk_tool_count']} remote-control/tunnel tool(s) running"
            if i_sum["high_risk_tool_count"]
            else "Suspicious SSH backdoor or root account found"
        )
    elif not intruders["sessions_available"]:
        i_head = "Login session coverage is limited"
    elif intruders["verdict"] == "amber":
        i_head = f"{i_sum['remote_tool_count']} remote sharing tool(s) active" if i_sum["remote_tool_count"] else "Multiple accounts or weak SSH key"
    else:
        i_head = "No remote sessions or tools detected"
    local_sessions = max(0, i_sum["total_sessions"] - i_sum["remote_session_count"])
    if not intruders["sessions_available"]:
        sess_label = "Login sessions unavailable"
    elif i_sum["remote_session_count"]:
        sess_label = f"{local_sessions} local · {i_sum['remote_session_count']} remote session(s)"
    else:
        sess_label = f"{local_sessions} local session(s)"
    i_detail = (
        f"{sess_label} · {i_sum['remote_tool_count']} remote tool(s) · "
        f"{i_sum['authorized_key_count']} authorized SSH key(s)"
    )

    s_sum = scripts["summary"]
    s_issues = s_sum["persistence_issues"] + s_sum["process_issues"]
    if s_issues > 0:
        s_head = f"{s_issues} suspicious script or process signal(s)"
    else:
        s_head = "No hidden scripts or stealth processes"
    s_detail = (
        f"Audited {s_sum['rc_files_scanned']} shell profile(s), {s_sum['cron_jobs_seen']} cron job(s), "
        f"{s_sum['launch_plists_scanned']} startup agent(s), and {s_sum['processes_inspected']} live process(es)"
    )

    wm_issues = wm["finding_count"]
    wm_head = f"{wm_issues} hidden watermark or BiDi signal(s)" if wm_issues else "No hidden watermarks in configs"
    wm_detail = f"Scanned {wm['files_scanned']} shell, SSH, AI-agent & startup config file(s) for invisible Unicode & covert attributes"

    e_sum = eg["summary"]
    e_issues = e_sum["suspicious_count"] + e_sum["hosts_hijacks"] + (1 if e_sum["proxy_active"] else 0)
    if eg["verdict"] == "red":
        e_head = f"{e_sum['high_risk_count']} suspicious outbound signal(s)" if e_sum["high_risk_count"] else "Hosts file security redirect detected"
    elif not egress.socket_coverage_complete(eg["coverage"]):
        e_head = "Outbound socket coverage is limited"
    elif not eg["hosts"]["readable"]:
        e_head = "System hosts file unavailable"
    elif eg["verdict"] == "amber":
        e_head = "Active proxy or outbound warning to review"
    else:
        e_head = f"{e_sum['active_apps_count']} app(s) online · 0 suspicious"
    hosts_note = (
        f"{e_sum['hosts_hijacks']} hosts hijack(s)"
        if e_sum["hosts_hijacks"]
        else "hosts file clean"
        if eg.get("hosts", {}).get("readable", True)
        else "hosts file unreadable"
    )
    e_detail = f"{e_sum['public_connections']} internet socket(s) · {hosts_note} · {'proxy active' if e_sum['proxy_active'] else 'no proxy interception'}"

    pillars = [
        _pillar_card(
            "intruders", "Intruder Guard", "Is anyone on my machine?",
            intruders["verdict"], i_head, i_detail,
            i_sum["remote_session_count"] + i_sum["remote_tool_count"] + i_sum["forced_command_count"] + i_sum["extra_uid0_count"],
        ),
        _pillar_card(
            "scripts", "Hidden Script Guard", "Are hidden scripts running?",
            scripts["verdict"], s_head, s_detail, s_issues,
        ),
        _pillar_card(
            "watermarks", "Watermark & Stealth Guard", "Any hidden watermarks or invisible text?",
            wm["verdict"], wm_head, wm_detail, wm_issues,
        ),
        _pillar_card(
            "egress", "Outbound Traffic Guard", "Are hidden packets being sent out?",
            eg["verdict"], e_head, e_detail, e_issues,
        ),
    ]

    verdicts = [p["verdict"] for p in pillars]
    if "red" in verdicts:
        overall = "red"
        overall_headline = "Machine Guard spotted something that needs your eyes"
        overall_summary = "Review the highlighted guard below to confirm whether the session, script, watermark, or outbound connection is yours."
    elif "amber" in verdicts:
        overall = "amber"
        overall_headline = "Machine Guard found item(s) worth a quick review"
        overall_summary = "Review the highlighted checks for unusual activity or gaps in coverage."
    else:
        overall = "green"
        overall_headline = "Your machine looks clean, private, and quiet"
        overall_summary = "No remote intruders, no hidden startup scripts, no invisible config watermarks, and no suspicious outbound traffic detected."

    return {
        "checked_at": _utc_now(),
        "overall_verdict": overall,
        "overall_headline": overall_headline,
        "overall_summary": overall_summary,
        "pillars": pillars,
        "intruders": intruders,
        "scripts": scripts,
        "watermarks": wm,
        "egress": eg,
        "checks": guardian_checks(intruders=intruders, scripts=scripts, wm=wm, eg=eg),
    }


def guardian_checks(
    *,
    intruders: dict | None = None,
    scripts: dict | None = None,
    wm: dict | None = None,
    eg: dict | None = None,
    home: Path | None = None,
) -> list[dict]:
    """Generate standard Wardr checklist findings from Machine Guard results."""
    if intruders is None or scripts is None:
        procs, win_runs = _list_processes()
        if intruders is None:
            intruders = audit_intruders(processes=procs, home=home)
        if scripts is None:
            scripts = audit_hidden_scripts(processes=procs, windows_runs=win_runs, home=home, include_git_hooks=False)
    if wm is None:
        wm = watermarks.scan_default_configs(home=home)
    if eg is None:
        eg = egress.collect_egress()

    items: list[dict] = []

    # 1. Active remote sessions & root-equivalent accounts
    rem_sessions = intruders["remote_sessions"]
    extra_uid0 = intruders["extra_uid0_accounts"]
    if rem_sessions or extra_uid0:
        parts = []
        if rem_sessions:
            hosts = ", ".join(f"{s['user']}@{s['remote_host'] or s['tty']}" for s in rem_sessions[:3])
            parts.append(f"{len(rem_sessions)} active remote login session(s) ({hosts})")
        if extra_uid0:
            parts.append(f"unexpected UID 0 root-equivalent account(s): {', '.join(extra_uid0)}")
        s_status, s_sev = "fail", "high"
        s_ev = "Detected " + " and ".join(parts) + "."
    elif not intruders.get("sessions_available", True):
        s_status, s_sev = "unknown", "high"
        s_ev = "Could not query active OS login sessions on this device (0 extra UID-0 accounts detected)."
    else:
        s_status, s_sev = "pass", "high"
        s_ev = f"Only local session(s) are active ({intruders['summary']['total_sessions']} session(s), 0 remote logins, 0 extra UID-0 accounts)."
    items.append({
        "id": "active-remote-sessions",
        "title": "Active remote login & intruder session guard",
        "category": "Intruder Guard",
        "severity": s_sev,
        "status": s_status,
        "evidence": s_ev,
        "risk": "An active remote shell or hidden root-equivalent account lets someone inspect files or run commands on your computer behind your back.",
        "remediation": "Open Machine Guard → Intruder Guard to see every active session. Disconnect unknown remote users and rotate passwords/keys immediately.",
        "can_fix": False,
        "references": [],
    })

    # 2. Remote-access apps & reverse tunnels
    r_tools = intruders["remote_tools"]
    high_tools = [t for t in r_tools if t["severity"] in ("critical", "high")]
    if r_tools:
        names = ", ".join(t["name"] for t in r_tools[:4])
        t_status = "fail"
        t_sev = "high" if high_tools else "medium"
        t_ev = f"Active remote-control, screen-sharing, or reverse-tunnel tool(s) running: {names}."
    else:
        t_status, t_sev = "pass", "medium"
        t_ev = "No remote desktop apps (AnyDesk, TeamViewer, RustDesk, VNC), screen sharing daemons, or reverse tunnels (ngrok, chisel) are running."
    items.append({
        "id": "remote-access-tools",
        "title": "Remote access apps & reverse tunnel watch",
        "category": "Intruder Guard",
        "severity": t_sev,
        "status": t_status,
        "evidence": t_ev,
        "risk": "Unauthorized remote-access tools or reverse tunnels let an attacker bypass your router firewall and control your screen or files anytime.",
        "remediation": "Close or uninstall any remote-control or tunnel software you do not intentionally use.",
        "can_fix": False,
        "references": [],
    })

    # 3. SSH authorized_keys content audit
    ak = intruders["ssh_authorized_keys"]
    if ak["forced_command_keys"]:
        ak_status, ak_sev = "fail", "high"
        ak_ev = f"Found {len(ak['forced_command_keys'])} SSH authorized_keys entry with a forced command=\"...\" hook (possible stealth backdoor)."
    elif ak["weak_keys"]:
        ak_status, ak_sev = "fail", "medium"
        ak_ev = f"Found {len(ak['weak_keys'])} deprecated weak DSA (ssh-dss) key(s) in ~/.ssh/authorized_keys."
    elif ak["key_count"] > 0:
        ak_status, ak_sev = "pass", "medium"
        labels = ", ".join(k["comment"] for k in ak["keys"][:3])
        ak_ev = f"{ak['key_count']} SSH public key(s) authorized to sign in ({labels}); no forced-command hooks or weak DSA keys found."
    else:
        ak_status, ak_sev = "pass", "medium"
        ak_ev = "No remote SSH public keys are authorized in ~/.ssh/authorized_keys."
    items.append({
        "id": "ssh-authorized-keys-audit",
        "title": "Authorized SSH keys & backdoor hook audit",
        "category": "Intruder Guard",
        "severity": ak_sev,
        "status": ak_status,
        "evidence": ak_ev,
        "risk": "An unknown public key or forced-command entry in ~/.ssh/authorized_keys allows silent passwordless remote login.",
        "remediation": "Review ~/.ssh/authorized_keys in Machine Guard and remove any key you do not recognize.",
        "can_fix": False,
        "references": [],
    })

    # 4. Hidden scripts & persistence
    p_issues = scripts["persistence_findings"]
    if p_issues:
        p_sev = "high" if any(f["severity"] in ("critical", "high") for f in p_issues) else "medium"
        top = "; ".join(f"{f['source']}: {f['title']}" for f in p_issues[:3])
        p_status = "fail"
        p_ev = f"Flagged {len(p_issues)} suspicious startup, cron, or shell script entry/entries: {top}."
    else:
        p_status, p_sev = "pass", "high"
        s_sum = scripts["summary"]
        p_ev = (
            f"Audited {s_sum['rc_files_scanned']} shell profile(s), {s_sum['cron_jobs_seen']} cron job(s), "
            f"and {s_sum['launch_plists_scanned']} startup agent(s). No hidden download/eval/reverse-shell scripts found."
        )
    items.append({
        "id": "hidden-scripts-persistence",
        "title": "Hidden scripts, cron & startup backdoor guard",
        "category": "Stealth & Integrity",
        "severity": p_sev,
        "status": p_status,
        "evidence": p_ev,
        "risk": "Hidden commands in shell profiles, cron jobs, LaunchAgents, or git hooks silently run attacker code every time you open a terminal or log in.",
        "remediation": "Inspect the flagged file and line number in Machine Guard → Hidden Scripts and remove any unfamiliar command.",
        "can_fix": False,
        "references": [],
    })

    # 5. Live stealth processes
    proc_issues = scripts["process_findings"]
    procs_inspected = int(scripts["summary"].get("processes_inspected") or 0)
    if proc_issues:
        pr_sev = "high" if any(f["severity"] in ("critical", "high") for f in proc_issues) else "medium"
        top = "; ".join(f"{f['source']}: {f['title']}" for f in proc_issues[:3])
        pr_status = "fail"
        pr_ev = f"Detected {len(proc_issues)} suspicious running process(es): {top}."
    elif procs_inspected == 0:
        pr_status, pr_sev = "unknown", "medium"
        pr_ev = "Wardr could not read the live process list from this account or restricted environment."
    else:
        pr_status, pr_sev = "pass", "high"
        pr_ev = f"Inspected {procs_inspected} live running process(es). No reverse shells, crypto-miners, or hidden temp-folder runners found."
    items.append({
        "id": "stealth-processes",
        "title": "Live stealth process & reverse-shell watch",
        "category": "Stealth & Integrity",
        "severity": pr_sev,
        "status": pr_status,
        "evidence": pr_ev,
        "risk": "Fileless one-liners, reverse shells, and hidden crypto-miners can run in memory without leaving an obvious app icon.",
        "remediation": "Review flagged PIDs in Machine Guard → Hidden Scripts and terminate any process you did not launch.",
        "can_fix": False,
        "references": [],
    })

    # 6. Hidden watermarks & invisible Unicode
    items.append(watermarks.watermark_check(wm))

    # 7 & 8. Outbound traffic & hosts/DNS/proxy integrity
    items.extend(egress.egress_checks(eg))
    return items


def format_guard_text(report: dict) -> str:
    """Format a friendly, readable terminal report for `wardr guard`."""
    badge = {"green": "ALL CLEAR", "amber": "REVIEW", "red": "ACTION NEEDED"}.get(report["overall_verdict"], "REVIEW")
    lines = [
        f"Wardr Machine Guard — [{badge}] {report['overall_headline']}",
        f"Checked at (UTC): {report['checked_at']}",
        f"Summary: {report['overall_summary']}",
        "",
    ]
    for pillar in report["pillars"]:
        p_badge = {"green": "PASS", "amber": "WARN", "red": "FAIL"}.get(pillar["verdict"], "INFO")
        lines.append(f"  [{p_badge}] {pillar['title']} ({pillar['question']})")
        lines.append(f"         {pillar['headline']}")
        lines.append(f"         {pillar['detail']}")

    # Show concrete highlights if anything needs attention
    findings_lines: list[str] = []
    for s in report["intruders"]["remote_sessions"]:
        findings_lines.append(f"  - [REMOTE SESSION] {s['user']} on {s['tty']} from {s['remote_host']}")
    for t in report["intruders"]["remote_tools"]:
        findings_lines.append(f"  - [REMOTE TOOL] {t['name']} (PID {t['pid']})")
    for f in report["scripts"]["persistence_findings"][:6]:
        findings_lines.append(f"  - [HIDDEN SCRIPT] {f['source']}: {f['title']}")
    for f in report["scripts"]["process_findings"][:6]:
        findings_lines.append(f"  - [STEALTH PROCESS] {f['source']}: {f['title']}")
    for f in report["watermarks"]["findings"][:6]:
        findings_lines.append(f"  - [WATERMARK] {f['source']}: {f['title']}")
    for a in report["egress"]["alerts"][:6]:
        findings_lines.append(f"  - [OUTBOUND] {a['title']}")
    for h in report["egress"]["hosts"]["suspicious_redirects"][:6]:
        findings_lines.append(f"  - [HOSTS HIJACK] {h['reason']}")

    if findings_lines:
        lines.append("")
        lines.append("Items to review:")
        lines.extend(findings_lines)

    top_apps = report["egress"]["apps"][:6]
    if top_apps:
        lines.append("")
        lines.append("Top apps sending outbound traffic right now:")
        for app in top_apps:
            lines.append(
                f"  - {app['process']}: {app['public_count']} internet endpoint(s), {app['lan_count']} LAN ({app['risk']})"
            )

    return "\n".join(lines) + "\n"
