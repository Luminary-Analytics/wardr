"""Read-only audit of active outbound network connections, DNS, hosts file, and proxy integrity."""

from __future__ import annotations

import base64
from collections import Counter
from datetime import datetime, timezone
import ipaddress
import json
import os
from pathlib import Path
import platform
import re
import subprocess
import sys
import threading

from .monitor import _coverage, _utc


_ROW_LIMIT = 4096
_LINUX_LINE_LIMIT = 50_000
_COMMAND_BYTE_LIMIT = 8 * 1024 * 1024
_HOSTS_BYTE_LIMIT = 512 * 1024

# Shells, script interpreters, and living-off-the-land binaries that almost never
# legitimately hold direct outbound internet sockets on a normal workstation.
_SHELL_AND_LOLBIN_NAMES = frozenset({
    "sh", "bash", "zsh", "dash", "ksh", "csh", "tcsh", "fish",
    "nc", "ncat", "netcat", "socat", "telnet",
    "osascript", "awk", "gawk", "mawk",
    "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh", "pwsh.exe",
    "wscript", "wscript.exe", "cscript", "cscript.exe", "mshta", "mshta.exe",
    "rundll32", "rundll32.exe", "regsvr32", "regsvr32.exe", "certutil", "certutil.exe",
    "bitsadmin", "bitsadmin.exe",
})

# Remote ports strongly associated with C2 frameworks, reverse shells, IRC bots,
# Tor relays/SOCKS, or crypto-mining Stratum pools.
_SUSPICIOUS_REMOTE_PORTS: dict[int, tuple[str, str]] = {
    1337: ("Common backdoor / reverse-shell port (1337)", "high"),
    4444: ("Metasploit / reverse-shell default port (4444)", "high"),
    4445: ("Common reverse-shell / C2 port (4445)", "high"),
    5555: ("ADB / common backdoor port (5555)", "medium"),
    6667: ("Unencrypted IRC C2 / botnet port (6667)", "medium"),
    6697: ("IRC over TLS port (6697)", "low"),
    9001: ("Tor relay / ORPort (9001)", "medium"),
    9050: ("Tor SOCKS proxy port (9050)", "medium"),
    31337: ("Backdoor / trojan port (31337)", "high"),
    3333: ("Stratum crypto-mining pool port (3333)", "medium"),
    14433: ("Stratum crypto-mining pool port (14433)", "medium"),
    14444: ("Stratum crypto-mining pool port (14444)", "medium"),
    45700: ("Crypto-mining pool port (45700)", "medium"),
}

# Security-critical domains that malware frequently redirects in /etc/hosts to
# blind OS updates, certificate revocation checks, or endpoint protection.
_PROTECTED_HOSTS_DOMAINS = (
    "apple.com",
    "swscan.apple.com",
    "ocsp.apple.com",
    "microsoft.com",
    "windowsupdate.com",
    "update.microsoft.com",
    "defender.microsoft.com",
    "github.com",
    "getwardr.com",
    "virustotal.com",
    "malwarebytes.com",
    "crowdstrike.com",
    "sentinelone.net",
    "kaspersky.com",
    "bitdefender.com",
    "norton.com",
    "mcafee.com",
    "avast.com",
    "eset.com",
    "ubuntu.com",
    "debian.org",
    "fedoraproject.org",
)

_HIGH_FANOUT_THRESHOLD = 40
_HIGH_FANOUT_ALLOWLIST = frozenset({
    "chrome", "google chrome", "google chrome helper", "chromium", "firefox", "safari",
    "com.apple.webkit.networking", "msedge", "edge", "brave", "arc", "opera", "vivaldi",
    "slack", "discord", "zoom", "teams", "spotify", "dropbox", "onedrive", "icloud",
    "cloudd", "nsurlsessiond", "apsd", "mDNSResponder", "mdnsresponder",
    "code", "cursor", "electron", "docker", "vpnkit", "tailscaled", "wireguard",
})

_WINDOWS_EGRESS_SCRIPT = r"""
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
$env:PSModulePath = Join-Path $PSHOME 'Modules'
$procs = @{}
try {
    Get-Process -ErrorAction SilentlyContinue | ForEach-Object {
        $procs[[int]$_.Id] = [string]$_.ProcessName
    }
} catch {}
$rows = @()
$available = $false
try {
    $rows = @(Get-NetTCPConnection -ErrorAction Stop |
        Where-Object { $_.State -in 'Established','SynSent' } |
        Select-Object -First @ROW_LIMIT@ | ForEach-Object {
            @{
                protocol = 'tcp'
                local_address = [string]$_.LocalAddress
                local_port = [int]$_.LocalPort
                remote_address = [string]$_.RemoteAddress
                remote_port = [int]$_.RemotePort
                state = [string]$_.State
                pid = [int]$_.OwningProcess
                process = if ($procs.ContainsKey([int]$_.OwningProcess)) { $procs[[int]$_.OwningProcess] } else { '' }
            }
        })
    $available = $true
} catch {
    $available = $_.FullyQualifiedErrorId -like 'CmdletizationQuery_NotFound*'
}
$proxy = @{}
try {
    $inet = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction SilentlyContinue
    if ($inet) {
        $proxy.enabled = [bool]($inet.ProxyEnable -eq 1)
        $proxy.server = [string]($inet.ProxyServer)
        $proxy.pac = [string]($inet.AutoConfigURL)
    }
} catch {}
@{ connections = $rows; available = $available; proxy = $proxy } | ConvertTo-Json -Depth 4 -Compress
""".replace("@ROW_LIMIT@", str(_ROW_LIMIT + 1))


def _command_output(*args: str, timeout: float = 6.0) -> str:
    with subprocess.Popen(
        args,
        env={**os.environ, "LC_ALL": "C"},
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
    ) as process:
        timer = threading.Timer(timeout, process.kill)
        timer.daemon = True
        timer.start()
        try:
            capture = process.stdout.read(_COMMAND_BYTE_LIMIT + 1)
            if len(capture) > _COMMAND_BYTE_LIMIT:
                process.kill()
                raise ValueError("Outbound socket output limit exceeded")
            if process.wait():
                raise OSError("Could not read outbound network table")
            return capture.decode("utf-8-sig", errors="replace")
        finally:
            timer.cancel()
            if process.poll() is None:
                process.kill()


def _sanitize_text(value: str | None, limit: int = 128) -> str:
    if not isinstance(value, str):
        return ""
    return "".join(ch for ch in value if ch.isprintable()).strip()[:limit]


def _classify_ip_scope(address: str) -> str:
    try:
        parsed = ipaddress.ip_address(address.split("%", 1)[0])
        if isinstance(parsed, ipaddress.IPv6Address) and parsed.ipv4_mapped:
            parsed = parsed.ipv4_mapped
        if parsed.is_unspecified:
            return "unspecified"
        if parsed.is_loopback:
            return "loopback"
        if parsed.is_link_local:
            return "link_local"
        if parsed.is_multicast:
            return "multicast"
        if parsed.is_private:
            return "lan"
        return "public"
    except ValueError:
        return "unknown"


def _make_connection(
    protocol: str,
    local_addr: str,
    local_port: int | str,
    remote_addr: str,
    remote_port: int | str,
    *,
    state: str = "ESTABLISHED",
    pid: int | None = None,
    process: str | None = None,
    uid: int | None = None,
) -> dict | None:
    try:
        lp = int(local_port)
        rp = int(remote_port)
    except (TypeError, ValueError):
        return None
    if not (0 < lp <= 65535 and 0 < rp <= 65535):
        return None
    clean_local = local_addr.split("%", 1)[0].strip("[]")
    clean_remote = remote_addr.split("%", 1)[0].strip("[]")
    try:
        parsed_remote = ipaddress.ip_address(clean_remote)
        if isinstance(parsed_remote, ipaddress.IPv6Address) and parsed_remote.ipv4_mapped:
            clean_remote = str(parsed_remote.ipv4_mapped)
        else:
            clean_remote = str(parsed_remote)
    except ValueError:
        return None
    scope = _classify_ip_scope(clean_remote)
    if scope == "unspecified":
        return None
    item: dict = {
        "protocol": protocol.lower(),
        "local_address": clean_local,
        "local_port": lp,
        "remote_address": clean_remote,
        "remote_port": rp,
        "remote_scope": scope,
        "state": state.upper(),
    }
    if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0:
        item["pid"] = pid
    proc_name = _sanitize_text(process)
    if proc_name:
        item["process"] = proc_name
    if isinstance(uid, int) and not isinstance(uid, bool) and uid >= 0:
        item["uid"] = uid
    return item


def _split_mac_endpoint(token: str) -> tuple[str, str] | None:
    if token in ("*.*", "0.0.0.0.0", "::.*") or "." not in token:
        return None
    addr, port = token.rsplit(".", 1)
    if not port.isascii() or not port.isdigit():
        return None
    return addr, port


def _mac_owner(line: str, columns: list[str], protocol: str) -> tuple[int | None, str | None]:
    if "process:pid" in columns:
        owner_idx = columns.index("process:pid")
        suffix = len(columns) - owner_idx - 1
        owner_idx -= protocol == "udp" and "(state)" in columns[:owner_idx]
        fields = line.split(None, owner_idx)
        if len(fields) > owner_idx:
            proc, _, pid = fields[owner_idx].rsplit(None, suffix)[0].rpartition(":")
            if pid.isascii() and pid.isdigit():
                return int(pid), proc
    elif "pid" in columns:
        idx = columns.index("pid")
        idx -= protocol == "udp" and "(state)" in columns[:idx]
        fields = line.split()
        if idx < len(fields) and fields[idx].isascii() and fields[idx].isdigit():
            return int(fields[idx]), None
    return None, None


def _parse_mac_outbound(output: str, protocol: str) -> tuple[list[dict], bool]:
    columns: list[str] | None = None
    rows: list[dict] = []
    complete = True
    for line in output.splitlines():
        fields = line.split()
        if not fields:
            continue
        if fields[0] == "Proto" and "Local Address" in line:
            columns = (
                line.replace("Local Address", "LocalAddress")
                .replace("Foreign Address", "ForeignAddress")
                .split()
            )
            continue
        if not fields[0].startswith(protocol) or columns is None or len(fields) < 5:
            continue
        if protocol == "tcp":
            if len(fields) < 6 or fields[5] not in ("ESTABLISHED", "SYN_SENT"):
                continue
            state = fields[5]
        else:
            state = "CONNECTED"
        local = _split_mac_endpoint(fields[3])
        remote = _split_mac_endpoint(fields[4])
        if local is None or remote is None:
            continue
        pid, proc = _mac_owner(line, columns, protocol)
        conn = _make_connection(protocol, local[0], local[1], remote[0], remote[1], state=state, pid=pid, process=proc)
        if conn is not None:
            rows.append(conn)
            if len(rows) >= _ROW_LIMIT:
                complete = False
                break
    return rows, complete and columns is not None and "ForeignAddress" in columns


def _mac_outbound_snapshot() -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    coverage: list[dict] = []
    for proto, label in (("tcp", "Outbound TCP connections"), ("udp", "Connected UDP sockets")):
        try:
            out = _command_output("/usr/sbin/netstat", "-anv", "-p", proto, timeout=6)
            data, ok = _parse_mac_outbound(out, proto)
            rows.extend(data)
            detail = "Read macOS active outbound sockets." if ok else "Partial macOS socket table captured."
        except (OSError, ValueError):
            ok, detail = False, "Could not read macOS outbound sockets."
        coverage.append(_coverage(f"egress-macos-{proto}", label, ok, detail))
    return rows, coverage


def _linux_inode_process_map() -> dict[str, tuple[int, str]]:
    """Map socket inode numbers to (pid, comm) for processes readable by the current user."""
    mapping: dict[str, tuple[int, str]] = {}
    proc_root = Path("/proc")
    try:
        entries = list(os.scandir(proc_root))
    except OSError:
        return mapping
    for entry in entries:
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        fd_dir = proc_root / entry.name / "fd"
        try:
            comm = (proc_root / entry.name / "comm").read_text(encoding="utf-8", errors="replace").strip()
        except OSError:
            comm = ""
        try:
            with os.scandir(fd_dir) as fds:
                for fd_entry in fds:
                    try:
                        target = os.readlink(fd_entry.path)
                    except OSError:
                        continue
                    if target.startswith("socket:[") and target.endswith("]"):
                        inode = target[8:-1]
                        if inode not in mapping:
                            mapping[inode] = (pid, comm)
        except OSError:
            continue
    return mapping


def _proc_endpoint(token: str, family: str) -> tuple[str, int]:
    word, port = token.split(":", 1)
    width = 8 if family == "ipv4" else 32
    if len(word) != width or len(port) != 4:
        raise ValueError("Invalid kernel endpoint")
    packed = b"".join(
        int(word[index:index + 8], 16).to_bytes(4, sys.byteorder) for index in range(0, width, 8)
    )
    return str(ipaddress.ip_address(packed)), int(port, 16)


def _parse_linux_outbound(
    stream,
    protocol: str,
    family: str,
    inode_map: dict[str, tuple[int, str]],
) -> tuple[list[dict], bool]:
    header = stream.readline(2048)
    if "local_address" not in header:
        return [], False
    rows: list[dict] = []
    complete = True
    state_labels = {"01": "ESTABLISHED", "02": "SYN_SENT"} if protocol == "tcp" else {"01": "CONNECTED"}
    for idx in range(_LINUX_LINE_LIMIT + 1):
        line = stream.readline(2048)
        if not line:
            break
        if idx == _LINUX_LINE_LIMIT:
            complete = False
            break
        fields = line.split()
        if len(fields) < 10:
            complete = False
            continue
        st_label = state_labels.get(fields[3])
        if st_label is None:
            continue
        try:
            l_addr, l_port = _proc_endpoint(fields[1], family)
            r_addr, r_port = _proc_endpoint(fields[2], family)
            uid = int(fields[7])
            inode = fields[9]
        except (ValueError, IndexError):
            complete = False
            continue
        pid, proc = inode_map.get(inode, (None, None))
        conn = _make_connection(
            protocol, l_addr, l_port, r_addr, r_port, state=st_label, pid=pid, process=proc, uid=uid,
        )
        if conn is not None:
            rows.append(conn)
            if len(rows) >= _ROW_LIMIT:
                complete = False
                break
    return rows, complete


def _linux_outbound_snapshot() -> tuple[list[dict], list[dict]]:
    rows: list[dict] = []
    coverage: list[dict] = []
    inode_map = _linux_inode_process_map()
    for proto, label in (("tcp", "Outbound TCP"), ("udp", "Connected UDP")):
        for suffix, family in (("", "ipv4"), ("6", "ipv6")):
            table = f"{proto}{suffix}"
            try:
                with open(f"/proc/net/{table}", encoding="ascii", errors="replace") as stream:
                    data, ok = _parse_linux_outbound(stream, proto, family, inode_map)
                rows.extend(data)
                detail = "Read Linux /proc/net outbound socket table." if ok else "Partial socket table captured."
            except OSError:
                ok, detail = False, f"/proc/net/{table} unavailable."
            coverage.append(_coverage(f"egress-linux-{table}", f"{label} ({family.upper()})", ok, detail))
    return rows, coverage


def _windows_outbound_snapshot() -> tuple[list[dict], list[dict], dict]:
    powershell = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32" / "WindowsPowerShell" / "v1.0" / "powershell.exe"
    encoded = base64.b64encode(_WINDOWS_EGRESS_SCRIPT.encode("utf-16-le")).decode("ascii")
    try:
        raw = json.loads(
            _command_output(
                str(powershell), "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded, timeout=12,
            )
        )
    except (OSError, ValueError):
        return [], [_coverage("egress-windows-tcp", "Outbound TCP connections", False, "Windows connection table unavailable.")], {}
    rows: list[dict] = []
    connections = raw.get("connections") if isinstance(raw, dict) else None
    complete = isinstance(connections, list) and raw.get("available") is True and len(connections) <= _ROW_LIMIT
    for item in connections[:_ROW_LIMIT] if isinstance(connections, list) else []:
        if not isinstance(item, dict):
            complete = False
            continue
        conn = _make_connection(
            str(item.get("protocol") or "tcp"),
            str(item.get("local_address") or ""),
            item.get("local_port"),
            str(item.get("remote_address") or ""),
            item.get("remote_port"),
            state=str(item.get("state") or "ESTABLISHED"),
            pid=item.get("pid") if isinstance(item.get("pid"), int) else None,
            process=item.get("process"),
        )
        if conn is not None:
            rows.append(conn)
        else:
            complete = False
    proxy_info = raw.get("proxy") if isinstance(raw, dict) and isinstance(raw.get("proxy"), dict) else {}
    detail = "Read Windows outbound TCP connections." if complete else "Windows connection table unavailable or incomplete."
    return rows, [_coverage("egress-windows-tcp", "Outbound TCP connections", complete, detail)], proxy_info


def _mac_pid_name_map() -> dict[int, str]:
    """Return {pid: full_process_name} on macOS so 15-char netstat truncations resolve cleanly."""
    try:
        out = _command_output("/bin/ps", "-axo", "pid=,comm=", timeout=3)
    except OSError:
        return {}
    mapping: dict[int, str] = {}
    for line in out.splitlines():
        parts = line.strip().split(None, 1)
        if len(parts) != 2 or not parts[0].isascii() or not parts[0].isdigit():
            continue
        raw = parts[1].strip()
        if ".app/Contents/MacOS/" in raw:
            name = raw.split(".app/Contents/MacOS/", 1)[1].strip()
        else:
            name = Path(raw).name
        if name:
            mapping[int(parts[0])] = name[:64]
    return mapping


def _enrich_mac_process_names(connections: list[dict]) -> None:
    if not connections:
        return
    need = any(c.get("pid") and (not c.get("process") or len(str(c["process"])) >= 15) for c in connections)
    if not need:
        return
    pid_map = _mac_pid_name_map()
    if not pid_map:
        return
    for conn in connections:
        pid = conn.get("pid")
        if pid in pid_map:
            conn["process"] = pid_map[pid]


def _read_hosts_file(hosts_path: Path | None = None) -> dict:
    """Audit /etc/hosts (or Windows hosts) for hijacked security/OS update domains."""
    if hosts_path is None:
        if platform.system() == "Windows":
            sys_root = Path(os.environ.get("SystemRoot") or r"C:\Windows")
            hosts_path = sys_root / "System32" / "drivers" / "etc" / "hosts"
        else:
            hosts_path = Path("/etc/hosts")
    suspicious: list[dict] = []
    custom_entries = 0
    readable = False
    raw = ""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(hosts_path, flags)
        try:
            with os.fdopen(fd, "rb") as handle:
                raw = handle.read(_HOSTS_BYTE_LIMIT).decode("utf-8", errors="replace")
                readable = True
        except OSError:
            raw = ""
    except OSError:
        raw = ""
    _BENIGN_TELEMETRY_PREFIXES = ("metrics.", "telemetry.", "vortex.", "watson.", "data.", "ads.", "adservice.", "diagnostics.")
    for line_no, raw_line in enumerate(raw.splitlines(), start=1):
        line = raw_line.split("#", 1)[0].strip()
        if not line:
            continue
        parts = line.split()
        if len(parts) < 2:
            continue
        target_ip = parts[0]
        hosts = [h.lower().rstrip(".") for h in parts[1:]]
        for host in hosts:
            if host in ("localhost", "localhost.localdomain", "broadcasthost", "ip6-localhost", "ip6-loopback", "ip6-allnodes", "ip6-allrouters"):
                continue
            custom_entries += 1
            if host.startswith(_BENIGN_TELEMETRY_PREFIXES):
                continue
            for protected in _PROTECTED_HOSTS_DOMAINS:
                if host == protected or host.endswith("." + protected):
                    suspicious.append({
                        "line": line_no,
                        "domain": host,
                        "target": target_ip,
                        "reason": f"Redirects security-sensitive domain {host} to {target_ip} in hosts file.",
                    })
                    break
    return {
        "path": str(hosts_path),
        "readable": readable,
        "custom_entries": custom_entries,
        "suspicious_redirects": suspicious[:25],
    }


def _check_proxies(windows_proxy: dict | None = None) -> dict:
    """Detect active environment or OS-wide HTTP/HTTPS/SOCKS/PAC proxies."""
    env_proxies: list[dict] = []
    seen_env_vals: set[tuple[str, str]] = set()
    for var in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"):
        val = (os.environ.get(var) or "").strip()
        if val:
            # Redact any embedded credentials in proxy URLs before reporting
            redacted = re.sub(r"://[^/@\s]+@", "://<redacted>@", val)[:160]
            dedup_key = (var.lower(), redacted)
            if dedup_key in seen_env_vals:
                continue
            seen_env_vals.add(dedup_key)
            env_proxies.append({"source": f"env:{var}", "value": redacted})

    os_proxies: list[dict] = []
    pac_urls: list[str] = []
    system = platform.system()
    if system == "Darwin":
        try:
            out = _command_output("/usr/sbin/scutil", "--proxy", timeout=4)
            kv: dict[str, str] = {}
            for line in out.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    kv[k.strip()] = v.strip()
            if kv.get("HTTPEnable") == "1" and kv.get("HTTPProxy"):
                os_proxies.append({"source": "macOS HTTP Proxy", "value": f"{kv['HTTPProxy']}:{kv.get('HTTPPort', '')}"})
            if kv.get("HTTPSEnable") == "1" and kv.get("HTTPSProxy"):
                os_proxies.append({"source": "macOS HTTPS Proxy", "value": f"{kv['HTTPSProxy']}:{kv.get('HTTPSPort', '')}"})
            if kv.get("SOCKSEnable") == "1" and kv.get("SOCKSProxy"):
                os_proxies.append({"source": "macOS SOCKS Proxy", "value": f"{kv['SOCKSProxy']}:{kv.get('SOCKSPort', '')}"})
            if kv.get("ProxyAutoConfigEnable") == "1" and kv.get("ProxyAutoConfigURLString"):
                pac_urls.append(kv["ProxyAutoConfigURLString"][:200])
        except (OSError, ValueError):
            pass
    elif system == "Windows" and isinstance(windows_proxy, dict):
        if windows_proxy.get("enabled") and windows_proxy.get("server"):
            os_proxies.append({"source": "Windows WinINET Proxy", "value": _sanitize_text(windows_proxy.get("server"), 160)})
        if windows_proxy.get("pac"):
            pac_urls.append(_sanitize_text(windows_proxy.get("pac"), 200))

    return {
        "env_proxies": env_proxies,
        "os_proxies": os_proxies,
        "pac_urls": pac_urls,
        "active": bool(env_proxies or os_proxies or pac_urls),
    }


def _check_dns_servers() -> list[str]:
    servers: list[str] = []
    system = platform.system()
    if system == "Darwin":
        try:
            out = _command_output("/usr/sbin/scutil", "--dns", timeout=4)
            for match in re.finditer(r"nameserver\[\d+\]\s*:\s*([0-9a-fA-F:.]+)", out):
                ip = match.group(1)
                if ip not in servers:
                    servers.append(ip)
                    if len(servers) >= 8:
                        break
        except (OSError, ValueError):
            pass
    elif system == "Linux":
        try:
            text = Path("/etc/resolv.conf").read_text(encoding="utf-8", errors="replace")[:32768]
            for line in text.splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    ip = parts[1]
                    if ip not in servers:
                        servers.append(ip)
                        if len(servers) >= 8:
                            break
        except OSError:
            pass
    return servers


def _evaluate_connections(connections: list[dict]) -> tuple[list[dict], list[dict]]:
    """Classify outbound connections into suspicious findings and a grouped per-app summary."""
    alerts: list[dict] = []
    seen_alert_keys: set[tuple] = set()

    by_app: dict[str, dict] = {}
    for conn in connections:
        proc = conn.get("process") or (f"pid:{conn['pid']}" if conn.get("pid") else "unknown")
        proc_lower = Path(proc).name.lower()
        scope = conn.get("remote_scope", "unknown")
        r_addr = conn["remote_address"]
        r_port = conn["remote_port"]

        entry = by_app.setdefault(proc, {
            "process": proc,
            "pids": set(),
            "public_endpoints": set(),
            "lan_endpoints": set(),
            "ports": set(),
            "connection_count": 0,
            "risk": "normal",
        })
        entry["connection_count"] += 1
        if conn.get("pid"):
            entry["pids"].add(conn["pid"])
        entry["ports"].add(r_port)
        if scope == "public":
            entry["public_endpoints"].add(f"{r_addr}:{r_port}")
        elif scope == "lan":
            entry["lan_endpoints"].add(f"{r_addr}:{r_port}")

        # Rule 1: Shell or living-off-the-land binary sending packets to a public IP
        if scope == "public" and proc_lower in _SHELL_AND_LOLBIN_NAMES:
            key = ("shell-egress", proc_lower, r_addr, r_port)
            if key not in seen_alert_keys:
                seen_alert_keys.add(key)
                entry["risk"] = "high"
                alerts.append({
                    "id": f"egress-shell-{proc_lower}-{r_addr}-{r_port}",
                    "severity": "critical",
                    "kind": "shell_outbound",
                    "process": proc,
                    "pid": conn.get("pid"),
                    "remote": f"{r_addr}:{r_port}",
                    "title": f"Shell / system script '{proc}' is sending data to {r_addr}:{r_port}",
                    "plain_reason": (
                        f"A command shell or script runner ({proc}) has an active internet connection to {r_addr}:{r_port}. "
                        "This is a classic sign of a reverse shell or hidden background script."
                    ),
                    "remediation": "Verify if you intentionally started this shell network session; otherwise terminate the PID and run a full scan.",
                })

        # Rule 2: Connection to known C2, backdoor, IRC, Tor, or crypto-mining pool ports
        port_spec = _SUSPICIOUS_REMOTE_PORTS.get(r_port)
        if port_spec and scope in ("public", "lan"):
            reason, sev = port_spec
            key = ("suspicious-port", proc_lower, r_addr, r_port)
            if key not in seen_alert_keys:
                seen_alert_keys.add(key)
                if sev in ("critical", "high"):
                    entry["risk"] = "high"
                elif entry["risk"] == "normal":
                    entry["risk"] = "medium"
                alerts.append({
                    "id": f"egress-port-{r_port}-{proc_lower}-{r_addr}",
                    "severity": sev,
                    "kind": "suspicious_port",
                    "process": proc,
                    "pid": conn.get("pid"),
                    "remote": f"{r_addr}:{r_port}",
                    "title": f"Outbound connection to suspicious port {r_port} by '{proc}'",
                    "plain_reason": f"{reason}. Process '{proc}' is connected to {r_addr}:{r_port}.",
                    "remediation": "Confirm whether you recognize this app and destination. Block or uninstall unrecognized software.",
                })

    # Rule 3: Unusually high distinct public IP fan-out from a non-browser/non-sync binary
    for proc, entry in by_app.items():
        distinct_ips = {ep.rsplit(":", 1)[0] for ep in entry["public_endpoints"]}
        proc_lower = Path(proc).name.lower()
        is_allowlisted = (
            proc_lower == "unknown"
            or proc_lower in _HIGH_FANOUT_ALLOWLIST
            or (len(proc_lower) >= 12 and any(a.startswith(proc_lower) for a in _HIGH_FANOUT_ALLOWLIST))
        )
        if len(distinct_ips) >= _HIGH_FANOUT_THRESHOLD and not is_allowlisted:
            if entry["risk"] == "normal":
                entry["risk"] = "medium"
            alerts.append({
                "id": f"egress-fanout-{proc_lower}",
                "severity": "medium",
                "kind": "high_fanout",
                "process": proc,
                "pid": next(iter(entry["pids"]), None),
                "remote": f"{len(distinct_ips)} distinct public IPs",
                "title": f"Unusually high outbound traffic from '{proc}' ({len(distinct_ips)} public IPs)",
                "plain_reason": (
                    f"'{proc}' is simultaneously talking to {len(distinct_ips)} different external IP addresses, "
                    "which can indicate scanning, P2P proxy abuse, or bulk data exfiltration."
                ),
                "remediation": "Check if you expect this app to connect to dozens of servers; quit or inspect it if unfamiliar.",
            })

    app_summaries = []
    for entry in by_app.values():
        if not entry["public_endpoints"] and not entry["lan_endpoints"]:
            continue
        app_summaries.append({
            "process": entry["process"],
            "pids": sorted(entry["pids"])[:8],
            "connection_count": entry["connection_count"],
            "public_count": len(entry["public_endpoints"]),
            "lan_count": len(entry["lan_endpoints"]),
            "sample_destinations": sorted(entry["public_endpoints"] or entry["lan_endpoints"])[:6],
            "ports": sorted(entry["ports"])[:12],
            "risk": entry["risk"],
        })

    risk_rank = {"high": 0, "medium": 1, "normal": 2}
    app_summaries.sort(key=lambda item: (risk_rank.get(item["risk"], 2), -item["public_count"], -item["connection_count"], item["process"]))
    sev_rank = {"critical": 0, "high": 1, "medium": 2, "low": 3}
    alerts.sort(key=lambda item: (sev_rank.get(item["severity"], 4), item["title"]))
    return alerts, app_summaries


def socket_coverage_complete(coverage: list[dict] | None) -> bool:
    return bool(coverage) and all(source.get("available") is True for source in coverage)


def collect_egress(*, hosts_path: Path | None = None) -> dict:
    """Collect a bounded, read-only snapshot of outbound connections, proxies, DNS, and hosts integrity."""
    system = platform.system()
    windows_proxy: dict | None = None
    if system == "Darwin":
        connections, coverage = _mac_outbound_snapshot()
        _enrich_mac_process_names(connections)
    elif system == "Linux":
        connections, coverage = _linux_outbound_snapshot()
    elif system == "Windows":
        connections, coverage, windows_proxy = _windows_outbound_snapshot()
    else:
        connections, coverage = [], [_coverage("egress-platform", "Outbound sockets", False, "Unsupported platform.")]

    alerts, app_summaries = _evaluate_connections(connections)
    hosts_audit = _read_hosts_file(hosts_path=hosts_path)
    proxy_audit = _check_proxies(windows_proxy=windows_proxy)
    dns_servers = _check_dns_servers()

    scope_counts = Counter(c.get("remote_scope", "unknown") for c in connections)
    high_alerts = sum(1 for a in alerts if a["severity"] in ("critical", "high"))
    hosts_bad = len(hosts_audit["suspicious_redirects"])

    if high_alerts > 0 or hosts_bad > 0:
        verdict = "red"
    elif alerts or proxy_audit["active"] or not socket_coverage_complete(coverage) or not hosts_audit["readable"]:
        verdict = "amber"
    else:
        verdict = "green"

    return {
        "collected_at": _utc(),
        "platform": "macOS" if system == "Darwin" else system,
        "verdict": verdict,
        "coverage": coverage,
        "summary": {
            "total_connections": len(connections),
            "public_connections": scope_counts["public"],
            "lan_connections": scope_counts["lan"],
            "loopback_connections": scope_counts["loopback"],
            "active_apps_count": len(app_summaries),
            "suspicious_count": len(alerts),
            "high_risk_count": high_alerts,
            "hosts_hijacks": hosts_bad,
            "proxy_active": proxy_audit["active"],
        },
        "alerts": alerts[:40],
        "apps": app_summaries[:60],
        "connections": [c for c in connections if c.get("remote_scope") in ("public", "lan")][:200],
        "hosts": hosts_audit,
        "proxy": proxy_audit,
        "dns_servers": dns_servers,
    }


def egress_checks(snapshot: dict | None = None) -> list[dict]:
    """Build standard Wardr posture checks for outbound network traffic and DNS/proxy integrity."""
    data = snapshot if isinstance(snapshot, dict) else collect_egress()
    summary = data.get("summary") or {}
    alerts = data.get("alerts") or []
    hosts = data.get("hosts") or {}
    proxy = data.get("proxy") or {}

    # 1. Outbound connections check
    suspicious_count = int(summary.get("suspicious_count") or 0)
    high_count = int(summary.get("high_risk_count") or 0)
    public_count = int(summary.get("public_connections") or 0)
    app_count = int(summary.get("active_apps_count") or 0)
    cov_ok = socket_coverage_complete(data.get("coverage"))

    if suspicious_count > 0:
        conn_status = "fail"
        conn_sev = "high" if high_count > 0 else "medium"
        top = "; ".join(a["title"] for a in alerts[:3])
        conn_ev = f"Flagged {suspicious_count} suspicious outbound connection(s) across {app_count} active app(s): {top}."
    elif not cov_ok:
        conn_status = "unknown"
        conn_sev = "medium"
        conn_ev = "Wardr could not fully read the outbound socket tables. Review coverage in Machine Guard."
    else:
        conn_status = "pass"
        conn_sev = "medium"
        conn_ev = (
            f"Inspected {public_count} active internet connection(s) across {app_count} app(s). "
            "No suspicious connections were flagged in this sample."
        )

    conn_check = {
        "id": "outbound-connections",
        "title": "Outbound traffic & hidden packet watch",
        "category": "Outbound Egress",
        "severity": conn_sev,
        "status": conn_status,
        "evidence": conn_ev,
        "risk": "Compromised scripts or spyware silently send stolen files, keystrokes, or C2 beacons out to external servers.",
        "remediation": "Open Machine Guard → Outbound Traffic to inspect every app talking to the internet and close any unrecognized process.",
        "can_fix": False,
        "references": [],
    }

    # 2. Hosts file & proxy traffic interception integrity check
    redirects = hosts.get("suspicious_redirects") or []
    proxy_active = bool(proxy.get("active"))
    if redirects:
        net_status = "fail"
        net_sev = "high"
        domains = ", ".join(r["domain"] for r in redirects[:4])
        net_ev = f"The system hosts file redirects security-sensitive domain(s) ({domains}), which can block updates or intercept traffic."
    elif proxy_active:
        net_status = "fail"
        net_sev = "medium"
        sources = [p["source"] for p in (proxy.get("os_proxies") or []) + (proxy.get("env_proxies") or [])]
        if proxy.get("pac_urls"):
            sources.append("PAC auto-config URL")
        net_ev = f"Active network proxy detected ({', '.join(sources[:4])}). Verify this proxy belongs to you or your workplace."
    elif hosts.get("readable"):
        net_status = "pass"
        net_sev = "medium"
        dns_list = ", ".join((data.get("dns_servers") or [])[:3]) or "system default"
        net_ev = f"System hosts file has no suspicious security-domain redirects, no active intercepting proxy was found, and DNS resolves via {dns_list}."
    else:
        net_status = "unknown"
        net_sev = "medium"
        net_ev = "Wardr could not read the system hosts file to confirm DNS/traffic integrity."

    net_check = {
        "id": "network-egress-integrity",
        "title": "Hosts file, DNS & proxy traffic integrity",
        "category": "Outbound Egress",
        "severity": net_sev,
        "status": net_status,
        "evidence": net_ev,
        "risk": "Malware often hijacks /etc/hosts or installs a silent proxy/PAC script to intercept your web traffic or block security updates.",
        "remediation": "Remove unauthorized entries from your hosts file and disable unfamiliar OS or environment proxies in Network Settings.",
        "can_fix": False,
        "references": [],
    }

    return [conn_check, net_check]


def format_egress_text(snapshot: dict) -> str:
    """Render a clean, human-readable terminal report of outbound connections and network integrity."""
    summary = snapshot.get("summary") or {}
    verdict = str(snapshot.get("verdict") or "green").upper()
    badge = {"RED": "ALERT", "AMBER": "REVIEW", "GREEN": "CLEAN"}.get(verdict, verdict)
    lines = [
        f"Wardr Outbound Traffic Guard — [{badge}] ({snapshot.get('platform', 'Host')})",
        f"Checked at (UTC): {snapshot.get('collected_at', '')}",
        (
            f"Summary: {summary.get('active_apps_count', 0)} app(s) talking out · "
            f"{summary.get('public_connections', 0)} internet socket(s) · "
            f"{summary.get('lan_connections', 0)} LAN · "
            f"{summary.get('suspicious_count', 0)} alert(s)"
        ),
    ]
    hosts = snapshot.get("hosts") or {}
    redirects = hosts.get("suspicious_redirects") or []
    proxy = snapshot.get("proxy") or {}
    dns = snapshot.get("dns_servers") or []
    lines.append(
        f"Network integrity: hosts={'HIJACKED (' + str(len(redirects)) + ')' if redirects else ('clean' if hosts.get('readable') else 'unreadable')} · "
        f"proxy={'ACTIVE' if proxy.get('active') else 'none'} · "
        f"DNS={', '.join(dns[:3]) if dns else 'system default'}"
    )
    alerts = snapshot.get("alerts") or []
    if not socket_coverage_complete(snapshot.get("coverage")):
        lines.append("Limited coverage. Wardr could not fully read the outbound socket tables.")
    if alerts:
        lines.append("")
        lines.append("Suspicious outbound alerts:")
        for alert in alerts[:15]:
            lines.append(f"  - [{str(alert.get('severity', 'medium')).upper()}] {alert.get('title', '')}")
    apps = snapshot.get("apps") or []
    if apps:
        lines.append("")
        lines.append("Apps sending outbound traffic right now:")
        for app in apps[:20]:
            sample = ", ".join((app.get("sample_destinations") or [])[:2]) or "—"
            lines.append(
                f"  - {app['process']}: {app['public_count']} internet, {app['lan_count']} LAN "
                f"({app['risk']}) -> {sample}"
            )
    elif socket_coverage_complete(snapshot.get("coverage")):
        lines.append("")
        lines.append("No active internet or LAN outbound connections detected right now.")
    return "\n".join(lines) + "\n"
