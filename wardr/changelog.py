"""Versioned release notes and 'What's New?' modal state for Wardr."""

from __future__ import annotations

from . import updater


RELEASES: tuple[dict, ...] = (
    {
        "version": "0.5.5",
        "date": "",
        "title": "Safer operator setup and broader package checks",
        "summary": "Keep operator secrets out of command arguments and logs. Check more package versions offline.",
        "highlights": [
            {
                "tag": "Improved", "title": "Private operator setup",
                "detail": "Fleet prompts for the first password or reads it from a protected pipe. "
                          "Threat Network reads the operator token from the environment. Rotate any secrets "
                          "previously saved in logs or shell history.",
            },
            {
                "tag": "New", "title": "More package comparisons",
                "detail": "Check numeric Maven, Composer, NuGet and RubyGems releases against advisory ranges. "
                          "Wardr flags versions it cannot compare as coverage gaps.",
            },
            {
                "tag": "New", "title": "Watch for unexpected network access",
                "detail": "Wardr prioritizes new listeners on common AI and management ports and connects them "
                          "with recent sign-in failures. Threat Network limits repeated operator login failures.",
            },
        ],
    },
    {
        "version": "0.5.4",
        "date": "2026-12-21",
        "title": "Independent defense signing",
        "summary": "Wardr can now receive defenses published while the release Mac is offline.",
        "highlights": [
            {
                "tag": "New", "title": "Dedicated defense key",
                "detail": "Wardr checks new defenses with a separate key. Only the app release key "
                          "can authorize a software upgrade.",
            },
            {
                "tag": "Improved", "title": "Automatic delivery",
                "detail": "Online checks continue hourly. Saved defenses stay available offline and "
                          "while Wardr retries a failed check.",
            },
        ],
    },
    {
        "version": "0.5.3",
        "date": "2026-12-21",
        "title": "Signed vulnerability index",
        "summary": "Wardr now refreshes the full CISA Known Exploited Vulnerabilities index with your defenses.",
        "highlights": [
            {
                "tag": "New", "title": "Prioritize actively exploited vulnerabilities",
                "detail": "Run a software assessment to compare package versions with signed advisories. "
                          "Wardr uses the newest complete CISA index to prioritize matches.",
            },
            {
                "tag": "New", "title": "Track reported zero-days",
                "detail": "Threat intelligence shows how many CVEs Google Project Zero tracks. "
                          "This count is separate from findings on your device.",
            },
            {
                "tag": "Improved", "title": "Keep the latest verified index offline",
                "detail": "Wardr rejects incomplete or conflicting indexes and keeps a newer local catalog "
                          "when the feed carries an older release.",
            },
        ],
    },
    {
        "version": "0.5.2",
        "date": "2026-12-19",
        "title": "Automatic defense updates",
        "summary": "Wardr checks for signed detection rules and package advisories while it runs online.",
        "highlights": [
            {
                "tag": "New", "title": "Background checks",
                "detail": "Wardr checks at startup if due and then hourly. New rules apply to recent events. "
                          "Run a software assessment to check installed packages against new advisories.",
            },
            {
                "tag": "Improved", "title": "Keep working offline",
                "detail": "If a download or signature check fails, Wardr keeps your verified defenses and retries "
                          "automatically. Offline mode uses saved defenses without downloading.",
            },
            {
                "tag": "Improved", "title": "See when Wardr will check again",
                "detail": "Open Threat intelligence to see the next check or retry. "
                          "Choose Update defenses to check immediately.",
            },
        ],
    },
    {
        "version": "0.5.1",
        "date": "2026-12-16",
        "title": "Update defenses from the dashboard",
        "summary": "Get signed detection rules and package advisories without reinstalling Wardr.",
        "highlights": [
            {
                "tag": "New", "title": "Update defenses",
                "detail": "Open Threat intelligence and choose Update defenses. Wardr verifies the download, "
                          "checks retained events and keeps the rules available offline. Rescan software to check versions.",
            },
            {
                "tag": "New", "title": "Ransomware and security control warnings",
                "detail": "Review unusual file changes and weakened security controls in Events and Defense.",
            },
            {
                "tag": "Improved", "title": "Clearer shield and patch priorities",
                "detail": "Incomplete checks and pending restarts stay visible. An offline CISA catalog helps "
                          "prioritize known exploitation. Review affected Vite projects in Defense.",
            },
        ],
    },
    {
        "version": "0.5.0",
        "date": "2026-12-08",
        "title": "Machine Guard: Intruder Watch, Hidden Scripts, Watermark Inspector & Outbound Packet Guard",
        "summary": "Introduces the 4-pillar Machine Guard across the dashboard, live radar, 8-probe Self-Pen-Test Lab, and CLI so you can immediately verify nobody is remotely on your machine, no hidden scripts or invisible watermarks are hiding in files/configs, and no suspicious packets are being sent out.",
        "highlights": [
            {
                "tag": "New",
                "title": "Machine Guard View & 4-Pillar Overview Safety Pulse",
                "detail": "Four instant plain-English cards right on Overview—plus a dedicated Machine Guard tab—answer whether anyone is remotely signed in, whether hidden scripts are running, whether invisible watermarks exist, and which apps are sending outbound traffic.",
            },
            {
                "tag": "New",
                "title": "Outbound Packet, Hosts File & Proxy Traffic Guard",
                "detail": "Maps every live app sending outbound internet/LAN traffic, flags shells/interpreters or backdoor/mining ports talking out, detects /etc/hosts hijacks and intercepting proxies, and alerts continuously in the 30-second radar.",
            },
            {
                "tag": "New",
                "title": "Interactive Hidden Watermark & Covert File Inspector",
                "detail": "Detects and decodes invisible Unicode Tag steganography, Trojan Source BiDi overrides, zero-width watermarks, Variation Selector smuggling, 1x1 tracking pixels, SVG scripts, PNG/JPEG/PDF polyglot payloads, and non-standard xattrs—with 1-click watermark-stripped copy.",
            },
            {
                "tag": "New",
                "title": "Intruder & Hidden Script Hunter + Expanded 8-Probe Self-Pen-Test Lab",
                "detail": "Audits live remote login sessions, remote-control/RMM/reverse-tunnel tools (AnyDesk, TeamViewer, Screen Sharing, ngrok, chisel), ~/.ssh/authorized_keys forced-command hooks, shell profiles, cron, LaunchAgents, git hooks, and stealth processes, backed by new `wardr guard`, `wardr quick`, `wardr egress`, and `wardr watermarks` CLI commands.",
            },
            {
                "tag": "Improved",
                "title": "Checklist Search & Category Filters + Windows Script Fix",
                "detail": "Added live keyword search and category filtering to the Checklist view for effortless triage, and fixed a missing `Path` import in Windows scripted remediation.",
            },
        ],
    },
    {
        "version": "0.4.7",
        "date": "2026-11-25",
        "title": "Dashboard Connection Hotfix & Accepted-Risk Checklist Consistency",
        "summary": "Fixed a critical dashboard JavaScript ReferenceError in showScan() that caused the UI to falsely report 'Disconnected / Wardr lost its local connection' immediately after a scan completed, and aligned accepted-risk counts across Overview and Fix All.",
        "highlights": [
            {
                "tag": "Fixed",
                "title": "Eliminated False 'Disconnected' Banner After Scan Completion",
                "detail": "Defined the missing `repairable` array in `showScan()` and isolated UI render exceptions from fetch errors so the live radar and local connection indicator stay connected cleanly across Windows, macOS, and Linux.",
            },
            {
                "tag": "Improved",
                "title": "Consistent Accepted-Risk & Fix-All Counts",
                "detail": "Acknowledged failing controls now appear in Fix All with clear Undo/Restore controls and accurate Risk Accepted messaging on the Overview hero.",
            },
        ],
    },
    {
        "version": "0.4.6",
        "date": "2026-11-25",
        "title": "Seamless Windows In-App Update Restart & Verified Green Shield Hardening",
        "summary": "Fixed the Windows CPython stdin lock crash during in-app update restarts so clicking Restart Wardr cleanly reloads the updated app without error, alongside Verified Green Shield hardening and expanded exposure checks.",
        "highlights": [
            {
                "tag": "Fixed",
                "title": "Seamless In-App Update Restart on Windows",
                "detail": "Duplicated the desktop parent-watcher pipe descriptor and signaled restart handoff cleanly to the native desktop shell, eliminating the Windows `_enter_buffered_busy` crash during in-app restarts.",
            },
            {
                "tag": "Security",
                "title": "Verified Green Shield Hardening",
                "detail": "Auto-fixable failures must be fixed rather than acknowledged, the Guided Checklist runs a live OS re-scan to verify fixed controls before clearing them, and acknowledged failing OS controls keep posture Amber until resolved.",
            },
            {
                "tag": "Improved",
                "title": "Heavy Scan Surface Fix & Exposed VNC / RDP / SMB Detection",
                "detail": "Fixed Heavy Scan's attack-surface reporting key mismatch, added wildcard-exposed VNC (:5900), RDP (:3389), and SMB (:445) detection, and updated macOS 15+ Gatekeeper repair.",
            },
        ],
    },
    {
        "version": "0.4.5",
        "date": "2026-11-25",
        "title": "Verified Green Shield Hardening, Heavy Scan Surface Fix & Expanded Exposure Detection",
        "summary": "Hardened Green Shield verification so failing OS controls can never be rubber-stamped green without a live OS re-scan, fixed Heavy Scan's attack-surface reporting, added exposed VNC/RDP/SMB detection, and updated macOS Gatekeeper repair for macOS 15+.",
        "highlights": [
            {
                "tag": "Security",
                "title": "Zero False-Green Verification for Failing OS Controls",
                "detail": "Auto-fixable failures must be fixed rather than acknowledged, the Guided Checklist runs a live OS re-scan to verify fixed controls before clearing them, and acknowledged failing OS controls keep posture Amber ('Risk accepted') until resolved.",
            },
            {
                "tag": "Fixed",
                "title": "Heavy Scan Attack-Surface & Advisory Feed Reporting",
                "detail": "Fixed a key mismatch in Heavy Scan that under-counted exposed risky services and local TLS issues, and clarified Software Inventory reporting when no OSV/feed advisories have been loaded yet.",
            },
            {
                "tag": "Improved",
                "title": "Exposed VNC / Screen Sharing, RDP & SMB Detection + macOS 15+ Gatekeeper Fix",
                "detail": "Attack-surface audits now flag wildcard-exposed VNC (:5900), RDP (:3389), and SMB (:445), macOS Gatekeeper repair uses `spctl --global-enable` with fallback, and `inventory-cache.json` is written atomically with `0600` permissions.",
            },
        ],
    },
    {
        "version": "0.4.4",
        "date": "2026-11-25",
        "title": "Default Dark Mode, Guided Fix-All-to-Green Checklist & Unverified Check Resolution",
        "summary": "Wardr now defaults to a sleek Dark Mode matching getwardr.com (with a 1-click Light Mode toggle), and any non-Green scan pops up a unified Fix All \u2192 Go Green flow with direct OS Settings shortcuts, how-to guides, individual checkboxes, and Select All.",
        "highlights": [
            {
                "tag": "New",
                "title": "Default Dark Mode + One-Click Light Mode Toggle",
                "detail": "Wardr now launches in Dark Mode using getwardr.com's obsidian-emerald palette, with a top-bar Light / Dark toggle remembered across sessions.",
            },
            {
                "tag": "New",
                "title": "Unified Fix All → Go Green Flow on Every Non-Green Scan",
                "detail": "Whenever your device is Yellow or Red (including manual or unverified checks), a prominent Fix All → Go Green button appears right on the scan completion modal and Overview hero banner.",
            },
            {
                "tag": "New",
                "title": "Guided Manual Checklist with Quick OS Settings Links & Select All",
                "detail": "Auto-fixable issues run automatically first, then any remaining manual or unverified items open in a clean checklist with one-click Windows/macOS Settings shortcuts, official guides, individual checkboxes, and Select All → Mark fixed.",
            },
            {
                "tag": "Improved",
                "title": "Evidence-Tracked Verification for Unverified Checks",
                "detail": "Manual and unverified checks can now be confirmed in batch to reach 100% Green, while Wardr automatically re-alerts if the underlying system evidence ever changes on a future scan.",
            },
        ],
    },
    {
        "version": "0.4.3",
        "date": "2026-11-25",
        "title": "Guided Fix-All-to-Green Checklist & Unverified Check Resolution",
        "summary": "Any non-Green scan now pops up a unified Fix All \u2192 Go Green flow that auto-fixes eligible issues first, then opens a guided checklist with direct OS Settings links, how-to guides, individual checkboxes, and Select All to reach 100% Green in one session.",
        "highlights": [
            {
                "tag": "New",
                "title": "Unified Fix All → Go Green Flow on Every Non-Green Scan",
                "detail": "Whenever your device is Yellow or Red (including manual or unverified checks), a prominent Fix All → Go Green button appears right on the scan completion modal and Overview hero banner.",
            },
            {
                "tag": "New",
                "title": "Guided Manual Checklist with Quick OS Settings Links & Select All",
                "detail": "Auto-fixable issues run automatically first, then any remaining manual or unverified items open in a clean checklist with one-click Windows/macOS Settings shortcuts, official guides, individual checkboxes, and Select All → Mark fixed.",
            },
            {
                "tag": "Improved",
                "title": "Evidence-Tracked Verification for Unverified Checks",
                "detail": "Manual and unverified checks can now be confirmed in batch to reach 100% Green, while Wardr automatically re-alerts if the underlying system evidence ever changes on a future scan.",
            },
        ],
    },
    {
        "version": "0.4.2",
        "date": "2026-11-25",
        "title": "Seamless OAuth Auto-Focus & True One-Click Scan and Fix-to-Green",
        "summary": "Completing Google or Microsoft sign-in now automatically unlocks and raises the native Wardr desktop app, Run Scan starts in a single click with no scrolling, and a prominent Fix-to-Green CTA appears right on the Overview hero.",
        "highlights": [
            {
                "tag": "Improved",
                "title": "Seamless OAuth Auto-Unlock & Window Focus",
                "detail": "Finishing Google or Microsoft sign-in in your browser now automatically unlocks Wardr in under a second and brings the native desktop app right back to the front—no localhost links or extra clicks.",
            },
            {
                "tag": "Improved",
                "title": "True One-Click Run Scan (Zero Scrolling)",
                "detail": "Clicking Run Scan now starts the recommended Medium scan immediately in one click, with a compact Depth selector right next to it if you want Light or Heavy scans.",
            },
            {
                "tag": "New",
                "title": "One-Click Fix-to-Green Button on Overview Hero",
                "detail": "Whenever Wardr finds open issues, a glowing green Fix & Protect / Open Settings CTA appears right at the top of the Overview banner so reaching 100% Green is always one click away.",
            },
        ],
    },
    {
        "version": "0.4.1",
        "date": "2026-11-25",
        "title": "Native Desktop Apps, System Tray & Stateless Google Sign-In",
        "summary": "Wardr now runs as a true native desktop application on Windows, macOS, and Linux with no console window, system tray background monitoring, redesigned sign-in consent UX, and stateless PKCE Google Sign-In.",
        "highlights": [
            {
                "tag": "New",
                "title": "Native Desktop Apps for Windows, macOS & Linux",
                "detail": "Wardr now launches in its own lightweight native window (Edge WebView2 on Windows, WKWebView on macOS, WebKitGTK on Linux) with zero console or CMD prompt windows.",
            },
            {
                "tag": "New",
                "title": "System Tray & Menu Bar Background Monitoring",
                "detail": "Closing the Wardr window keeps continuous security scanning active in your system tray or menu bar, with single-instance focus and seamless in-place update restarts.",
            },
            {
                "tag": "New",
                "title": "Stateless PKCE Google Sign-In (Zero Client Secrets)",
                "detail": "Added a zero-retention PKCE S256 OAuth broker on api.getwardr.com so Continue with Google works cleanly without embedding any OAuth secrets in desktop binaries.",
            },
            {
                "tag": "Improved",
                "title": "Clearer Sign-In Consent & Scrollable Account Modal",
                "detail": "Moved the required Privacy Policy & Terms checkbox above the sign-in buttons, clearly separated optional telemetry toggles, and fixed modal clipping on smaller screens.",
            },
        ],
    },
    {
        "version": "0.4.0",
        "date": "2026-11-22",
        "title": "Purple-Team Self-Pen-Test, Supply-Chain Scanner, Accounts & Hardened Telemetry",
        "summary": "Major security upgrade adding authorized local self-pen-testing, compromised npm/framework exploit detection, a Dual-View Defense Matrix, Wardr Accounts with Google/Microsoft SSO, central opt-in diagnostics, and comprehensive security-audit hardening.",
        "highlights": [
            {
                "tag": "New",
                "title": "Authorized Local Self-Pen-Test Lab + One-Click Hardening",
                "detail": "Safely simulates 6 real attacker techniques (exposed AI/database ports, infostealer secret harvest, startup backdoors, PATH hijacks, firewall boundaries, and live tamper canaries) with animated Fix & Harden verification.",
            },
            {
                "tag": "New",
                "title": "Compromised Package & Exploit Scanner (NPM, React2Shell, PHP2Shell)",
                "detail": "Scans your local repos and installed packages for compromised npm packages, malicious postinstall hooks, React2Shell (CVE-2025-55182), PHP-CGI/PHP2Shell (CVE-2024-4577), Next.js middleware bypass, and Log4Shell.",
            },
            {
                "tag": "New",
                "title": "Everyday vs. Technical Defense Matrix",
                "detail": "Toggle instantly between plain-English threat explanations and MITRE ATT&CK / telemetry proof across all 6 core protection domains.",
            },
            {
                "tag": "New",
                "title": "Wardr Accounts, Google/Microsoft SSO & Central Opt-In Diagnostics",
                "detail": "Connect your Wardr account with OAuth 2.0 + PKCE SSO, explicit Privacy Policy & Terms consent, and strictly redacted opt-in system & scan diagnostics with live payload preview.",
            },
            {
                "tag": "Improved",
                "title": "Security Audit Hardening, Queued OS Updates & GPU Performance",
                "detail": "Completed full security-audit remediations (single-use auth nonces, IP-pinned TLS, Fleet rate-limiting, feed anti-rollback), queued OS updates for Green Protected status, and near-zero idle CPU/GPU usage.",
            },
        ],
    },
    {
        "version": "0.3.1",
        "date": "2026-11-21",
        "title": "Wardr Fleet Control Plane, RBAC & Continuous Agent",
        "summary": "Added the self-hostable Wardr Fleet control plane, role-based access control, agent enrollment, and fleet Web Console.",
        "highlights": [
            {
                "tag": "New",
                "title": "Self-Hosted Wardr Fleet & RBAC",
                "detail": "Enroll servers and workstations into a centralized control plane with allowlisted remote actions and full audit history.",
            },
        ],
    },
    {
        "version": "0.3.0",
        "date": "2026-11-21",
        "title": "3-Tier AI Protection & Visual Security Reports",
        "summary": "Introduced Tier 1 Always-On Radar, Tier 2 Free Cloud AI Offload, Tier 3 Heavy Local AI, and Red/Amber/Green visual security reports.",
        "highlights": [
            {
                "tag": "New",
                "title": "Red / Amber / Green Shield & Interactive Visual Report",
                "detail": "At-a-glance protection verdict with continuous sweeping radar, active threats panel, and printable/exportable RAG security reports.",
            },
            {
                "tag": "New",
                "title": "Light, Medium & Heavy Scan Profiles",
                "detail": "Choose scan depth with transparent benefit and CPU/battery trade-off guidance before running.",
            },
        ],
    },
)


def current_release() -> dict:
    version = updater.current_version()
    for rel in RELEASES:
        if rel["version"] == version:
            return dict(rel)
    latest = dict(RELEASES[0])
    if version and version != "development":
        latest["version"] = version
    return latest


def whats_new_payload(last_seen_version: str | None) -> dict:
    current = current_release()
    version = current["version"]
    should_show = last_seen_version != version
    return {
        "current_version": version,
        "last_seen_version": last_seen_version,
        "should_show": should_show,
        "latest": current,
        "history": [dict(r) for r in RELEASES],
    }
