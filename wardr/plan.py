"""Turn local evidence into ordered, verifiable remediation tasks."""

from datetime import datetime, timedelta, timezone
from html import escape

from .intel import exploited_index
from .report import REPORT_CSS, parse_evidence_time
from .supply_chain import project_findings


_SEVERITY_RANK = {name: rank for rank, name in enumerate(("critical", "high", "medium", "low", "unknown"))}
PRIORITIES = {"urgent": "Review now", "high": "Prioritize", "scheduled": "Schedule", "verify": "Verify"}
PRIORITY_STYLE = {"urgent": "critical", "high": "high", "scheduled": "medium", "verify": "neutral"}
SEVERITY_PRIORITY = {"critical": "urgent", "high": "high", "medium": "scheduled", "low": "scheduled"}


def prioritize_software(assessment, catalog):
    if assessment is None:
        return None
    index, coverage = exploited_index(catalog)
    ransomware = set(catalog.get("ransomware_ids", ()))
    ransomware.update(row["id"] for row in catalog.get("advisories", ()) if row.get("ransomware") == "Known")
    refreshed = parse_evidence_time(catalog.get("refreshed_at"))
    stale = refreshed is None or not timedelta(0) <= datetime.now(timezone.utc) - refreshed <= timedelta(days=7)
    findings = []
    for item in assessment["findings"]:
        matches = sorted(index.intersection(key.upper() for key in (item["advisory_id"], *item.get("aliases", ()))))
        previous = not matches and coverage != "full" and item.get("known_exploited") is True
        findings.append({
            **item,
            "known_exploited": bool(matches) or previous,
            "kev_ids": matches,
            "previous_kev_match": previous,
            "ransomware_use": bool(ransomware.intersection(matches)),
        })
    findings.sort(key=lambda row: (
        not row["known_exploited"], not row["ransomware_use"], _SEVERITY_RANK.get(row.get("severity"), 4),
        row["advisory_id"], row["id"],
    ))
    return {
        **assessment,
        "summary": {
            **assessment["summary"],
            "known_exploited_findings": sum(row["known_exploited"] for row in findings),
            "ransomware_findings": sum(row["ransomware_use"] for row in findings),
        },
        "findings": findings,
        "kev": {
            "coverage": coverage,
            "stale": stale,
            "ransomware_index_complete": "ransomware_ids" in catalog,
            "catalog_version": catalog.get("catalog_version"),
            "refreshed_at": catalog.get("refreshed_at"),
        },
    }


def _task(identifier, source, priority, rationale, title, evidence, steps, verification):
    return {
        "id": identifier,
        "source": source,
        "priority": priority,
        "priority_label": PRIORITIES[priority],
        "rationale": rationale,
        "title": title,
        "evidence": [line for line in evidence if line],
        "steps": [line for line in steps if line],
        "verification": verification,
    }


def _advisory_task(item):
    severity = item.get("severity", "unknown")
    exploited = item.get("known_exploited", False)
    priority = "urgent" if exploited else SEVERITY_PRIORITY.get(severity, "high")
    rationale = (
        "The supplied package version matches published affected data and this advisory appears in the cached CISA catalog."
        if exploited else
        "The supplied package version matches published affected data. Review vendor severity and deployment impact."
        if severity == "unknown" else
        f"The supplied package version matches published affected data with {severity} severity."
    )
    if item.get("previous_kev_match"):
        rationale = "Previously matched CISA KEV. Refresh the incomplete catalog to verify this finding."
    elif item.get("ransomware_use"):
        rationale = "The affected version matches a CISA KEV entry with known ransomware campaign use."
    if item.get("kev_ids"):
        rationale += " " + ", ".join(item["kev_ids"])
    task = _task(
        "software/" + item["id"], "Published advisory", priority, rationale,
        f"{item['package']} {item['version']} · {item['advisory_id']}", [item.get("evidence")],
        [item.get("remediation")],
        "Regenerate the deployed software inventory after the change and reassess it using a current advisory export.",
    )
    task["source_url"] = item.get("source_url")
    task["severity"] = severity
    task["known_exploited"] = exploited
    task["ransomware_use"] = item.get("ransomware_use", False)
    return task


def _alert_task(item):
    severity = item.get("severity")
    priority = "urgent" if severity in ("critical", "high") else "scheduled"
    evidence = [
        f"{row['at']} · {row['source']} · {row['title']}" + (f" · {row['detail']}" if row.get("detail") else "")
        for row in item.get("evidence", ())
    ]
    task = _task(
        "alert/" + item["id"], "Local telemetry", priority,
        item.get("summary"), item["title"], evidence, item.get("actions", ()),
        item.get("validation") or "Review the source records and document whether the activity was expected.",
    )
    task["event_ids"] = item.get("event_ids", [])
    if item.get("mitigation_id"):
        task["mitigation_id"] = item["mitigation_id"]
    return task


def _posture_task(item):
    return _task(
        "posture/" + item["id"], "Device check",
        SEVERITY_PRIORITY.get(item["severity"], "verify") if item["status"] == "fail" else "verify",
        item.get("risk"), item["title"], [item.get("evidence")], [item.get("remediation")],
        "Run a fresh device scan and confirm the check passes.",
    )


def _endpoint(listener):
    address = listener["address"]
    if ":" in address:
        address = f"[{address}]"
    return f"{listener['protocol'].upper()} {address}:{listener['port']}"


def project_tasks(scan, catalog):
    rows = project_findings(scan)
    if not rows:
        return []
    index, _ = exploited_index(catalog)
    tasks = []
    for row in rows:
        listed = row["cve"] in index
        rationale = "The project records a version in the vendor’s affected range."
        if listed:
            rationale += " CISA lists this vulnerability as exploited in the wild."
        if row.get("retained"):
            rationale += " The latest scan could not verify this version. Check the original project and its lockfile."
        task = _task(
            "project/" + row["id"], "Project dependencies", "urgent", rationale,
            row["title"], [row["cve"], row["location"]], [row["remediation"]],
            "Verify the installed dependency tree and rescan the same project in Supply Chain.",
        )
        task.update(
            severity="critical", known_exploited=listed,
            ransomware_use=row["cve"] in catalog.get("ransomware_ids", ()),
            source_url="https://github.com/vitejs/vite/security/advisories/GHSA-p4f5-76q4-ffq7",
        )
        tasks.append(task)
    return tasks


def build_plan(host, scan, exposure, hunting, software, *, projects=()):
    checks = scan["checks"] if scan else ()
    alerts = hunting.get("alerts", ())
    listeners = exposure.get("listeners", ()) if exposure else ()
    non_loopback = [row for row in listeners if row["scope"] in ("wildcard", "interface")]
    tasks = [_posture_task(item) for item in checks if item["status"] in ("fail", "unknown")]
    tasks.extend(_alert_task(item) for item in alerts)
    tasks.extend(projects)
    if software is not None:
        tasks.extend(_advisory_task(item) for item in software["findings"])
    if non_loopback:
        from .surface import audit_exposure
        surface_audit = audit_exposure(exposure, probe_local_tls=False)
        for svc in surface_audit["risky_services"]:
            priority = "urgent" if svc["severity"] == "critical" else SEVERITY_PRIORITY.get(svc["severity"], "high")
            tasks.append(_task(
                f"surface/{svc['id']}", "Attack surface", priority,
                f"{svc['service']} is bound to {svc['address']}:{svc['port']} ({svc['scope']}). "
                "Unrestricted network exposure of administrative, database, or local AI services creates severe risk.",
                f"Restrict exposed {svc['service']} (:{svc['port']})",
                [f"{svc['protocol'].upper()} {svc['address']}:{svc['port']} · scope: {svc['scope']}"
                 + (f" · owner: {svc['process']}" if svc.get("process") else "")],
                [svc["remediation"]],
                "Rebind the service to 127.0.0.1 or enforce firewall/TLS policy, then refresh local exposure.",
            ))
        examples = [_endpoint(row) for row in non_loopback[:8]]
        if len(non_loopback) > 8:
            examples.append(f"{len(non_loopback) - 8} more in the local exposure inventory.")
        tasks.append(_task(
            "exposure/non-loopback", "Local exposure", "verify",
            "These sockets bind to network interfaces. Their reachability depends on host and network policy.",
            "Review non-loopback listeners and bindings", examples,
            ["Confirm the owner and purpose of each binding. For unintended exposure, use the service's "
             "configuration or the approved firewall policy to restrict it."],
            "Refresh local exposure and confirm each binding and its intended scope.",
        ))

    rank = {name: index for index, name in enumerate(PRIORITIES)}
    # Keep urgent local incidents ahead of patch work, then rank confirmed KEVs first.
    tasks.sort(key=lambda row: (
        rank[row["priority"]], row["source"] != "Local telemetry",
        not row.get("known_exploited"), not row.get("ransomware_use"), row["source"],
        _SEVERITY_RANK.get(row.get("severity"), 4), row["title"], row["id"],
    ))
    coverage = [
        {"label": "Device checks", "detail": f"{len(checks)} checks in the latest scan." if scan else "A device scan has yet to run."},
        {
            "label": "Local exposure",
            "detail": (
                f"{len(listeners)} TCP listeners and UDP bindings · {exposure['state']} collection."
                if exposure else "Collect a local socket snapshot to assess exposure."
            ),
        },
        {
            "label": "Threat hunting",
            "detail": f"{hunting.get('events_considered', 0)} local records reviewed over the last "
                      f"{hunting.get('lookback_hours', 24)} hours. Signal availability depends on the monitor.",
        },
        {
            "label": "Software advisories",
            "detail": "Assessment covers the imported inventory and supplied advisory records."
                      if software is not None else "Import an inventory and OSV advisories to assess software versions.",
        },
    ]
    if software and software.get("kev"):
        kev = software["kev"]
        note = f"Catalog coverage is {kev['coverage'].replace('_', ' ')}."
        if kev.get("stale") or kev["coverage"] != "full":
            note += " Refresh the CISA catalog to check for newly listed vulnerabilities."
        if not kev.get("ransomware_index_complete"):
            note += " Ransomware campaign coverage is incomplete until the next catalog refresh."
        if software["summary"].get("omitted_findings"):
            note += " Only retained findings were reprioritized. Reassess the inventory after refreshing."
        coverage.append({"label": "CISA KEV", "detail": note})
    return {
        "schema_version": 1,
        "host": host,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "sources": coverage,
        "counts": {priority: sum(row["priority"] == priority for row in tasks) for priority in PRIORITIES},
        "tasks": tasks,
    }


def _text(value):
    return "".join(char if char.isprintable() else " " for char in str(value or ""))


def text_plan(plan):
    lines = [
        f"Wardr remediation plan — {_text(plan['host']['name'])}",
        f"Generated (UTC)  {plan['generated_at']}",
        "",
    ]
    lines.extend(f"{source['label']}  {source['detail']}" for source in plan["sources"])
    if not plan["tasks"]:
        lines.extend(("", "No tasks from the available evidence. Review coverage above."))
    for task in plan["tasks"]:
        lines.extend(("", f"[{task['priority_label']}] {_text(task['title'])}", f"  {task['source']}"))
        for value in (task["rationale"], *task["evidence"], *task["steps"], task["verification"]):
            if value:
                lines.append("  " + _text(value))
    return "\n".join(lines) + "\n"


def _task_markup(task):
    label = escape(task["priority_label"])
    style = PRIORITY_STYLE[task["priority"]]
    pieces = [
        f'<article><h3><span class="flag {style}">{label}</span>{escape(task["title"])}</h3>',
        f'<p class="muted">{escape(task["source"])}</p>',
    ]
    if task["rationale"]:
        pieces.append(f'<p>{escape(task["rationale"])}</p>')
    for heading, values in (("Evidence", task["evidence"]), ("Actions", task["steps"])):
        if values:
            items = "".join(f"<li>{escape(value)}</li>" for value in values)
            pieces.append(f"<p><strong>{heading}</strong></p><ul>{items}</ul>")
    pieces.append(f'<p><strong>Verify</strong> {escape(task["verification"])}</p></article>')
    return "".join(pieces)


def html_plan(plan):
    host = plan["host"]
    badges = "".join(
        f"<span><strong>{plan['counts'][key]}</strong> {label}</span>" for key, label in PRIORITIES.items()
    )
    tasks = "".join(_task_markup(task) for task in plan["tasks"])
    if not tasks:
        tasks = "<p>No tasks from the available evidence. Review coverage below.</p>"
    coverage = "".join(
        f"<li><strong>{escape(row['label'])}</strong> {escape(row['detail'])}</li>" for row in plan["sources"]
    )
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wardr Remediation Plan</title><style>{REPORT_CSS}</style></head><body><main>
<header><span class="brand">WARDR</span><h1>Remediation plan</h1>
<p class="muted">{escape(host['name'])} · {escape(host['os'])}</p>
<p class="muted">Generated {escape(plan['generated_at'])} (UTC)</p><div class="risks">{badges}</div></header>
<section><h2>Prioritized actions</h2>{tasks}</section>
<section><h2>Coverage</h2><ul>{coverage}</ul></section>
</main></body></html>
"""
