"""Read and cache CISA's public Known Exploited Vulnerabilities catalog."""

import json
import os
import re
import tempfile
import time
from datetime import date, datetime, timezone
from pathlib import Path
from urllib.request import HTTPRedirectHandler, Request, build_opener


CATALOG_URL = "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
FEED_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
_CACHE_FILE = "cisa-kev.json"
_BUNDLED = Path(__file__).with_name("data") / _CACHE_FILE
_MAX_FEED_BYTES = 8 * 1024 * 1024
_MAX_CACHE_BYTES = 250_000
_RECENT_ADVISORIES = 25
_CVE = re.compile(r"CVE-\d{4}-\d{4,}", re.ASCII)


class AdvisoryError(RuntimeError):
    """The requested advisory refresh could not be completed."""


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _download():
    request = Request(FEED_URL, headers={"Accept": "application/json", "User-Agent": "Wardr/1.0"})
    deadline = time.monotonic() + 10
    body = bytearray()
    try:
        with build_opener(_NoRedirect()).open(request, timeout=5) as response:
            while time.monotonic() < deadline:
                chunk = response.read1(64 * 1024)
                if not chunk:
                    return body
                body.extend(chunk)
                if len(body) > _MAX_FEED_BYTES:
                    raise AdvisoryError("The advisory catalog exceeded the download size limit.")
    except OSError as exc:
        raise AdvisoryError("Could not download the CISA catalog. Check that CISA is reachable and retry.") from exc
    raise AdvisoryError("The CISA catalog download timed out.")


def _field(row, key, limit):
    value = row.get(key)
    if not isinstance(value, str) or not value.strip() or len(value) > limit:
        raise ValueError(f"Invalid catalog field: {key}")
    return value.strip()


def _decode_catalog(body):
    try:
        catalog = json.loads(body)
        entries = catalog["vulnerabilities"]
        if not isinstance(entries, list) or not entries or type(catalog["count"]) is not int or catalog["count"] != len(entries):
            raise ValueError("Catalog size does not match the count")
        released_at = _field(catalog, "dateReleased", 40)
        _timestamp(released_at)
        revision = _field(catalog, "catalogVersion", 64)
        advisories = []
        seen = set()
        for entry in entries:
            cve = _field(entry, "cveID", 32)
            if not _CVE.fullmatch(cve) or cve in seen:
                raise ValueError("Invalid or duplicate CVE identifier")
            seen.add(cve)
            date_added = date.fromisoformat(_field(entry, "dateAdded", 10)).isoformat()
            advisories.append({
                "id": cve,
                "title": _field(entry, "vulnerabilityName", 300),
                "vendor": _field(entry, "vendorProject", 200),
                "product": _field(entry, "product", 400),
                "date_added": date_added,
                "required_action": _field(entry, "requiredAction", 1000),
                "ransomware": _field(entry, "knownRansomwareCampaignUse", 24),
            })
    except (AttributeError, KeyError, RecursionError, TypeError, ValueError) as exc:
        raise AdvisoryError("CISA returned an invalid advisory catalog. The saved catalog was preserved.") from exc

    advisories.sort(key=lambda advisory: (advisory["date_added"], advisory["id"]), reverse=True)
    return {
        "refreshed_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "catalog_version": revision,
        "released_at": released_at,
        "count": len(advisories),
        "advisories": advisories[:_RECENT_ADVISORIES],
        "exploited_ids": sorted(seen),
        "ransomware_ids": sorted(row["id"] for row in advisories if row["ransomware"] == "Known"),
    }


def _status(snapshot=None, detail=None):
    return {
        "available": snapshot is not None,
        "source": "CISA Known Exploited Vulnerabilities Catalog",
        "source_url": CATALOG_URL,
        "feed_url": FEED_URL,
        "scope": "Public advisories. Verify your installed product and version against the vendor advisory.",
        "detail": detail,
        "refreshed_at": None,
        "catalog_version": None,
        "released_at": None,
        "count": None,
        "advisories": [],
        **(snapshot or {}),
    }


def _timestamp(value):
    stamp = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if stamp.tzinfo is None:
        raise ValueError("Missing timestamp zone")
    return stamp


def _read_snapshot(path):
    """Validate shipped and downloaded catalogs with the same constraints."""
    try:
        with path.open("rb") as stream:
            raw = stream.read(_MAX_CACHE_BYTES + 1)
        if len(raw) > _MAX_CACHE_BYTES:
            raise ValueError("Oversized catalog summary")
        return _validate_snapshot(json.loads(raw))
    except (OSError, RecursionError, ValueError):
        return None


def _validate_snapshot(saved):
    try:
        snapshot = {key: _field(saved, key, 80) for key in ("refreshed_at", "catalog_version", "released_at")}
        _timestamp(snapshot["released_at"])
        _timestamp(snapshot["refreshed_at"])
        count = saved["count"]
        advisories = saved["advisories"]
        if type(count) is not int or count <= 0 or not isinstance(advisories, list):
            raise ValueError("Invalid catalog summary")
        if len(advisories) != min(count, _RECENT_ADVISORIES):
            raise ValueError("Incomplete catalog summary")
        fields = {"id": 32, "title": 300, "vendor": 200, "product": 400, "date_added": 10,
                  "required_action": 1000, "ransomware": 24}
        snapshot["count"] = count
        snapshot["advisories"] = [{key: _field(row, key, cap) for key, cap in fields.items()} for row in advisories]
        preview = {row["id"] for row in snapshot["advisories"]}
        if len(preview) != len(advisories) or not all(_CVE.fullmatch(cve) for cve in preview):
            raise ValueError("Invalid preview identifiers")
        index = saved.get("exploited_ids")
        if index is not None:
            if not isinstance(index, list) or len(index) != count or not all(
                isinstance(identifier, str) and len(identifier) <= 32 and _CVE.fullmatch(identifier)
                for identifier in index
            ):
                raise ValueError("Invalid CISA identifier index")
            ids = set(index)
            if len(ids) != count or not preview <= ids:
                raise ValueError("Invalid CISA identifier index")
            snapshot["exploited_ids"] = index
            if "ransomware_ids" in saved:
                ransomware = saved["ransomware_ids"]
                if (not isinstance(ransomware, list) or len(ransomware) != len(set(ransomware))
                        or not set(ransomware) <= ids):
                    raise ValueError("Invalid ransomware index")
                snapshot["ransomware_ids"] = ransomware
        return snapshot
    except (AttributeError, KeyError, OSError, RecursionError, TypeError, ValueError):
        return None


def _same_indexes(left, right):
    return all(left.get(key) == right.get(key) for key in ("exploited_ids", "ransomware_ids"))


def _local_status(state_dir):
    """Prefer a complete local index at least as recent as the packaged release."""
    cached = _read_snapshot(Path(state_dir) / _CACHE_FILE)
    bundled = _read_snapshot(_BUNDLED)
    if bundled and "exploited_ids" in bundled:
        ready = cached and "exploited_ids" in cached
        if ready:
            local = _timestamp(cached["released_at"])
            shipped = _timestamp(bundled["released_at"])
            ready = local > shipped or (local == shipped and _same_indexes(cached, bundled))
        if not ready:
            return _status({**bundled, "bundled": True}, "Using the CISA snapshot included with Wardr.")
    if cached:
        return _status({**cached, "bundled": False})
    return _status(detail="No valid CISA catalog is available. Refresh to download it.")


def validate_intelligence(value):
    """Keep only known fields. Tracker membership is separate from the CISA index."""
    if not isinstance(value, dict):
        raise ValueError("Malformed defense intelligence")
    snapshot = _validate_snapshot(value.get("kev"))
    tracker = value.get("project_zero")
    if (not snapshot or "exploited_ids" not in snapshot or "ransomware_ids" not in snapshot
            or not isinstance(tracker, list) or not 0 < len(tracker) <= 5000
            or not all(isinstance(cve, str) and len(cve) <= 32 and _CVE.fullmatch(cve) for cve in tracker)
            or len(set(tracker)) != len(tracker)):
        raise ValueError("Incomplete exploitation index")
    return {"kev": snapshot, "project_zero": tracker}


def advisory_status(state_dir):
    """Prefer the newest complete CISA release, including the verified community feed."""
    from . import feeds

    local = _local_status(state_dir)
    doc = feeds._load_cached(state_dir)
    if not doc or doc.get("custom_key") or "intelligence" not in doc:
        return local
    try:
        snapshot = validate_intelligence(doc["intelligence"])["kev"]
        if local.get("available") and _timestamp(snapshot["released_at"]) <= _timestamp(local["released_at"]):
            return local
    except (TypeError, ValueError):
        return local
    return _status({**snapshot, "bundled": False, "signed_feed": True},
                   "CISA index from the signed Rapid-Defense Feed.")


def refresh_advisories(state_dir):
    """Download, validate, and atomically save a small local advisory summary."""
    snapshot = _decode_catalog(_download())
    current = advisory_status(state_dir)
    if current["available"]:
        release = _timestamp(snapshot["released_at"])
        previous = _timestamp(current["released_at"])
        if release < previous:
            raise AdvisoryError("CISA returned an older release. Wardr kept the newer catalog.")
        if release == previous and "ransomware_ids" in current and not _same_indexes(snapshot, current):
            raise AdvisoryError("Conflicting CVE lists for the same CISA release. Wardr kept the previous catalog.")
    payload = json.dumps(snapshot, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(payload) > _MAX_CACHE_BYTES:
        raise AdvisoryError("The new CISA summary exceeds the cache limit. Wardr kept the previous catalog.")
    path = Path(state_dir) / _CACHE_FILE
    temporary = None
    try:
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        with tempfile.NamedTemporaryFile(mode="wb", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    except OSError as exc:
        raise AdvisoryError("Could not save the advisory catalog in Wardr's data directory.") from exc
    finally:
        if temporary is not None:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass
    return _status({**snapshot, "bundled": False})


def public_status(snapshot):
    """Omit the internal index from the catalog preview."""
    return {key: value for key, value in snapshot.items() if key not in ("exploited_ids", "ransomware_ids")}


def exploited_index(snapshot):
    index = snapshot.get("exploited_ids")
    if index is not None:
        return set(index), "full"
    recent = {row["id"] for row in snapshot.get("advisories", ()) if _CVE.fullmatch(row["id"])}
    return recent, "recent_only" if snapshot.get("available") else "unavailable"
