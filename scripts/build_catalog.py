#!/usr/bin/env python3
"""Validate rules/ and state/, and build catalog/v1/ outputs.

Outputs:
  - catalog/v1/index.json         Full v1 catalog (signed separately via sign_catalog.py)
  - catalog/v1/mirrors-seed.json  Compact deterministic offline seed for Oronix APK assets
                                  (same v1 schema, omitting volatile probe telemetry)

Pure Python 3.10+ standard library.
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    CATALOG_FORMAT,
    CATALOG_ID_RE,
    CATALOG_SCHEMA_VERSION,
    ISO_UTC_RE,
    ITEM_ID_RE,
    LANG_KEY_RE,
    MAX_CATALOG_BYTES,
    MAX_EXTRA_CACHES,
    MAX_GITHUB_MIRRORS,
    MAX_MIRRORS,
    MAX_PACKAGE_SOURCES,
    MAX_PROFILES,
    MAX_TEMPLATE_SOURCES,
    OFFICIAL_CATALOG_ID,
    OFFICIAL_TEMPLATE_SOURCE_ID,
    OFFICIAL_TEMPLATE_URL_RE,
    PACKAGE_SOURCE_ID_RE,
    REGION_RE,
    REPO_ROOT,
    RESERVED_MINIMAL_TEMPLATE_IDS,
    RESERVED_MIRROR_IDS,
    RESERVED_PACKAGE_SOURCE_IDS,
    VALID_GITHUB_MIRROR_MODES,
    dump_json,
    is_strict_int,
    is_valid_public_key,
    load_json,
    utc_now_iso,
    validate_flake_url,
    validate_https_url,
    validate_safe_text,
    write_json,
)

VOLATILE_PROBE_FIELDS = ("probeLatencyMs", "lastProbedAt")

_TOP_LEVEL_KEYS = frozenset(
    {
        "format",
        "schemaVersion",
        "catalogId",
        "name",
        "description",
        "homepage",
        "catalogSeq",
        "generatedAt",
        "defaultProfileByLang",
        "profiles",
        "mirrors",
        "githubMirrors",
        "extraCaches",
        "packageSources",
        "templateSources",
    }
)
_PROFILE_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "region",
        "defaultMirrorId",
        "githubMirrorMode",
        "githubMirrorIds",
        "extraCacheIds",
        "packageSourceIds",
        "templateSourceIds",
    }
)
_MIRROR_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "region",
        "baseUrl",
        "alpine",
        "nix",
        "backupId",
        "healthy",
        "priority",
        "probeLatencyMs",
        "lastProbedAt",
    }
)
_GITHUB_MIRROR_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "region",
        "prefix",
        "healthy",
        "priority",
        "probeLatencyMs",
        "lastProbedAt",
    }
)
_EXTRA_CACHE_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "url",
        "publicKey",
        "priority",
        "enabledByDefault",
    }
)
_PACKAGE_SOURCE_KEYS = frozenset(
    {
        "id",
        "name",
        "description",
        "type",
        "flakeUrl",
        "indexUrl",
        "attrStripPrefix",
        "cacheId",
    }
)
_TEMPLATE_SOURCE_KEYS = frozenset({"id", "name", "description", "url"})


def load_repo_inputs(root: Path) -> dict[str, Any]:
    return {
        "profiles_doc": load_json(root / "rules/profiles.json"),
        "mirrors_doc": load_json(root / "rules/mirrors.json"),
        "github_mirrors_doc": load_json(root / "rules/github_mirrors.json"),
        "extra_caches_doc": load_json(root / "rules/extra_caches.json"),
        "package_sources_doc": load_json(root / "rules/package_sources.json"),
        "template_sources_doc": load_json(root / "rules/template_sources.json"),
        "state_doc": load_json(root / "state/catalog.json"),
    }


def _check_extra_keys(obj: dict[str, Any], allowed: frozenset[str], ctx: str) -> list[str]:
    extras = sorted(set(obj.keys()) - allowed)
    return [f"{ctx}: unexpected key(s): {extras}"] if extras else []


def _validate_id_list(
    val: Any,
    known_ids: set[str],
    max_items: int,
    ctx: str,
) -> list[str]:
    if not isinstance(val, list):
        return [f"{ctx}: must be an array"]
    if len(val) > max_items:
        return [f"{ctx}: exceeds max {max_items} items"]
    errs: list[str] = []
    seen: set[str] = set()
    for i, item in enumerate(val):
        if not isinstance(item, str) or not item:
            errs.append(f"{ctx}[{i}]: must be a non-empty string")
            continue
        if item in seen:
            errs.append(f"{ctx}[{i}]: duplicate reference {item!r}")
        seen.add(item)
        if item not in known_ids:
            errs.append(f"{ctx}[{i}]: references unknown id {item!r}")
    return errs


def _validate_optional_telemetry(entry: dict[str, Any], ctx: str) -> list[str]:
    errs: list[str] = []
    if "probeLatencyMs" in entry:
        lat = entry["probeLatencyMs"]
        if not is_strict_int(lat) or lat < 0:
            errs.append(f"{ctx}.probeLatencyMs: must be a non-negative integer")
    if "lastProbedAt" in entry:
        ts = entry["lastProbedAt"]
        if not isinstance(ts, str) or not ISO_UTC_RE.match(ts):
            errs.append(f"{ctx}.lastProbedAt: must be UTC ISO-8601 timestamp")
    return errs


def validate_catalog_document(
    doc: Any,
    *,
    is_official: bool = True,
    forbid_volatile_telemetry: bool = False,
) -> list[str]:
    """Validate a complete Catalog v1 document against all frozen Stage 0 rules."""
    if not isinstance(doc, dict):
        return ["catalog root must be a JSON object"]

    errors: list[str] = []
    errors.extend(_check_extra_keys(doc, _TOP_LEVEL_KEYS, "catalog"))

    if doc.get("format") != CATALOG_FORMAT:
        errors.append(f"format: must be {CATALOG_FORMAT!r}, got {doc.get('format')!r}")
    if not is_strict_int(doc.get("schemaVersion")) or doc.get("schemaVersion") != CATALOG_SCHEMA_VERSION:
        errors.append(f"schemaVersion: must be {CATALOG_SCHEMA_VERSION}, got {doc.get('schemaVersion')!r}")

    catalog_id = doc.get("catalogId")
    if not isinstance(catalog_id, str) or not CATALOG_ID_RE.match(catalog_id):
        errors.append(f"catalogId: invalid identifier {catalog_id!r}")
    elif is_official and catalog_id != OFFICIAL_CATALOG_ID:
        errors.append(f"catalogId: official catalog must use {OFFICIAL_CATALOG_ID!r}, got {catalog_id!r}")
    elif not is_official and catalog_id == OFFICIAL_CATALOG_ID:
        errors.append(f"catalogId: {OFFICIAL_CATALOG_ID!r} is reserved and forbidden in community packs")

    errors.extend(validate_safe_text(doc.get("name"), "name", required=True, max_len=120))
    errors.extend(validate_safe_text(doc.get("description"), "description", required=False, max_len=512))
    errors.extend(validate_https_url(doc.get("homepage"), "homepage", allow_empty=False, allow_trailing_slash=True))

    seq = doc.get("catalogSeq")
    if not is_strict_int(seq) or seq < 0:
        errors.append(f"catalogSeq: must be a non-negative integer, got {seq!r}")

    gen_at = doc.get("generatedAt")
    if not isinstance(gen_at, str) or not ISO_UTC_RE.match(gen_at):
        errors.append(f"generatedAt: must be UTC ISO-8601 timestamp (YYYY-MM-DDTHH:MM:SSZ), got {gen_at!r}")

    # 1. mirrors[]
    mirrors = doc.get("mirrors")
    mirror_ids: set[str] = set()
    mirror_backups: list[tuple[str, str, str]] = []
    if not isinstance(mirrors, list):
        errors.append("mirrors: must be an array")
    else:
        if len(mirrors) > MAX_MIRRORS:
            errors.append(f"mirrors: exceeds max {MAX_MIRRORS} items ({len(mirrors)})")
        for idx, m in enumerate(mirrors):
            ctx = f"mirrors[{idx}]"
            if not isinstance(m, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(m, _MIRROR_KEYS, ctx))
            mid = m.get("id")
            if not isinstance(mid, str) or not ITEM_ID_RE.match(mid):
                errors.append(f"{ctx}.id: invalid mirror id {mid!r}")
                mid_str = ""
            else:
                mid_str = mid
                if mid in RESERVED_MIRROR_IDS:
                    errors.append(f"{ctx}.id: {mid!r} is reserved")
                if mid in mirror_ids:
                    errors.append(f"{ctx}.id: duplicate mirror id {mid!r}")
                mirror_ids.add(mid)

            errors.extend(validate_safe_text(m.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(m.get("description"), f"{ctx}.description", required=False, max_len=512))
            region = m.get("region")
            if not isinstance(region, str) or not REGION_RE.match(region):
                errors.append(f"{ctx}.region: invalid region {region!r}")

            base_url = m.get("baseUrl")
            alpine_url = m.get("alpine")
            nix_url = m.get("nix")
            if mid_str == "official":
                if base_url != "" or alpine_url != "" or nix_url != "":
                    errors.append(f"{ctx}: 'official' mirror must keep baseUrl/alpine/nix empty")
            else:
                errors.extend(
                    validate_https_url(
                        base_url, f"{ctx}.baseUrl", allow_empty=True, allow_trailing_slash=False, allow_query=False
                    )
                )
                errors.extend(
                    validate_https_url(
                        alpine_url, f"{ctx}.alpine", allow_empty=True, allow_trailing_slash=False, allow_query=False
                    )
                )
                errors.extend(
                    validate_https_url(
                        nix_url, f"{ctx}.nix", allow_empty=True, allow_trailing_slash=False, allow_query=False
                    )
                )
                if not any(isinstance(u, str) and u != "" for u in (base_url, alpine_url, nix_url)):
                    errors.append(f"{ctx}: non-official mirror must specify at least one HTTPS URL")

            backup_id = m.get("backupId")
            if not isinstance(backup_id, str):
                errors.append(f"{ctx}.backupId: must be a string")
            elif backup_id:
                mirror_backups.append((ctx, mid_str, backup_id))

            if not isinstance(m.get("healthy"), bool):
                errors.append(f"{ctx}.healthy: must be a boolean")
            prio = m.get("priority")
            if not is_strict_int(prio) or not (0 <= prio <= 1000):
                errors.append(f"{ctx}.priority: must be an integer in 0..1000, got {prio!r}")

            errors.extend(_validate_optional_telemetry(m, ctx))
            if forbid_volatile_telemetry:
                for vf in VOLATILE_PROBE_FIELDS:
                    if vf in m:
                        errors.append(f"{ctx}.{vf}: volatile telemetry forbidden in seed")

        for ctx, mid_str, backup_id in mirror_backups:
            if backup_id == mid_str:
                errors.append(f"{ctx}.backupId: mirror cannot reference itself ({backup_id!r})")
            elif backup_id not in mirror_ids:
                errors.append(f"{ctx}.backupId: references unknown mirror id {backup_id!r}")

    # 2. githubMirrors[]
    gh_mirrors = doc.get("githubMirrors")
    gh_mirror_ids: set[str] = set()
    if not isinstance(gh_mirrors, list):
        errors.append("githubMirrors: must be an array")
    else:
        if len(gh_mirrors) > MAX_GITHUB_MIRRORS:
            errors.append(f"githubMirrors: exceeds max {MAX_GITHUB_MIRRORS} items ({len(gh_mirrors)})")
        for idx, gm in enumerate(gh_mirrors):
            ctx = f"githubMirrors[{idx}]"
            if not isinstance(gm, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(gm, _GITHUB_MIRROR_KEYS, ctx))
            gid = gm.get("id")
            if not isinstance(gid, str) or not ITEM_ID_RE.match(gid):
                errors.append(f"{ctx}.id: invalid githubMirror id {gid!r}")
            else:
                if gid in gh_mirror_ids:
                    errors.append(f"{ctx}.id: duplicate githubMirror id {gid!r}")
                gh_mirror_ids.add(gid)
            errors.extend(validate_safe_text(gm.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(gm.get("description"), f"{ctx}.description", required=False, max_len=512))
            region = gm.get("region")
            if not isinstance(region, str) or not REGION_RE.match(region):
                errors.append(f"{ctx}.region: invalid region {region!r}")
            errors.extend(
                validate_https_url(
                    gm.get("prefix"),
                    f"{ctx}.prefix",
                    allow_empty=False,
                    allow_trailing_slash=False,
                    allow_query=False,
                    forbid_first_party_github=True,
                )
            )
            if not isinstance(gm.get("healthy"), bool):
                errors.append(f"{ctx}.healthy: must be a boolean")
            prio = gm.get("priority")
            if not is_strict_int(prio) or not (0 <= prio <= 1000):
                errors.append(f"{ctx}.priority: must be an integer in 0..1000, got {prio!r}")
            errors.extend(_validate_optional_telemetry(gm, ctx))
            if forbid_volatile_telemetry:
                for vf in VOLATILE_PROBE_FIELDS:
                    if vf in gm:
                        errors.append(f"{ctx}.{vf}: volatile telemetry forbidden in seed")

    # 3. extraCaches[]
    extra_caches = doc.get("extraCaches")
    extra_cache_ids: set[str] = set()
    if not isinstance(extra_caches, list):
        errors.append("extraCaches: must be an array")
    else:
        if len(extra_caches) > MAX_EXTRA_CACHES:
            errors.append(f"extraCaches: exceeds max {MAX_EXTRA_CACHES} items ({len(extra_caches)})")
        for idx, ec in enumerate(extra_caches):
            ctx = f"extraCaches[{idx}]"
            if not isinstance(ec, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(ec, _EXTRA_CACHE_KEYS, ctx))
            cid = ec.get("id")
            if not isinstance(cid, str) or not ITEM_ID_RE.match(cid):
                errors.append(f"{ctx}.id: invalid extraCache id {cid!r}")
            else:
                if cid in extra_cache_ids:
                    errors.append(f"{ctx}.id: duplicate extraCache id {cid!r}")
                extra_cache_ids.add(cid)
            errors.extend(validate_safe_text(ec.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(ec.get("description"), f"{ctx}.description", required=False, max_len=512))
            errors.extend(
                validate_https_url(
                    ec.get("url"), f"{ctx}.url", allow_empty=False, allow_trailing_slash=False, allow_query=False
                )
            )
            if not is_valid_public_key(ec.get("publicKey")):
                errors.append(f"{ctx}.publicKey: invalid Nix binary cache public key {ec.get('publicKey')!r}")
            prio = ec.get("priority")
            if not is_strict_int(prio) or not (0 <= prio <= 1000):
                errors.append(f"{ctx}.priority: must be an integer in 0..1000, got {prio!r}")
            if not isinstance(ec.get("enabledByDefault"), bool):
                errors.append(f"{ctx}.enabledByDefault: must be a boolean")

    # 4. packageSources[]
    pkg_sources = doc.get("packageSources")
    pkg_source_ids: set[str] = set()
    if not isinstance(pkg_sources, list):
        errors.append("packageSources: must be an array")
    else:
        if len(pkg_sources) > MAX_PACKAGE_SOURCES:
            errors.append(f"packageSources: exceeds max {MAX_PACKAGE_SOURCES} items ({len(pkg_sources)})")
        for idx, ps in enumerate(pkg_sources):
            ctx = f"packageSources[{idx}]"
            if not isinstance(ps, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(ps, _PACKAGE_SOURCE_KEYS, ctx))
            pid = ps.get("id")
            if not isinstance(pid, str) or not PACKAGE_SOURCE_ID_RE.match(pid):
                errors.append(f"{ctx}.id: invalid packageSource id {pid!r}")
            else:
                if pid in RESERVED_PACKAGE_SOURCE_IDS:
                    errors.append(f"{ctx}.id: reserved packageSource id {pid!r} is forbidden")
                if pid in pkg_source_ids:
                    errors.append(f"{ctx}.id: duplicate packageSource id {pid!r}")
                pkg_source_ids.add(pid)
            errors.extend(validate_safe_text(ps.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(ps.get("description"), f"{ctx}.description", required=False, max_len=512))
            if ps.get("type") != "flake":
                errors.append(f"{ctx}.type: must be 'flake', got {ps.get('type')!r}")
            errors.extend(validate_flake_url(ps.get("flakeUrl"), f"{ctx}.flakeUrl"))
            errors.extend(
                validate_https_url(ps.get("indexUrl"), f"{ctx}.indexUrl", allow_empty=False, allow_trailing_slash=True)
            )
            strip_prefix = ps.get("attrStripPrefix")
            if not isinstance(strip_prefix, str) or len(strip_prefix) > 128 or any(
                ord(c) <= 0x20 or ord(c) >= 0x7F for c in strip_prefix
            ):
                errors.append(f"{ctx}.attrStripPrefix: must be a safe string without whitespace/control chars")
            cache_id = ps.get("cacheId")
            if not isinstance(cache_id, str):
                errors.append(f"{ctx}.cacheId: must be a string")
            elif cache_id and cache_id not in extra_cache_ids:
                errors.append(f"{ctx}.cacheId: references unknown extraCache id {cache_id!r}")

    # 5. templateSources[]
    tpl_sources = doc.get("templateSources")
    tpl_source_ids: set[str] = set()
    if not isinstance(tpl_sources, list):
        errors.append("templateSources: must be an array")
    else:
        if len(tpl_sources) > MAX_TEMPLATE_SOURCES:
            errors.append(f"templateSources: exceeds max {MAX_TEMPLATE_SOURCES} items ({len(tpl_sources)})")
        for idx, ts in enumerate(tpl_sources):
            ctx = f"templateSources[{idx}]"
            if not isinstance(ts, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(ts, _TEMPLATE_SOURCE_KEYS, ctx))
            tid = ts.get("id")
            if not isinstance(tid, str) or not ITEM_ID_RE.match(tid):
                errors.append(f"{ctx}.id: invalid templateSource id {tid!r}")
                tid_str = ""
            else:
                tid_str = tid
                if tid in RESERVED_MINIMAL_TEMPLATE_IDS:
                    errors.append(f"{ctx}.id: reserved templateSource id {tid!r} is forbidden")
                if tid in tpl_source_ids:
                    errors.append(f"{ctx}.id: duplicate templateSource id {tid!r}")
                tpl_source_ids.add(tid)
            errors.extend(validate_safe_text(ts.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(ts.get("description"), f"{ctx}.description", required=False, max_len=512))
            url = ts.get("url")
            errors.extend(validate_https_url(url, f"{ctx}.url", allow_empty=False, allow_trailing_slash=True))

            if tid_str == OFFICIAL_TEMPLATE_SOURCE_ID:
                if not is_official:
                    errors.append(f"{ctx}.id: 'official' is strictly rejected in community packs")
                elif not isinstance(url, str) or not OFFICIAL_TEMPLATE_URL_RE.match(url):
                    errors.append(
                        f"{ctx}.url: 'official' templateSource must point to canonical Era-Nova/oronix-packages templates URL"
                    )

    # 6. profiles[]
    profiles = doc.get("profiles")
    profile_ids: set[str] = set()
    if not isinstance(profiles, list) or not profiles:
        errors.append("profiles: must be a non-empty array")
    else:
        if len(profiles) > MAX_PROFILES:
            errors.append(f"profiles: exceeds max {MAX_PROFILES} items ({len(profiles)})")
        for idx, prof in enumerate(profiles):
            ctx = f"profiles[{idx}]"
            if not isinstance(prof, dict):
                errors.append(f"{ctx}: must be an object")
                continue
            errors.extend(_check_extra_keys(prof, _PROFILE_KEYS, ctx))
            pid = prof.get("id")
            if not isinstance(pid, str) or not ITEM_ID_RE.match(pid):
                errors.append(f"{ctx}.id: invalid profile id {pid!r}")
            else:
                if pid in profile_ids:
                    errors.append(f"{ctx}.id: duplicate profile id {pid!r}")
                profile_ids.add(pid)
            errors.extend(validate_safe_text(prof.get("name"), f"{ctx}.name", required=True, max_len=120))
            errors.extend(validate_safe_text(prof.get("description"), f"{ctx}.description", required=False, max_len=512))
            region = prof.get("region")
            if not isinstance(region, str) or not REGION_RE.match(region):
                errors.append(f"{ctx}.region: invalid region {region!r}")
            def_mirror = prof.get("defaultMirrorId")
            if not isinstance(def_mirror, str) or def_mirror not in mirror_ids:
                errors.append(f"{ctx}.defaultMirrorId: references unknown mirror id {def_mirror!r}")
            mode = prof.get("githubMirrorMode")
            if mode not in VALID_GITHUB_MIRROR_MODES:
                errors.append(f"{ctx}.githubMirrorMode: invalid mode {mode!r}")
            errors.extend(
                _validate_id_list(
                    prof.get("githubMirrorIds"), gh_mirror_ids, MAX_GITHUB_MIRRORS, f"{ctx}.githubMirrorIds"
                )
            )
            errors.extend(
                _validate_id_list(
                    prof.get("extraCacheIds"), extra_cache_ids, MAX_EXTRA_CACHES, f"{ctx}.extraCacheIds"
                )
            )
            errors.extend(
                _validate_id_list(
                    prof.get("packageSourceIds"), pkg_source_ids, MAX_PACKAGE_SOURCES, f"{ctx}.packageSourceIds"
                )
            )
            errors.extend(
                _validate_id_list(
                    prof.get("templateSourceIds"), tpl_source_ids, MAX_TEMPLATE_SOURCES, f"{ctx}.templateSourceIds"
                )
            )

    # 7. defaultProfileByLang
    lang_map = doc.get("defaultProfileByLang")
    if not isinstance(lang_map, dict) or not lang_map:
        errors.append("defaultProfileByLang: must be a non-empty object")
    else:
        if "*" not in lang_map:
            errors.append("defaultProfileByLang: must include wildcard '*' fallback")
        for lang_key, prof_id in lang_map.items():
            if not isinstance(lang_key, str) or not LANG_KEY_RE.match(lang_key):
                errors.append(f"defaultProfileByLang: invalid language key {lang_key!r}")
            if not isinstance(prof_id, str) or prof_id not in profile_ids:
                errors.append(
                    f"defaultProfileByLang[{lang_key!r}]: references unknown profile id {prof_id!r}"
                )

    # 8. Encoded byte size cap
    encoded_bytes = len(dump_json(doc).encode("utf-8"))
    if encoded_bytes > MAX_CATALOG_BYTES:
        errors.append(f"catalog serialized size {encoded_bytes} exceeds MAX_CATALOG_BYTES ({MAX_CATALOG_BYTES})")

    return errors


def _validate_state_doc(state_doc: Any) -> list[str]:
    if not isinstance(state_doc, dict):
        return ["state/catalog.json: root must be an object"]
    errs: list[str] = []
    if not is_strict_int(state_doc.get("schemaVersion")) or state_doc.get("schemaVersion") != CATALOG_SCHEMA_VERSION:
        errs.append("state/catalog.json: schemaVersion must be 1")
    seq = state_doc.get("catalogSeq")
    if not is_strict_int(seq) or seq < 0:
        errs.append(f"state/catalog.json: catalogSeq must be a non-negative integer, got {seq!r}")
    ts = state_doc.get("lastUpdatedAt")
    if not isinstance(ts, str) or not ISO_UTC_RE.match(ts):
        errs.append(f"state/catalog.json: lastUpdatedAt must be UTC ISO-8601 timestamp, got {ts!r}")

    for section in ("mirrors", "githubMirrors"):
        bucket = state_doc.get(section)
        if not isinstance(bucket, dict):
            errs.append(f"state/catalog.json.{section}: must be an object")
            continue
        for eid, entry in bucket.items():
            ctx = f"state/catalog.json.{section}[{eid!r}]"
            if not isinstance(entry, dict):
                errs.append(f"{ctx}: must be an object")
                continue
            if not isinstance(entry.get("healthy"), bool):
                errs.append(f"{ctx}.healthy: must be a boolean")
            cf = entry.get("consecutiveFailures")
            if not is_strict_int(cf) or cf < 0:
                errs.append(f"{ctx}.consecutiveFailures: must be a non-negative integer")
            checked = entry.get("lastCheckedAt")
            if checked is not None and (not isinstance(checked, str) or not ISO_UTC_RE.match(checked)):
                errs.append(f"{ctx}.lastCheckedAt: must be null or UTC ISO-8601 timestamp")
            lat = entry.get("lastLatencyMs")
            if lat is not None and (not is_strict_int(lat) or lat < 0):
                errs.append(f"{ctx}.lastLatencyMs: must be null or a non-negative integer")
            last_err = entry.get("lastError")
            if not isinstance(last_err, str):
                errs.append(f"{ctx}.lastError: must be a string")
    return errs


def build_catalog_documents(
    inputs: dict[str, Any],
    *,
    generated_at: str | None = None,
    include_probe_telemetry: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build (index_doc, seed_doc) deterministically from rules/ and state/catalog.json."""
    profiles_doc = inputs["profiles_doc"]
    mirrors_doc = inputs["mirrors_doc"]
    gh_mirrors_doc = inputs["github_mirrors_doc"]
    extra_caches_doc = inputs["extra_caches_doc"]
    pkg_sources_doc = inputs["package_sources_doc"]
    tpl_sources_doc = inputs["template_sources_doc"]
    state_doc = inputs["state_doc"]

    mirror_health = state_doc.get("mirrors") if isinstance(state_doc.get("mirrors"), dict) else {}
    gh_health = state_doc.get("githubMirrors") if isinstance(state_doc.get("githubMirrors"), dict) else {}

    out_mirrors: list[dict[str, Any]] = []
    seed_mirrors: list[dict[str, Any]] = []
    for raw in mirrors_doc.get("mirrors") or []:
        if not isinstance(raw, dict):
            out_mirrors.append(raw)
            seed_mirrors.append(raw)
            continue
        mid = raw.get("id")
        st = mirror_health.get(mid) if isinstance(mid, str) else None
        if mid == "official":
            healthy = True
        elif isinstance(st, dict) and isinstance(st.get("healthy"), bool):
            healthy = st["healthy"]
        else:
            healthy = bool(raw.get("healthy", True))

        entry: dict[str, Any] = {
            "id": raw.get("id"),
            "name": raw.get("name"),
            "description": raw.get("description"),
            "region": raw.get("region"),
            "baseUrl": raw.get("baseUrl"),
            "alpine": raw.get("alpine"),
            "nix": raw.get("nix"),
            "backupId": raw.get("backupId"),
            "healthy": healthy,
            "priority": raw.get("priority"),
        }
        seed_mirrors.append(dict(entry))
        if include_probe_telemetry and isinstance(st, dict) and mid != "official":
            if is_strict_int(st.get("lastLatencyMs")) and st["lastLatencyMs"] >= 0:
                entry["probeLatencyMs"] = st["lastLatencyMs"]
            if isinstance(st.get("lastCheckedAt"), str) and st["lastCheckedAt"]:
                entry["lastProbedAt"] = st["lastCheckedAt"]
        out_mirrors.append(entry)

    out_gh: list[dict[str, Any]] = []
    seed_gh: list[dict[str, Any]] = []
    for raw in gh_mirrors_doc.get("githubMirrors") or []:
        if not isinstance(raw, dict):
            out_gh.append(raw)
            seed_gh.append(raw)
            continue
        gid = raw.get("id")
        st = gh_health.get(gid) if isinstance(gid, str) else None
        if isinstance(st, dict) and isinstance(st.get("healthy"), bool):
            healthy = st["healthy"]
        else:
            healthy = bool(raw.get("healthy", True))

        entry = {
            "id": raw.get("id"),
            "name": raw.get("name"),
            "description": raw.get("description"),
            "region": raw.get("region"),
            "prefix": raw.get("prefix"),
            "healthy": healthy,
            "priority": raw.get("priority"),
        }
        seed_gh.append(dict(entry))
        if include_probe_telemetry and isinstance(st, dict):
            if is_strict_int(st.get("lastLatencyMs")) and st["lastLatencyMs"] >= 0:
                entry["probeLatencyMs"] = st["lastLatencyMs"]
            if isinstance(st.get("lastCheckedAt"), str) and st["lastCheckedAt"]:
                entry["lastProbedAt"] = st["lastCheckedAt"]
        out_gh.append(entry)

    ts = generated_at if generated_at is not None else state_doc.get("lastUpdatedAt")
    base_envelope: dict[str, Any] = {
        "format": CATALOG_FORMAT,
        "schemaVersion": CATALOG_SCHEMA_VERSION,
        "catalogId": profiles_doc.get("catalogId"),
        "name": profiles_doc.get("name"),
        "description": profiles_doc.get("description"),
        "homepage": profiles_doc.get("homepage"),
        "catalogSeq": state_doc.get("catalogSeq"),
        "generatedAt": ts,
        "defaultProfileByLang": profiles_doc.get("defaultProfileByLang"),
        "profiles": profiles_doc.get("profiles"),
    }

    index_doc: dict[str, Any] = {
        **base_envelope,
        "mirrors": out_mirrors,
        "githubMirrors": out_gh,
        "extraCaches": extra_caches_doc.get("extraCaches"),
        "packageSources": pkg_sources_doc.get("packageSources"),
        "templateSources": tpl_sources_doc.get("templateSources"),
    }

    seed_doc: dict[str, Any] = {
        **base_envelope,
        "mirrors": seed_mirrors,
        "githubMirrors": seed_gh,
        "extraCaches": extra_caches_doc.get("extraCaches"),
        "packageSources": pkg_sources_doc.get("packageSources"),
        "templateSources": tpl_sources_doc.get("templateSources"),
    }

    return index_doc, seed_doc


def validate_all(inputs: dict[str, Any], *, is_official: bool = True) -> list[str]:
    errors: list[str] = []
    for key, path_label in (
        ("profiles_doc", "rules/profiles.json"),
        ("mirrors_doc", "rules/mirrors.json"),
        ("github_mirrors_doc", "rules/github_mirrors.json"),
        ("extra_caches_doc", "rules/extra_caches.json"),
        ("package_sources_doc", "rules/package_sources.json"),
        ("template_sources_doc", "rules/template_sources.json"),
    ):
        doc = inputs.get(key)
        if not isinstance(doc, dict):
            errors.append(f"{path_label}: root must be an object")
        elif not is_strict_int(doc.get("schemaVersion")) or doc.get("schemaVersion") != CATALOG_SCHEMA_VERSION:
            errors.append(f"{path_label}: schemaVersion must be {CATALOG_SCHEMA_VERSION}")

    errors.extend(_validate_state_doc(inputs.get("state_doc")))
    if errors:
        return errors

    index_doc, seed_doc = build_catalog_documents(inputs)
    errors.extend(validate_catalog_document(index_doc, is_official=is_official))
    if not errors:
        errors.extend(
            validate_catalog_document(seed_doc, is_official=is_official, forbid_volatile_telemetry=True)
        )
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Validate Oronix Mirrors rules/state and build catalog/v1.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument("--validate-only", action="store_true", help="Validate inputs without writing outputs")
    parser.add_argument(
        "--seed-only",
        action="store_true",
        help="Write only catalog/v1/mirrors-seed.json (leaves signed index.json untouched)",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Fail if committed catalog/v1/index.json or mirrors-seed.json drift",
    )
    parser.add_argument(
        "--check-seed",
        action="store_true",
        help="Fail only if committed catalog/v1/mirrors-seed.json drifts",
    )
    parser.add_argument("--now", action="store_true", help="Stamp generatedAt with current UTC time")
    args = parser.parse_args(argv)

    inputs = load_repo_inputs(args.root)
    errors = validate_all(inputs)
    if errors:
        for err in errors:
            print(f"ERROR: {err}", file=sys.stderr)
        return 1

    if args.validate_only:
        print(
            f"OK: validated {len(inputs['profiles_doc']['profiles'])} profiles, "
            f"{len(inputs['mirrors_doc']['mirrors'])} mirrors, "
            f"{len(inputs['github_mirrors_doc']['githubMirrors'])} githubMirrors, "
            f"{len(inputs['extra_caches_doc']['extraCaches'])} extraCaches, "
            f"{len(inputs['package_sources_doc']['packageSources'])} packageSources, "
            f"{len(inputs['template_sources_doc']['templateSources'])} templateSources "
            f"(seq={inputs['state_doc']['catalogSeq']})."
        )
        return 0

    index_doc, seed_doc = build_catalog_documents(
        inputs,
        generated_at=utc_now_iso() if args.now else None,
    )
    index_path = args.root / "catalog/v1/index.json"
    seed_path = args.root / "catalog/v1/mirrors-seed.json"

    if args.check or args.check_seed:
        targets = [(seed_path, seed_doc)] if args.check_seed else [(index_path, index_doc), (seed_path, seed_doc)]
        drift: list[str] = []
        for path, doc in targets:
            expected = dump_json(doc)
            if not path.is_file() or path.read_text(encoding="utf-8") != expected:
                drift.append(str(path.relative_to(args.root)))
        if drift:
            hint = "python3 scripts/build_catalog.py --seed-only" if args.check_seed else "python3 scripts/build_catalog.py"
            print(f"ERROR: catalog/v1 drift detected in {drift}. Run `{hint}`.", file=sys.stderr)
            return 1
        print(
            "OK: catalog/v1/mirrors-seed.json is up to date."
            if args.check_seed
            else "OK: catalog/v1/index.json and catalog/v1/mirrors-seed.json are up to date."
        )
        return 0

    if args.seed_only:
        write_json(seed_path, seed_doc)
        print(f"Wrote {seed_path} ({seed_path.stat().st_size} bytes)")
        return 0

    write_json(index_path, index_doc)
    write_json(seed_path, seed_doc)
    print(
        f"Wrote {index_path} ({index_path.stat().st_size} bytes) "
        f"and {seed_path} ({seed_path.stat().st_size} bytes)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
