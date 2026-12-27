#!/usr/bin/env python3
"""Daily health prober for Oronix Mirrors (`mirrors` and `githubMirrors`).

Features:
  - HTTPS-only requests with anti-SSRF validation on initial URLs and every redirect hop
  - Strict connect/read timeouts and capped response reads (16 KiB)
  - Upstream sanity check & all-down circuit breaker (inconclusive runs preserve health state)
  - Consecutive-failure hysteresis (default threshold=2 before flipping healthy -> false)
  - Keeps human-edited rules/*.json untouched; updates only state/catalog.json
  - Injectable HTTP transport for deterministic offline unit testing
  - `--dry-run` mode

Zero third-party dependencies — Python 3.10+ standard library only.
"""

from __future__ import annotations

import argparse
import dataclasses
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urljoin

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scripts.common import (
    REPO_ROOT,
    is_strict_int,
    load_json,
    utc_now_iso,
    validate_https_url,
    write_json,
)

DEFAULT_FAILURE_THRESHOLD = 2
DEFAULT_TIMEOUT_SEC = 10.0
MIN_TIMEOUT_SEC = 1.0
MAX_TIMEOUT_SEC = 30.0
MAX_REDIRECTS = 5
MAX_PROBE_BODY_BYTES = 16 * 1024
MAX_ERROR_LEN = 200
PROBE_USER_AGENT = "Oronix-Mirrors-Probe/1.0"
DEFAULT_GITHUB_PROBE_TARGET = "https://raw.githubusercontent.com/Era-Nova/oronix-mirrors/main/LICENSE"
DEFAULT_UPSTREAM_SANITY_URL = "https://raw.githubusercontent.com/Era-Nova/oronix/master/README.md"
EXIT_INCONCLUSIVE = 75  # EX_TEMPFAIL: runner/upstream network inconclusive; health state preserved


@dataclasses.dataclass(frozen=True)
class ProbeResponse:
    status: int
    body: bytes = b""
    latency_ms: int | None = None
    error: str = ""


@dataclasses.dataclass(frozen=True)
class ProbeOutcome:
    section: str
    endpoint_id: str
    probe_url: str
    ok: bool
    healthy_before: bool
    healthy_after: bool
    consecutive_failures: int
    latency_ms: int | None
    error: str


@dataclasses.dataclass(frozen=True)
class ProbeSummary:
    outcomes: list[ProbeOutcome]
    health_changed: bool
    state_changed: bool
    inconclusive: bool = False
    inconclusive_reason: str = ""


TransportFn = Callable[[str, float], ProbeResponse]


class _SafeHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Redirect handler that enforces HTTPS-only, max hops, and anti-SSRF checks on every hop."""

    def __init__(self, max_redirects: int = MAX_REDIRECTS) -> None:
        super().__init__()
        self._max_redirects = max_redirects

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        hops = int(getattr(req, "_oronix_hops", 0)) + 1
        if hops > self._max_redirects:
            raise urllib.error.HTTPError(
                newurl, code, f"Too many redirects (>{self._max_redirects})", headers, fp
            )
        resolved = urljoin(req.full_url, newurl)
        errs = validate_https_url(resolved, "redirect", allow_empty=False, allow_trailing_slash=True)
        if errs:
            raise urllib.error.URLError(f"Rejected unsafe redirect: {errs[0]}")
        new_req = super().redirect_request(req, fp, code, msg, headers, resolved)
        if new_req is not None:
            setattr(new_req, "_oronix_hops", hops)
        return new_req


def _sanitize_error(msg: str) -> str:
    clean = "".join(ch if 0x20 <= ord(ch) < 0x7F else " " for ch in msg).strip()
    clean = " ".join(clean.split())
    return clean[:MAX_ERROR_LEN]


def default_http_transport(url: str, timeout: float) -> ProbeResponse:
    """Perform a single bounded HTTPS GET with strict SSRF redirect validation."""
    errs = validate_https_url(url, "probe", allow_empty=False, allow_trailing_slash=True)
    if errs:
        return ProbeResponse(status=0, error=_sanitize_error(errs[0]))

    opener = urllib.request.build_opener(_SafeHttpsRedirectHandler(MAX_REDIRECTS))
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": PROBE_USER_AGENT,
            "Accept": "*/*",
            "Accept-Encoding": "identity",
        },
        method="GET",
    )
    start = time.monotonic()
    try:
        with opener.open(req, timeout=timeout) as resp:
            body = resp.read(MAX_PROBE_BODY_BYTES)
            elapsed_ms = int(round((time.monotonic() - start) * 1000))
            return ProbeResponse(status=int(resp.status), body=body, latency_ms=max(0, elapsed_ms))
    except urllib.error.HTTPError as exc:
        elapsed_ms = int(round((time.monotonic() - start) * 1000))
        return ProbeResponse(
            status=int(exc.code),
            latency_ms=max(0, elapsed_ms),
            error=_sanitize_error(f"HTTP {exc.code}: {exc.reason}"),
        )
    except Exception as exc:  # noqa: BLE001 - network/SSL/timeout errors are probe failures
        return ProbeResponse(status=0, latency_ms=None, error=_sanitize_error(str(exc)))


def mirror_probe_spec(mirror: dict[str, Any]) -> tuple[str, str] | None:
    """Return (probe_url, expected_substring) for a mirror, or None if not probeable (e.g. official)."""
    mid = str(mirror.get("id") or "")
    if mid == "official":
        return None
    nix_url = str(mirror.get("nix") or "").strip().rstrip("/")
    base_url = str(mirror.get("baseUrl") or "").strip().rstrip("/")
    alpine_url = str(mirror.get("alpine") or "").strip().rstrip("/")
    if nix_url:
        return (f"{nix_url}/nix-cache-info", "StoreDir:")
    if base_url:
        return (f"{base_url}/nix-channels/store/nix-cache-info", "StoreDir:")
    if alpine_url:
        return (f"{alpine_url}/latest-stable/releases/", "")
    return None


def github_mirror_probe_spec(
    gh_mirror: dict[str, Any],
    *,
    github_probe_target: str = DEFAULT_GITHUB_PROBE_TARGET,
) -> tuple[str, str]:
    prefix = str(gh_mirror.get("prefix") or "").strip().rstrip("/")
    return (f"{prefix}/{github_probe_target}", "MIT License")


def evaluate_probe_response(resp: ProbeResponse, expected_substring: str) -> tuple[bool, str]:
    if resp.error:
        return False, _sanitize_error(resp.error)
    if resp.status != 200:
        return False, _sanitize_error(f"HTTP {resp.status}")
    if expected_substring:
        text = resp.body.decode("utf-8", errors="replace")
        if expected_substring not in text:
            return False, _sanitize_error(f"Unexpected body (missing {expected_substring!r})")
    return True, ""


def apply_probe_hysteresis(
    prev_entry: dict[str, Any] | None,
    *,
    ok: bool,
    latency_ms: int | None,
    error: str,
    checked_at: str,
    failure_threshold: int,
) -> dict[str, Any]:
    prev_healthy = bool(prev_entry.get("healthy", True)) if isinstance(prev_entry, dict) else True
    prev_failures = (
        int(prev_entry["consecutiveFailures"])
        if isinstance(prev_entry, dict) and is_strict_int(prev_entry.get("consecutiveFailures"))
        else 0
    )
    if ok:
        return {
            "healthy": True,
            "consecutiveFailures": 0,
            "lastCheckedAt": checked_at,
            "lastLatencyMs": latency_ms,
            "lastError": "",
        }
    failures = prev_failures + 1
    healthy_after = prev_healthy and (failures < failure_threshold)
    return {
        "healthy": healthy_after,
        "consecutiveFailures": failures,
        "lastCheckedAt": checked_at,
        "lastLatencyMs": latency_ms,
        "lastError": _sanitize_error(error or "probe failed"),
    }


def probe_upstream_sanity(
    url: str,
    *,
    transport: TransportFn,
    timeout: float,
) -> tuple[bool, str]:
    """Verify basic runner/upstream GitHub HTTPS reachability before trusting probe failures."""
    url_errs = validate_https_url(url, "upstream_sanity", allow_empty=False, allow_trailing_slash=True)
    if url_errs:
        return False, _sanitize_error(url_errs[0])
    resp = transport(url, timeout)
    ok, err_msg = evaluate_probe_response(resp, "")
    if not ok:
        return False, err_msg
    if not resp.body.strip():
        return False, "Empty response body"
    return True, ""


def probe_all(
    root: Path,
    *,
    transport: TransportFn | None = None,
    failure_threshold: int = DEFAULT_FAILURE_THRESHOLD,
    timeout: float = DEFAULT_TIMEOUT_SEC,
    github_probe_target: str = DEFAULT_GITHUB_PROBE_TARGET,
    upstream_sanity_url: str = DEFAULT_UPSTREAM_SANITY_URL,
    now_iso: str | None = None,
    dry_run: bool = False,
) -> ProbeSummary:
    if failure_threshold < 1:
        raise ValueError("failure_threshold must be >= 1")
    eff_timeout = max(MIN_TIMEOUT_SEC, min(MAX_TIMEOUT_SEC, float(timeout)))
    checked_at = now_iso or utc_now_iso()
    http_get = transport or default_http_transport

    sanity_ok, sanity_err = probe_upstream_sanity(
        upstream_sanity_url,
        transport=http_get,
        timeout=eff_timeout,
    )
    if not sanity_ok:
        return ProbeSummary(
            outcomes=[],
            health_changed=False,
            state_changed=False,
            inconclusive=True,
            inconclusive_reason=f"upstream sanity probe failed ({upstream_sanity_url}): {sanity_err}",
        )

    mirrors_doc = load_json(root / "rules/mirrors.json")
    gh_mirrors_doc = load_json(root / "rules/github_mirrors.json")
    state_path = root / "state/catalog.json"
    state_doc = load_json(state_path)

    prev_mirrors_state = state_doc.get("mirrors") if isinstance(state_doc.get("mirrors"), dict) else {}
    prev_gh_state = state_doc.get("githubMirrors") if isinstance(state_doc.get("githubMirrors"), dict) else {}

    # Phase 1: collect raw probe results without mutating state
    raw_mirrors: list[tuple[str, str, bool, int | None, str]] = []
    for m in mirrors_doc.get("mirrors") or []:
        if not isinstance(m, dict):
            continue
        spec = mirror_probe_spec(m)
        if spec is None:
            continue
        mid = str(m["id"])
        url, expected_sub = spec
        url_errs = validate_https_url(
            url, f"mirrors.{mid}", allow_empty=False, allow_trailing_slash=True, allow_query=False
        )
        if url_errs:
            resp = ProbeResponse(status=0, latency_ms=None, error=url_errs[0])
        else:
            resp = http_get(url, eff_timeout)
        ok, err_msg = evaluate_probe_response(resp, expected_sub)
        raw_mirrors.append((mid, url, ok, resp.latency_ms, err_msg))

    raw_gh: list[tuple[str, str, bool, int | None, str]] = []
    for gm in gh_mirrors_doc.get("githubMirrors") or []:
        if not isinstance(gm, dict):
            continue
        gid = str(gm["id"])
        url, expected_sub = github_mirror_probe_spec(gm, github_probe_target=github_probe_target)
        url_errs = validate_https_url(
            str(gm.get("prefix") or ""),
            f"githubMirrors.{gid}",
            allow_empty=False,
            allow_trailing_slash=False,
            allow_query=False,
            forbid_first_party_github=True,
        )
        if url_errs:
            resp = ProbeResponse(status=0, latency_ms=None, error=url_errs[0])
        else:
            resp = http_get(url, eff_timeout)
        ok, err_msg = evaluate_probe_response(resp, expected_sub)
        raw_gh.append((gid, url, ok, resp.latency_ms, err_msg))

    # Phase 2: all-down circuit breaker — preserve existing health state intact
    all_mirrors_down = bool(raw_mirrors) and all(not ok for _, _, ok, _, _ in raw_mirrors)
    all_gh_down = bool(raw_gh) and all(not ok for _, _, ok, _, _ in raw_gh)
    if all_mirrors_down or all_gh_down:
        reasons: list[str] = []
        if all_mirrors_down:
            reasons.append(f"100% of non-official mirrors failed ({len(raw_mirrors)}/{len(raw_mirrors)})")
        if all_gh_down:
            reasons.append(f"100% of githubMirrors failed ({len(raw_gh)}/{len(raw_gh)})")
        outcomes: list[ProbeOutcome] = []
        for section, raw_list, prev_bucket in (
            ("mirrors", raw_mirrors, prev_mirrors_state),
            ("githubMirrors", raw_gh, prev_gh_state),
        ):
            for eid, url, ok, latency_ms, err_msg in raw_list:
                prev = prev_bucket.get(eid)
                prev_healthy = bool(prev.get("healthy", True)) if isinstance(prev, dict) else True
                prev_failures = (
                    int(prev["consecutiveFailures"])
                    if isinstance(prev, dict) and is_strict_int(prev.get("consecutiveFailures"))
                    else 0
                )
                outcomes.append(
                    ProbeOutcome(
                        section=section,
                        endpoint_id=eid,
                        probe_url=url,
                        ok=ok,
                        healthy_before=prev_healthy,
                        healthy_after=prev_healthy,
                        consecutive_failures=prev_failures,
                        latency_ms=latency_ms,
                        error=err_msg,
                    )
                )
        return ProbeSummary(
            outcomes=outcomes,
            health_changed=False,
            state_changed=False,
            inconclusive=True,
            inconclusive_reason="; ".join(reasons),
        )

    # Phase 3: apply hysteresis and persist updated state
    new_mirrors_state: dict[str, dict[str, Any]] = {}
    new_gh_state: dict[str, dict[str, Any]] = {}
    outcomes = []
    health_changed = False

    for section, raw_list, prev_bucket, target_bucket in (
        ("mirrors", raw_mirrors, prev_mirrors_state, new_mirrors_state),
        ("githubMirrors", raw_gh, prev_gh_state, new_gh_state),
    ):
        for eid, url, ok, latency_ms, err_msg in raw_list:
            prev = prev_bucket.get(eid)
            prev_healthy = bool(prev.get("healthy", True)) if isinstance(prev, dict) else True
            updated = apply_probe_hysteresis(
                prev,
                ok=ok,
                latency_ms=latency_ms,
                error=err_msg,
                checked_at=checked_at,
                failure_threshold=failure_threshold,
            )
            target_bucket[eid] = updated
            if updated["healthy"] != prev_healthy:
                health_changed = True
            outcomes.append(
                ProbeOutcome(
                    section=section,
                    endpoint_id=eid,
                    probe_url=url,
                    ok=ok,
                    healthy_before=prev_healthy,
                    healthy_after=updated["healthy"],
                    consecutive_failures=updated["consecutiveFailures"],
                    latency_ms=updated["lastLatencyMs"],
                    error=updated["lastError"],
                )
            )

    next_state = {
        "schemaVersion": state_doc.get("schemaVersion", 1),
        "catalogSeq": state_doc.get("catalogSeq", 1),
        "lastUpdatedAt": state_doc.get("lastUpdatedAt"),
        "mirrors": new_mirrors_state,
        "githubMirrors": new_gh_state,
    }
    state_changed = next_state != state_doc

    if not dry_run and state_changed:
        write_json(state_path, next_state)

    return ProbeSummary(
        outcomes=outcomes,
        health_changed=health_changed,
        state_changed=state_changed,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Probe Oronix mirror & GitHub proxy health.")
    parser.add_argument("--root", type=Path, default=REPO_ROOT)
    parser.add_argument(
        "--failure-threshold",
        type=int,
        default=DEFAULT_FAILURE_THRESHOLD,
        help="Consecutive failures required before marking an endpoint unhealthy (default: 2)",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_SEC,
        help="Per-endpoint HTTPS timeout in seconds (1..30, default: 10)",
    )
    parser.add_argument(
        "--github-probe-target",
        default=DEFAULT_GITHUB_PROBE_TARGET,
        help="Target GitHub raw HTTPS URL fetched through each githubMirror prefix",
    )
    parser.add_argument(
        "--upstream-sanity-url",
        default=DEFAULT_UPSTREAM_SANITY_URL,
        help="Upstream HTTPS sanity probe URL checked before trusting endpoint results",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Run probes and print summary without modifying state/catalog.json",
    )
    args = parser.parse_args(argv)

    summary = probe_all(
        args.root,
        failure_threshold=args.failure_threshold,
        timeout=args.timeout,
        github_probe_target=args.github_probe_target,
        upstream_sanity_url=args.upstream_sanity_url,
        dry_run=args.dry_run,
    )

    for o in summary.outcomes:
        status_str = "OK" if o.ok else "FAIL"
        lat_str = f"{o.latency_ms}ms" if o.latency_ms is not None else "-"
        transition = (
            f" [{o.healthy_before}->{o.healthy_after}]"
            if o.healthy_before != o.healthy_after
            else f" [healthy={o.healthy_after}]"
        )
        err_suffix = f" ({o.error})" if o.error else ""
        print(
            f"[{o.section}] {o.endpoint_id}: {status_str} latency={lat_str} "
            f"failures={o.consecutive_failures}{transition}{err_suffix}"
        )

    if summary.inconclusive:
        print(
            f"WARNING: Probe run inconclusive ({summary.inconclusive_reason}); "
            "preserving existing health state in state/catalog.json.",
            file=sys.stderr,
        )
        return EXIT_INCONCLUSIVE

    mode = "DRY-RUN" if args.dry_run else "UPDATED"
    print(
        f"Probe complete ({mode}): {len(summary.outcomes)} endpoints, "
        f"health_changed={summary.health_changed}, state_changed={summary.state_changed}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
