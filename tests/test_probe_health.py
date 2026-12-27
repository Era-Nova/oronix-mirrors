#!/usr/bin/env python3
"""Offline unit tests for scripts/probe_health.py (hysteresis, recovery, dry-run, redirect safety)."""

from __future__ import annotations

import contextlib
import io
import shutil
import tempfile
import unittest
import unittest.mock
import urllib.error
import urllib.request
from pathlib import Path

from scripts.build_catalog import build_catalog_documents, load_repo_inputs
from scripts.common import REPO_ROOT, dump_json, load_json, write_json
from scripts.probe_health import (
    DEFAULT_UPSTREAM_SANITY_URL,
    EXIT_INCONCLUSIVE,
    ProbeResponse,
    _SafeHttpsRedirectHandler,
    main as probe_main,
    probe_all,
)


def _setup_temp_repo(tmp: str) -> Path:
    root = Path(tmp) / "repo"
    shutil.copytree(REPO_ROOT / "rules", root / "rules")
    shutil.copytree(REPO_ROOT / "state", root / "state")
    return root


class ProbeHealthTests(unittest.TestCase):
    def test_all_healthy_updates_state_without_changing_catalog_index(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-ok-") as tmp:
            root = _setup_temp_repo(tmp)
            before_idx, _ = build_catalog_documents(load_repo_inputs(root))
            probed_urls: list[str] = []

            def transport(url: str, timeout: float) -> ProbeResponse:
                probed_urls.append(url)
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=200, body=b"StoreDir: /nix/store\nPriority: 40\n", latency_ms=25)
                return ProbeResponse(status=200, body=b"MIT License\nCopyright (c) 2026 Era-Nova\n", latency_ms=40)

            summary = probe_all(root, transport=transport, now_iso="2026-12-28T04:00:00Z")
            self.assertEqual(len(summary.outcomes), 7)  # 5 CN mirrors + 2 githubMirrors; official skipped
            self.assertFalse(summary.health_changed)
            self.assertTrue(summary.state_changed)
            self.assertFalse(any("official" in u for u in probed_urls))

            state = load_json(root / "state/catalog.json")
            self.assertEqual(state["catalogSeq"], 1)  # probe never bumps catalogSeq itself
            self.assertEqual(state["mirrors"]["nju"]["lastCheckedAt"], "2026-12-28T04:00:00Z")
            self.assertEqual(state["mirrors"]["nju"]["lastLatencyMs"], 25)
            self.assertEqual(state["mirrors"]["nju"]["consecutiveFailures"], 0)
            self.assertTrue(state["mirrors"]["nju"]["healthy"])
            self.assertNotIn("official", state["mirrors"])

            # Rebuilding index.json after an all-healthy probe produces byte-identical JSON
            after_idx, _ = build_catalog_documents(load_repo_inputs(root))
            self.assertEqual(dump_json(before_idx), dump_json(after_idx))

    def test_consecutive_failure_hysteresis_and_recovery_reset(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-hyst-") as tmp:
            root = _setup_temp_repo(tmp)
            failing_hosts = {"gh-proxy.com"}

            def transport(url: str, timeout: float) -> ProbeResponse:
                if any(h in url for h in failing_hosts):
                    # Also test soft-200 HTML block page rejection!
                    return ProbeResponse(status=200, body=b"<html>Blocked proxy</html>", latency_ms=80)
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=200, body=b"StoreDir: /nix/store\n", latency_ms=20)
                return ProbeResponse(status=200, body=b"MIT License\n", latency_ms=30)

            # Failure #1: hysteresis keeps healthy=True, records consecutiveFailures=1
            s1 = probe_all(root, transport=transport, failure_threshold=2, now_iso="2026-12-28T04:00:00Z")
            self.assertFalse(s1.health_changed)
            st1 = load_json(root / "state/catalog.json")
            gh1 = st1["githubMirrors"]["gh-proxy"]
            self.assertTrue(gh1["healthy"])
            self.assertEqual(gh1["consecutiveFailures"], 1)
            self.assertIn("Unexpected body", gh1["lastError"])

            # Failure #2: crosses threshold -> healthy flips to False
            s2 = probe_all(root, transport=transport, failure_threshold=2, now_iso="2026-12-29T04:00:00Z")
            self.assertTrue(s2.health_changed)
            st2 = load_json(root / "state/catalog.json")
            gh2 = st2["githubMirrors"]["gh-proxy"]
            self.assertFalse(gh2["healthy"])
            self.assertEqual(gh2["consecutiveFailures"], 2)

            # Built catalog now marks gh-proxy as unhealthy
            idx2, seed2 = build_catalog_documents(load_repo_inputs(root))
            self.assertFalse(next(g for g in idx2["githubMirrors"] if g["id"] == "gh-proxy")["healthy"])
            self.assertFalse(next(g for g in seed2["githubMirrors"] if g["id"] == "gh-proxy")["healthy"])

            # Failure #3: stays unhealthy, increments counter, health_changed=False
            s3 = probe_all(root, transport=transport, failure_threshold=2, now_iso="2026-12-30T04:00:00Z")
            self.assertFalse(s3.health_changed)
            st3 = load_json(root / "state/catalog.json")
            self.assertFalse(st3["githubMirrors"]["gh-proxy"]["healthy"])
            self.assertEqual(st3["githubMirrors"]["gh-proxy"]["consecutiveFailures"], 3)

            # Recovery: single success resets consecutiveFailures=0 and flips healthy -> True
            failing_hosts.clear()
            s4 = probe_all(root, transport=transport, failure_threshold=2, now_iso="2026-12-31T04:00:00Z")
            self.assertTrue(s4.health_changed)
            st4 = load_json(root / "state/catalog.json")
            gh4 = st4["githubMirrors"]["gh-proxy"]
            self.assertTrue(gh4["healthy"])
            self.assertEqual(gh4["consecutiveFailures"], 0)
            self.assertEqual(gh4["lastError"], "")

    def test_dry_run_does_not_persist_state(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-dry-") as tmp:
            root = _setup_temp_repo(tmp)
            state_path = root / "state/catalog.json"
            original_text = state_path.read_text(encoding="utf-8")

            def partial_fail_transport(url: str, timeout: float) -> ProbeResponse:
                if "gh-proxy.com" in url:
                    return ProbeResponse(status=503, error="HTTP 503: Service Unavailable")
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=200, body=b"StoreDir: /nix/store\n", latency_ms=20)
                return ProbeResponse(status=200, body=b"MIT License\n", latency_ms=30)

            summary = probe_all(
                root,
                transport=partial_fail_transport,
                failure_threshold=1,
                now_iso="2026-12-28T04:00:00Z",
                dry_run=True,
            )
            self.assertFalse(summary.inconclusive)
            self.assertTrue(summary.health_changed)
            self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

    def test_circuit_breaker_upstream_sanity_failure_preserves_health(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-sanity-") as tmp:
            root = _setup_temp_repo(tmp)
            state_path = root / "state/catalog.json"
            original_text = state_path.read_text(encoding="utf-8")
            probed_urls: list[str] = []

            def sanity_fail_transport(url: str, timeout: float) -> ProbeResponse:
                probed_urls.append(url)
                if url == DEFAULT_UPSTREAM_SANITY_URL:
                    return ProbeResponse(status=0, error="timed out")
                return ProbeResponse(status=503, error="HTTP 503: Service Unavailable")

            summary = probe_all(
                root,
                transport=sanity_fail_transport,
                failure_threshold=1,
                now_iso="2026-12-28T04:00:00Z",
            )
            self.assertTrue(summary.inconclusive)
            self.assertIn("upstream sanity probe failed", summary.inconclusive_reason)
            self.assertFalse(summary.health_changed)
            self.assertFalse(summary.state_changed)
            self.assertEqual(summary.outcomes, [])
            self.assertEqual(probed_urls, [DEFAULT_UPSTREAM_SANITY_URL])
            self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

            state = load_json(state_path)
            self.assertTrue(all(v["healthy"] is True for v in state["mirrors"].values()))
            self.assertTrue(all(v["healthy"] is True for v in state["githubMirrors"].values()))
            self.assertTrue(all(v["consecutiveFailures"] == 0 for v in state["mirrors"].values()))
            self.assertTrue(all(v["consecutiveFailures"] == 0 for v in state["githubMirrors"].values()))

            # Empty 200 body on upstream sanity probe also fails closed
            def empty_sanity_transport(url: str, timeout: float) -> ProbeResponse:
                if url == DEFAULT_UPSTREAM_SANITY_URL:
                    return ProbeResponse(status=200, body=b"   \n", latency_ms=15)
                return ProbeResponse(status=503, error="HTTP 503")

            s_empty = probe_all(root, transport=empty_sanity_transport, failure_threshold=1)
            self.assertTrue(s_empty.inconclusive)
            self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

            # CLI emits warning to stderr and returns EXIT_INCONCLUSIVE
            stderr_buf = io.StringIO()
            with unittest.mock.patch(
                "scripts.probe_health.default_http_transport", side_effect=sanity_fail_transport
            ), contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(io.StringIO()):
                rc = probe_main(["--root", str(root), "--failure-threshold", "1"])
            self.assertEqual(rc, EXIT_INCONCLUSIVE)
            self.assertIn("WARNING: Probe run inconclusive", stderr_buf.getvalue())
            self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

    def test_circuit_breaker_all_github_mirrors_down_preserves_health(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-all-gh-") as tmp:
            root = _setup_temp_repo(tmp)
            state_path = root / "state/catalog.json"
            original_text = state_path.read_text(encoding="utf-8")

            def all_gh_down_transport(url: str, timeout: float) -> ProbeResponse:
                if url == DEFAULT_UPSTREAM_SANITY_URL:
                    return ProbeResponse(status=200, body=b"# Oronix\n", latency_ms=20)
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=200, body=b"StoreDir: /nix/store\n", latency_ms=25)
                return ProbeResponse(status=502, error="HTTP 502: Bad Gateway")

            # Even across multiple consecutive runs, health flags and failure counters stay untouched
            for day in ("2026-12-28T04:00:00Z", "2026-12-29T04:00:00Z", "2026-12-30T04:00:00Z"):
                summary = probe_all(
                    root,
                    transport=all_gh_down_transport,
                    failure_threshold=2,
                    now_iso=day,
                )
                self.assertTrue(summary.inconclusive)
                self.assertIn("100% of githubMirrors failed", summary.inconclusive_reason)
                self.assertFalse(summary.health_changed)
                self.assertFalse(summary.state_changed)
                self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

            state = load_json(state_path)
            for gid in ("hk-gh-proxy", "gh-proxy"):
                self.assertTrue(state["githubMirrors"][gid]["healthy"])
                self.assertEqual(state["githubMirrors"][gid]["consecutiveFailures"], 0)

            stderr_buf = io.StringIO()
            with unittest.mock.patch(
                "scripts.probe_health.default_http_transport", side_effect=all_gh_down_transport
            ), contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(io.StringIO()):
                rc = probe_main(["--root", str(root)])
            self.assertEqual(rc, EXIT_INCONCLUSIVE)
            self.assertIn("100% of githubMirrors failed", stderr_buf.getvalue())

    def test_circuit_breaker_all_non_official_mirrors_down_preserves_health(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-all-mirrors-") as tmp:
            root = _setup_temp_repo(tmp)
            state_path = root / "state/catalog.json"

            # Seed one pre-existing unhealthy mirror to confirm inconclusive run preserves mixed state intact
            seeded = load_json(state_path)
            seeded["mirrors"]["ustc"]["healthy"] = False
            seeded["mirrors"]["ustc"]["consecutiveFailures"] = 2
            write_json(state_path, seeded)
            original_text = state_path.read_text(encoding="utf-8")

            def all_mirrors_down_transport(url: str, timeout: float) -> ProbeResponse:
                if url == DEFAULT_UPSTREAM_SANITY_URL:
                    return ProbeResponse(status=200, body=b"# Oronix\n", latency_ms=20)
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=0, error="Connection refused")
                return ProbeResponse(status=200, body=b"MIT License\n", latency_ms=35)

            for day in ("2026-12-28T04:00:00Z", "2026-12-29T04:00:00Z"):
                summary = probe_all(
                    root,
                    transport=all_mirrors_down_transport,
                    failure_threshold=2,
                    now_iso=day,
                )
                self.assertTrue(summary.inconclusive)
                self.assertIn("100% of non-official mirrors failed", summary.inconclusive_reason)
                self.assertFalse(summary.health_changed)
                self.assertFalse(summary.state_changed)
                self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

            state = load_json(state_path)
            for mid in ("nju", "cernet", "tuna", "bfsu"):
                self.assertTrue(state["mirrors"][mid]["healthy"])
                self.assertEqual(state["mirrors"][mid]["consecutiveFailures"], 0)
            self.assertFalse(state["mirrors"]["ustc"]["healthy"])
            self.assertEqual(state["mirrors"]["ustc"]["consecutiveFailures"], 2)

            stderr_buf = io.StringIO()
            with unittest.mock.patch(
                "scripts.probe_health.default_http_transport", side_effect=all_mirrors_down_transport
            ), contextlib.redirect_stderr(stderr_buf), contextlib.redirect_stdout(io.StringIO()):
                rc = probe_main(["--root", str(root)])
            self.assertEqual(rc, EXIT_INCONCLUSIVE)
            self.assertIn("100% of non-official mirrors failed", stderr_buf.getvalue())

    def test_partial_github_mirror_failure_still_marks_only_failing_endpoint_unhealthy(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-probe-partial-") as tmp:
            root = _setup_temp_repo(tmp)

            def one_gh_down_transport(url: str, timeout: float) -> ProbeResponse:
                if url == DEFAULT_UPSTREAM_SANITY_URL:
                    return ProbeResponse(status=200, body=b"# Oronix\n", latency_ms=15)
                if "gh-proxy.com" in url:
                    return ProbeResponse(status=503, error="HTTP 503: Service Unavailable")
                if url.endswith("/nix-cache-info"):
                    return ProbeResponse(status=200, body=b"StoreDir: /nix/store\n", latency_ms=20)
                return ProbeResponse(status=200, body=b"MIT License\n", latency_ms=30)

            s1 = probe_all(
                root,
                transport=one_gh_down_transport,
                failure_threshold=2,
                now_iso="2026-12-28T04:00:00Z",
            )
            self.assertFalse(s1.inconclusive)
            self.assertFalse(s1.health_changed)
            st1 = load_json(root / "state/catalog.json")
            self.assertTrue(st1["githubMirrors"]["gh-proxy"]["healthy"])
            self.assertEqual(st1["githubMirrors"]["gh-proxy"]["consecutiveFailures"], 1)
            self.assertTrue(st1["githubMirrors"]["hk-gh-proxy"]["healthy"])
            self.assertEqual(st1["githubMirrors"]["hk-gh-proxy"]["consecutiveFailures"], 0)

            s2 = probe_all(
                root,
                transport=one_gh_down_transport,
                failure_threshold=2,
                now_iso="2026-12-29T04:00:00Z",
            )
            self.assertFalse(s2.inconclusive)
            self.assertTrue(s2.health_changed)
            st2 = load_json(root / "state/catalog.json")
            self.assertFalse(st2["githubMirrors"]["gh-proxy"]["healthy"])
            self.assertEqual(st2["githubMirrors"]["gh-proxy"]["consecutiveFailures"], 2)
            self.assertTrue(st2["githubMirrors"]["hk-gh-proxy"]["healthy"])
            self.assertEqual(st2["githubMirrors"]["hk-gh-proxy"]["consecutiveFailures"], 0)
            self.assertTrue(all(v["healthy"] is True for v in st2["mirrors"].values()))

            idx, _ = build_catalog_documents(load_repo_inputs(root))
            gh_by_id = {g["id"]: g["healthy"] for g in idx["githubMirrors"]}
            self.assertEqual(gh_by_id, {"hk-gh-proxy": True, "gh-proxy": False})

    def test_redirect_handler_blocks_downgrade_ssrf_and_redirect_loops(self) -> None:
        handler = _SafeHttpsRedirectHandler(max_redirects=2)
        req = urllib.request.Request("https://mirrors.cernet.edu.cn/nix-channels/store/nix-cache-info")

        for unsafe_target in (
            "http://mirrors.nju.edu.cn/nix-channels/store/nix-cache-info",
            "https://127.0.0.1/nix-cache-info",
            "https://169.254.169.254/latest/meta-data",
            "https://[::1]/nix-cache-info",
            "https://user:pass@mirrors.nju.edu.cn/nix-cache-info",
        ):
            with self.assertRaises(urllib.error.URLError, msg=f"Should reject {unsafe_target}"):
                handler.redirect_request(req, None, 302, "Found", {}, unsafe_target)

        # Valid HTTPS redirect succeeds up to max_redirects, then fails on hop 3
        hop1 = handler.redirect_request(
            req, None, 302, "Found", {}, "https://mirrors.nju.edu.cn/nix-channels/store/nix-cache-info"
        )
        self.assertIsNotNone(hop1)
        hop2 = handler.redirect_request(
            hop1, None, 302, "Found", {}, "https://mirrors.tuna.tsinghua.edu.cn/nix-channels/store/nix-cache-info"
        )
        self.assertIsNotNone(hop2)
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            handler.redirect_request(
                hop2, None, 302, "Found", {}, "https://mirrors.ustc.edu.cn/nix-channels/store/nix-cache-info"
            )
        ctx.exception.close()


if __name__ == "__main__":
    unittest.main()
