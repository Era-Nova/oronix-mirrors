#!/usr/bin/env python3
"""Offline unit tests for scripts/probe_health.py (hysteresis, recovery, dry-run, redirect safety)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

from scripts.build_catalog import build_catalog_documents, load_repo_inputs
from scripts.common import REPO_ROOT, dump_json, load_json
from scripts.probe_health import (
    ProbeResponse,
    _SafeHttpsRedirectHandler,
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

            def failing_transport(url: str, timeout: float) -> ProbeResponse:
                return ProbeResponse(status=503, error="HTTP 503: Service Unavailable")

            summary = probe_all(
                root,
                transport=failing_transport,
                failure_threshold=1,
                now_iso="2026-12-28T04:00:00Z",
                dry_run=True,
            )
            self.assertTrue(summary.health_changed)
            self.assertEqual(state_path.read_text(encoding="utf-8"), original_text)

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
