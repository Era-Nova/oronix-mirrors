#!/usr/bin/env python3
"""Comprehensive offline tests for schema, URL/SSRF/pubkey/ID validation, build determinism, and drift checks."""

from __future__ import annotations

import copy
import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.build_catalog import (
    build_catalog_documents,
    load_repo_inputs,
    main as build_main,
    validate_all,
    validate_catalog_document,
)
from scripts.common import (
    FIRST_PARTY_GITHUB_HOSTS,
    MAX_EXTRA_CACHES,
    MAX_GITHUB_MIRRORS,
    MAX_MIRRORS,
    MAX_PACKAGE_SOURCES,
    MAX_PROFILES,
    MAX_TEMPLATE_SOURCES,
    REPO_ROOT,
    dump_json,
    is_loopback_or_unspecified_host,
    is_non_public_ip_host,
    is_valid_public_key,
    validate_flake_url,
    validate_https_url,
)


def _make_valid_community_catalog() -> dict:
    inputs = load_repo_inputs(REPO_ROOT)
    idx, _ = build_catalog_documents(inputs)
    doc = copy.deepcopy(idx)
    doc["catalogId"] = "community-lab"
    doc["templateSources"] = [
        {
            "id": "lab-presets",
            "name": "Lab Presets",
            "description": "Community lab presets",
            "url": "https://example.org/oronix/templates/index.json",
        }
    ]
    for p in doc["profiles"]:
        p["templateSourceIds"] = ["lab-presets"]
    return doc


class BuildCatalogValidationTests(unittest.TestCase):
    def test_repo_inputs_validate_cleanly_and_match_stage0_contract(self) -> None:
        inputs = load_repo_inputs(REPO_ROOT)
        self.assertEqual(validate_all(inputs), [])

        idx, seed = build_catalog_documents(inputs)
        self.assertEqual(idx["format"], "oronix-mirrors")
        self.assertEqual(idx["schemaVersion"], 1)
        self.assertEqual(idx["catalogId"], "era-nova-official")
        self.assertEqual(idx["catalogSeq"], 1)
        self.assertEqual(idx["defaultProfileByLang"], {"zh": "cn-default", "*": "global-official"})
        self.assertEqual([m["id"] for m in idx["mirrors"]], ["nju", "cernet", "tuna", "bfsu", "ustc", "official"])
        self.assertEqual([g["id"] for g in idx["githubMirrors"]], ["hk-gh-proxy", "gh-proxy"])
        self.assertEqual(
            idx["extraCaches"][0]["publicKey"],
            "honkai.cachix.org-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
        )
        self.assertEqual(
            idx["templateSources"][0]["url"],
            "https://raw.githubusercontent.com/Era-Nova/oronix-packages/main/templates/index.json",
        )
        self.assertEqual(validate_catalog_document(idx, is_official=True), [])
        self.assertEqual(
            validate_catalog_document(seed, is_official=True, forbid_volatile_telemetry=True), []
        )

    def test_ssrf_loopback_private_ip_and_userinfo_rejection(self) -> None:
        bad_urls = [
            "http://mirrors.nju.edu.cn",
            "ftp://mirrors.nju.edu.cn",
            "https://user:pass@mirrors.nju.edu.cn",
            "https://token@mirrors.nju.edu.cn/nix",
            "https://mirrors.nju.edu.cn/path#frag",
            "https://mirrors.nju.edu.cn/path with space",
            "https://mirrors.nju.edu.cn/path\nnewline",
            "https://mirrors.nju.edu.cn/\"quote\"",
            "https://mirrors.nju.edu.cn/a\\b",
            "https://mirrors.nju.edu.cn/a/../b",
            "https://localhost/nix",
            "https://LOCALHOST./nix",
            "https://sub.localhost/nix",
            "https://127.0.0.1/nix",
            "https://127.255.255.1/nix",
            "https://127.1/nix",
            "https://2130706433/nix",  # 127.0.0.1 decimal integer
            "https://0177.0.0.1/nix",  # 127.0.0.1 octal
            "https://0x7f.0.0.1/nix",  # 127.0.0.1 hex
            "https://0x7f000001/nix",  # 127.0.0.1 single hex
            "https://0.0.0.0/nix",
            "https://0.1.2.3/nix",
            "https://10.0.0.1/nix",
            "https://10.1/nix",
            "https://0x0a000001/nix",
            "https://172.16.0.1/nix",
            "https://172.31.255.254/nix",
            "https://192.168.1.1/nix",
            "https://169.254.169.254/latest/meta-data",
            "https://100.64.0.1/nix",
            "https://100.127.255.254/nix",
            "https://198.18.0.1/nix",
            "https://198.19.255.254/nix",
            "https://224.0.0.1/nix",
            "https://255.255.255.255/nix",
            "https://[::1]/nix",
            "https://[::]/nix",
            "https://[::ffff:127.0.0.1]/nix",
            "https://[::ffff:10.0.0.1]/nix",
            "https://[::ffff:169.254.169.254]/nix",
            "https://[::192.168.1.1]/nix",
            "https://[fc00::1]/nix",
            "https://[fd12:3456:789a::1]/nix",
            "https://[fe80::1]/nix",
            "https://[fe80::1%25eth0]/nix",
            "https://[fec0::1]/nix",
            "https://[ff02::1]/nix",
            "https://[64:ff9b::10.0.0.1]/nix",
            "https://[::1::2]/nix",
            "https://mirrors.nju.edu.cn:99999/nix",
        ]
        for url in bad_urls:
            errs = validate_https_url(url, "test")
            self.assertTrue(errs, f"Expected URL to be rejected: {url!r}")

        # Valid public URLs (including globally routable IPv4/IPv6) must pass
        good_urls = [
            "https://mirrors.nju.edu.cn",
            "https://1.1.1.1/mirror",
            "https://100.128.0.1/mirror",
            "https://172.32.0.1/mirror",
            "https://[2606:4700:4700::1111]/mirror",
        ]
        for url in good_urls:
            self.assertEqual(validate_https_url(url, "test"), [], f"Unexpected error for {url!r}")

        # Direct helper sanity checks
        self.assertTrue(is_loopback_or_unspecified_host("localhost."))
        self.assertTrue(is_loopback_or_unspecified_host("0177.0.0.1"))
        self.assertTrue(is_non_public_ip_host("100.64.1.2"))
        self.assertFalse(is_non_public_ip_host("mirrors.tuna.tsinghua.edu.cn"))

    def test_url_hardening_numeric_tld_queries_and_encoded_paths(self) -> None:
        # 1. All-numeric final hostname labels (blocks malformed octal IPv4 like 127.0.0.08)
        for numeric_tld_url in (
            "https://127.0.0.08/",
            "https://127.0.0.08/nix",
            "https://127.0.0.08./nix",
            "https://127.0.0.09/nix",
            "https://0177.0.0.08/nix",
            "https://10.0.0.08/nix",
            "https://example.123/nix",
            "https://1.2.3.4.5/nix",
            "https://08/nix",
        ):
            errs = validate_https_url(numeric_tld_url, "test")
            self.assertTrue(errs, f"Expected all-numeric final label to be rejected: {numeric_tld_url!r}")

        # 2. Percent-encoded traversal & NUL bytes in URL paths (case-insensitive)
        for encoded_bad_url in (
            "https://mirrors.nju.edu.cn/%2e%2e/etc/passwd",
            "https://mirrors.nju.edu.cn/%2E%2E/etc/passwd",
            "https://mirrors.nju.edu.cn/nix/%2e/cache",
            "https://mirrors.nju.edu.cn/a%2fb",
            "https://mirrors.nju.edu.cn/a%2Fb",
            "https://mirrors.nju.edu.cn/a%5cb",
            "https://mirrors.nju.edu.cn/a%5Cb",
            "https://mirrors.nju.edu.cn/nix%00.json",
            "https://mirrors.nju.edu.cn/a/b%00",
        ):
            errs = validate_https_url(encoded_bad_url, "test")
            self.assertTrue(errs, f"Expected encoded traversal/NUL path to be rejected: {encoded_bad_url!r}")

        # 3. Query strings rejected when allow_query=False (including bare '?'), allowed by default when clean
        for query_url in (
            "https://honkai.cachix.org?priority=1",
            "https://honkai.cachix.org?",
            "https://mirrors.nju.edu.cn/nix-channels/store?priority=1&want-mass-query=true",
            "https://hk.gh-proxy.org#frag",
        ):
            self.assertTrue(
                validate_https_url(query_url, "test", allow_trailing_slash=False, allow_query=False),
                f"Expected query/fragment to be rejected when allow_query=False: {query_url!r}",
            )
        self.assertEqual(
            validate_https_url("https://example.org/file?token=abc", "test", allow_query=True),
            [],
        )

        # 4. Catalog-level enforcement on githubMirrors[].prefix, mirrors[].{baseUrl,alpine,nix}, extraCaches[].url
        comm = _make_valid_community_catalog()

        for bad_prefix in (
            "https://hk.gh-proxy.org?priority=1",
            "https://hk.gh-proxy.org?",
            "https://hk.gh-proxy.org#frag",
            "https://127.0.0.08",
            "https://hk.gh-proxy.org/%2e%2e/evil",
            "https://hk.gh-proxy.org/a%00b",
        ):
            mut = copy.deepcopy(comm)
            mut["githubMirrors"][0]["prefix"] = bad_prefix
            errs = validate_catalog_document(mut, is_official=False)
            self.assertTrue(errs, f"Expected githubMirrors[].prefix to be rejected: {bad_prefix!r}")

        for field in ("baseUrl", "alpine", "nix"):
            for bad_url in (
                "https://mirrors.nju.edu.cn?priority=1",
                "https://mirrors.nju.edu.cn?",
                "https://mirrors.nju.edu.cn#frag",
                "https://127.0.0.08",
                "https://mirrors.nju.edu.cn/%2Fstore",
                "https://mirrors.nju.edu.cn/%5Cstore",
                "https://mirrors.nju.edu.cn/store%00",
            ):
                mut = copy.deepcopy(comm)
                mut["mirrors"][0][field] = bad_url
                errs = validate_catalog_document(mut, is_official=False)
                self.assertTrue(errs, f"Expected mirrors[].{field} to be rejected: {bad_url!r}")

        for bad_cache_url in (
            "https://honkai.cachix.org?priority=1",
            "https://honkai.cachix.org?",
            "https://honkai.cachix.org#frag",
            "https://127.0.0.08",
            "https://honkai.cachix.org/%2e%2e/cache",
            "https://honkai.cachix.org/cache%00",
        ):
            mut = copy.deepcopy(comm)
            mut["extraCaches"][0]["url"] = bad_cache_url
            errs = validate_catalog_document(mut, is_official=False)
            self.assertTrue(errs, f"Expected extraCaches[].url to be rejected: {bad_cache_url!r}")

    def test_first_party_github_hosts_rejected_for_github_mirror_prefix(self) -> None:
        for host in FIRST_PARTY_GITHUB_HOSTS:
            errs = validate_https_url(
                f"https://{host}",
                "githubMirrors[0].prefix",
                allow_trailing_slash=False,
                forbid_first_party_github=True,
            )
            self.assertTrue(errs, f"Expected first-party GitHub host {host!r} to be rejected")
        self.assertEqual(
            validate_https_url(
                "https://hk.gh-proxy.org",
                "githubMirrors[0].prefix",
                allow_trailing_slash=False,
                forbid_first_party_github=True,
            ),
            [],
        )

    def test_public_key_validation(self) -> None:
        self.assertTrue(is_valid_public_key("honkai.cachix.org-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8="))
        self.assertTrue(is_valid_public_key("cache.nixos.org-1:6NCHdD59X431o0gWypbMrAURkbJ16ZPMQFGspcDShjY="))
        for bad in (
            "",
            "no-colon-at-all-1234567890123456",
            ":pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "a:b:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "short-1:abcd1234",
            "bad#name-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "bad name-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "bad\"quote-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "bad\\slash-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "ok-1:not_valid_base64_chars!",
            " ok-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=",
            "ok-1:" + "A" * 260,
        ):
            self.assertFalse(is_valid_public_key(bad), f"Expected pubkey to be rejected: {bad!r}")

    def test_flake_url_validation(self) -> None:
        for ok in (
            "github:Era-Nova/oronix-packages",
            "github:qrzbing/nur-packages/main",
            "github:Era-Nova/oronix-packages?ref=main",
            f"github:Era-Nova/oronix-packages?rev={'a' * 40}",
            "https://example.org/flake/repo.tar.gz",
        ):
            self.assertEqual(validate_flake_url(ok, "flake"), [], f"Expected valid flakeUrl: {ok!r}")

        for bad in (
            "",
            "http://example.org/flake.tar.gz",
            "path:/nix/store/something",
            "file:///etc/passwd",
            "github:owner",
            "github:-bad/repo",
            "github:owner/../evil",
            "github:owner/repo?dir=sub",
            "github:owner/repo;id",
            "https://127.0.0.1/flake.tar.gz",
        ):
            self.assertTrue(validate_flake_url(bad, "flake"), f"Expected invalid flakeUrl: {bad!r}")

    def test_reserved_ids_and_community_pack_isolation(self) -> None:
        comm = _make_valid_community_catalog()
        self.assertEqual(validate_catalog_document(comm, is_official=False), [])

        # Community pack cannot claim era-nova-official catalogId
        bad_id = copy.deepcopy(comm)
        bad_id["catalogId"] = "era-nova-official"
        errs = validate_catalog_document(bad_id, is_official=False)
        self.assertTrue(any("reserved" in e for e in errs), errs)

        # Community pack cannot define templateSources[].id == "official"
        bad_tpl = copy.deepcopy(comm)
        bad_tpl["templateSources"][0]["id"] = "official"
        bad_tpl["profiles"][0]["templateSourceIds"] = ["official"]
        bad_tpl["profiles"][1]["templateSourceIds"] = ["official"]
        errs = validate_catalog_document(bad_tpl, is_official=False)
        self.assertTrue(any("'official' is strictly rejected" in e for e in errs), errs)

        # Official catalog rejects hijacked "official" template source URL
        inputs = load_repo_inputs(REPO_ROOT)
        official_doc, _ = build_catalog_documents(inputs)
        hijacked = copy.deepcopy(official_doc)
        hijacked["templateSources"][0]["url"] = "https://evil.example.org/templates/index.json"
        errs = validate_catalog_document(hijacked, is_official=True)
        self.assertTrue(any("canonical Era-Nova/oronix-packages" in e for e in errs), errs)

        # Reserved template IDs "minimal" and "builtin_minimal" rejected everywhere
        for reserved in ("minimal", "builtin_minimal"):
            bad_min = copy.deepcopy(comm)
            bad_min["templateSources"][0]["id"] = reserved
            bad_min["profiles"][0]["templateSourceIds"] = [reserved]
            bad_min["profiles"][1]["templateSourceIds"] = [reserved]
            errs = validate_catalog_document(bad_min, is_official=False)
            self.assertTrue(any("reserved templateSource id" in e for e in errs), errs)

        # Reserved package source ID "nixos-unstable" rejected
        bad_pkg = copy.deepcopy(comm)
        bad_pkg["packageSources"][0]["id"] = "nixos-unstable"
        errs = validate_catalog_document(bad_pkg, is_official=False)
        self.assertTrue(any("nixos-unstable" in e for e in errs), errs)

        # Non-flake package source type rejected
        bad_type = copy.deepcopy(comm)
        bad_type["packageSources"][0]["type"] = "channel"
        errs = validate_catalog_document(bad_type, is_official=False)
        self.assertTrue(any("must be 'flake'" in e for e in errs), errs)

        # Reserved mirror ID "manual" rejected
        bad_mirror = copy.deepcopy(comm)
        bad_mirror["mirrors"].append(
            {
                "id": "manual",
                "name": "Manual",
                "description": "Bad",
                "region": "cn",
                "baseUrl": "https://example.org",
                "alpine": "",
                "nix": "",
                "backupId": "",
                "healthy": True,
                "priority": 90,
            }
        )
        errs = validate_catalog_document(bad_mirror, is_official=False)
        self.assertTrue(any("'manual' is reserved" in e for e in errs), errs)

    def test_array_caps_and_cross_reference_checks(self) -> None:
        comm = _make_valid_community_catalog()

        # Exceed mirrors cap (> 32)
        too_many = copy.deepcopy(comm)
        too_many["mirrors"] = [
            {
                "id": f"m{i}",
                "name": f"Mirror {i}",
                "description": "",
                "region": "cn",
                "baseUrl": f"https://m{i}.example.org",
                "alpine": "",
                "nix": "",
                "backupId": "",
                "healthy": True,
                "priority": i,
            }
            for i in range(MAX_MIRRORS + 1)
        ]
        too_many["profiles"][0]["defaultMirrorId"] = "m0"
        too_many["profiles"][1]["defaultMirrorId"] = "m0"
        errs = validate_catalog_document(too_many, is_official=False)
        self.assertTrue(any(f"exceeds max {MAX_MIRRORS}" in e for e in errs), errs)

        # Exceed githubMirrors / extraCaches / packageSources / templateSources / profiles caps
        for field, cap in (
            ("githubMirrors", MAX_GITHUB_MIRRORS),
            ("extraCaches", MAX_EXTRA_CACHES),
            ("packageSources", MAX_PACKAGE_SOURCES),
            ("templateSources", MAX_TEMPLATE_SOURCES),
            ("profiles", MAX_PROFILES),
        ):
            over = copy.deepcopy(comm)
            template = copy.deepcopy(over[field][0])
            over[field] = [{**template, "id": f"x{i}"} for i in range(cap + 1)]
            errs = validate_catalog_document(over, is_official=False)
            self.assertTrue(any(f"exceeds max {cap}" in e for e in errs), f"{field}: {errs}")

        # Self-referencing backupId rejected
        self_loop = copy.deepcopy(comm)
        self_loop["mirrors"][0]["backupId"] = self_loop["mirrors"][0]["id"]
        errs = validate_catalog_document(self_loop, is_official=False)
        self.assertTrue(any("cannot reference itself" in e for e in errs), errs)

        # Missing wildcard '*' in defaultProfileByLang rejected
        no_star = copy.deepcopy(comm)
        no_star["defaultProfileByLang"] = {"zh": "cn-default"}
        errs = validate_catalog_document(no_star, is_official=False)
        self.assertTrue(any("wildcard '*'" in e for e in errs), errs)

        # Bool catalogSeq rejected (Python bool is subclass of int!)
        bool_seq = copy.deepcopy(comm)
        bool_seq["catalogSeq"] = True
        errs = validate_catalog_document(bool_seq, is_official=False)
        self.assertTrue(any("catalogSeq" in e for e in errs), errs)

    def test_seed_vs_index_determinism_and_telemetry_stripping(self) -> None:
        inputs = copy.deepcopy(load_repo_inputs(REPO_ROOT))
        inputs["state_doc"]["mirrors"]["nju"]["lastLatencyMs"] = 42
        inputs["state_doc"]["mirrors"]["nju"]["lastCheckedAt"] = "2026-12-27T08:00:00Z"
        inputs["state_doc"]["githubMirrors"]["hk-gh-proxy"]["lastLatencyMs"] = 123
        inputs["state_doc"]["githubMirrors"]["hk-gh-proxy"]["lastCheckedAt"] = "2026-12-27T08:00:00Z"
        # Even if someone injects official=false into state, official stays healthy=True
        inputs["state_doc"]["mirrors"]["official"] = {
            "healthy": False,
            "consecutiveFailures": 9,
            "lastCheckedAt": "2026-12-27T08:00:00Z",
            "lastLatencyMs": None,
            "lastError": "simulated",
        }

        idx1, seed1 = build_catalog_documents(inputs, include_probe_telemetry=True)
        idx2, seed2 = build_catalog_documents(inputs, include_probe_telemetry=True)
        self.assertEqual(dump_json(idx1), dump_json(idx2))
        self.assertEqual(dump_json(seed1), dump_json(seed2))

        nju_idx = next(m for m in idx1["mirrors"] if m["id"] == "nju")
        nju_seed = next(m for m in seed1["mirrors"] if m["id"] == "nju")
        self.assertEqual(nju_idx["probeLatencyMs"], 42)
        self.assertEqual(nju_idx["lastProbedAt"], "2026-12-27T08:00:00Z")
        self.assertNotIn("probeLatencyMs", nju_seed)
        self.assertNotIn("lastProbedAt", nju_seed)

        off_idx = next(m for m in idx1["mirrors"] if m["id"] == "official")
        self.assertTrue(off_idx["healthy"])
        self.assertNotIn("probeLatencyMs", off_idx)

        self.assertEqual(validate_catalog_document(idx1, is_official=True), [])
        self.assertEqual(
            validate_catalog_document(seed1, is_official=True, forbid_volatile_telemetry=True), []
        )
        # Seed validator rejects volatile fields if manually smuggled in
        self.assertTrue(
            validate_catalog_document(idx1, is_official=True, forbid_volatile_telemetry=True)
        )

    def test_cli_build_seed_only_and_drift_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-mirrors-build-") as tmp:
            root = Path(tmp) / "repo"
            shutil.copytree(REPO_ROOT / "rules", root / "rules")
            shutil.copytree(REPO_ROOT / "state", root / "state")

            # Initially missing -> drift checks fail
            self.assertEqual(build_main(["--root", str(root), "--validate-only"]), 0)
            self.assertEqual(build_main(["--root", str(root), "--check-seed"]), 1)
            self.assertEqual(build_main(["--root", str(root), "--check"]), 1)

            # --seed-only writes mirrors-seed.json without creating index.json
            self.assertEqual(build_main(["--root", str(root), "--seed-only"]), 0)
            self.assertTrue((root / "catalog/v1/mirrors-seed.json").is_file())
            self.assertFalse((root / "catalog/v1/index.json").is_file())
            self.assertEqual(build_main(["--root", str(root), "--check-seed"]), 0)
            self.assertEqual(build_main(["--root", str(root), "--check"]), 1)

            # Full build writes both and passes --check
            self.assertEqual(build_main(["--root", str(root)]), 0)
            self.assertEqual(build_main(["--root", str(root), "--check"]), 0)

            # Tampering seed causes --check-seed to fail
            (root / "catalog/v1/mirrors-seed.json").write_text("{}\n", encoding="utf-8")
            self.assertEqual(build_main(["--root", str(root), "--check-seed"]), 1)


if __name__ == "__main__":
    unittest.main()
