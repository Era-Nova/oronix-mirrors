#!/usr/bin/env python3
"""Offline unit tests for scripts/gen_docs.py (deterministic rendering & --check drift detection)."""

from __future__ import annotations

import shutil
import tempfile
import unittest
from pathlib import Path

from scripts.common import REPO_ROOT
from scripts.gen_docs import generate_docs, load_doc_inputs, main as docs_main, render_mirrors_md


class GenDocsTests(unittest.TestCase):
    def test_deterministic_bilingual_rendering(self) -> None:
        inputs = load_doc_inputs(REPO_ROOT)
        en_1 = render_mirrors_md(inputs, lang="en")
        en_2 = render_mirrors_md(inputs, lang="en")
        zh_1 = render_mirrors_md(inputs, lang="zh-CN")
        zh_2 = render_mirrors_md(inputs, lang="zh-CN")

        self.assertEqual(en_1, en_2)
        self.assertEqual(zh_1, zh_2)

        for md in (en_1, zh_1):
            self.assertIn("cn-default", md)
            self.assertIn("global-official", md)
            self.assertIn("https://mirrors.nju.edu.cn", md)
            self.assertIn("https://mirrors.tuna.tsinghua.edu.cn", md)
            self.assertIn("https://hk.gh-proxy.org", md)
            self.assertIn("https://gh-proxy.com", md)
            self.assertIn("honkai.cachix.org-1:pl519y6s+PfkAR9Iqwsy5o5e+wjE2AZZrG9qB0SMrm8=", md)
            self.assertIn("github:Era-Nova/oronix-packages", md)
            self.assertIn("github:qrzbing/nur-packages", md)
            self.assertIn("https://raw.githubusercontent.com/Era-Nova/oronix-packages/main/templates/index.json", md)
            self.assertIn("Authorization: Bearer", md)

    def test_generate_and_check_drift_cli(self) -> None:
        with tempfile.TemporaryDirectory(prefix="oronix-docs-test-") as tmp:
            root = Path(tmp) / "repo"
            shutil.copytree(REPO_ROOT / "rules", root / "rules")

            # Missing docs fail --check
            ok_before, drift_before = generate_docs(root, check=True)
            self.assertFalse(ok_before)
            self.assertEqual(drift_before, ["docs/MIRRORS.md", "docs/MIRRORS_zh.md"])
            self.assertEqual(docs_main(["--root", str(root), "--check"]), 1)

            # Generate succeeds and passes --check
            self.assertEqual(docs_main(["--root", str(root)]), 0)
            self.assertEqual(docs_main(["--root", str(root), "--check"]), 0)

            # Manual edit triggers drift detection
            (root / "docs/MIRRORS.md").write_text("# drifted\n", encoding="utf-8")
            ok_after, drift_after = generate_docs(root, check=True)
            self.assertFalse(ok_after)
            self.assertEqual(drift_after, ["docs/MIRRORS.md"])
            self.assertEqual(docs_main(["--root", str(root), "--check"]), 1)


if __name__ == "__main__":
    unittest.main()
