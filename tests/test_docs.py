# SPDX-License-Identifier: MIT
# Copyright (c) 2026 c100x Contributors

"""Automated documentation checks: CLI flag coverage, exit codes, nav paths, and internal links."""

from __future__ import annotations

import argparse
import re
import unittest
from pathlib import Path

from c100x import cli, config
from tests import REPO_ROOT

DOCS_DIR = REPO_ROOT / "docs"
ZENSICAL_TOML = REPO_ROOT / "zensical.toml"

_LINK_RE = re.compile(r"\[[^\]]+\]\(([^)]+)\)")
_HEADING_RE = re.compile(r"^#{1,6}\s+(.+?)(?:\s+\{#([A-Za-z0-9_-]+)\})?\s*$")
_TABLE_FLAG_RE = re.compile(r"^\|\s*`(--[a-z0-9-]+)`\s*\|", re.MULTILINE)


def _slugify(heading: str) -> str:
    clean = re.sub(r"[`*_~]", "", heading).strip().lower()
    clean = re.sub(r"[^a-z0-9\s-]", "", clean)
    clean = re.sub(r"\s+", "-", clean)
    return re.sub(r"-+", "-", clean).strip("-")


def _extract_anchors(md_text: str) -> set[str]:
    anchors: set[str] = set()
    in_fence = False
    for line in md_text.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if in_fence:
            continue
        m = _HEADING_RE.match(line)
        if m:
            title, explicit = m.group(1), m.group(2)
            anchors.add(explicit or _slugify(title))
    return anchors


def _collect_parser_surface() -> tuple[set[str], set[str], set[str]]:
    """Return (all_flags, subcommands_and_aliases, primary_subcommands) from build_parser()."""
    parser = cli.build_parser()
    flags: set[str] = set()
    subcommands: set[str] = set()
    primary: set[str] = set()

    for action in parser._actions:
        for opt in action.option_strings:
            if opt.startswith("--") and opt != "--help":
                flags.add(opt)
        if isinstance(action, argparse._SubParsersAction):
            seen_parsers: set[int] = set()
            for name, subparser in action.choices.items():
                subcommands.add(name)
                if id(subparser) not in seen_parsers:
                    primary.add(name)
                    seen_parsers.add(id(subparser))
                    for sub_action in subparser._actions:
                        for opt in sub_action.option_strings:
                            if opt.startswith("--") and opt != "--help":
                                flags.add(opt)

    return flags, subcommands, primary


class TestDocumentationCoverage(unittest.TestCase):
    def test_zensical_config_nav_paths_exist(self) -> None:
        self.assertTrue(ZENSICAL_TOML.is_file(), "Missing zensical.toml")
        text = ZENSICAL_TOML.read_text(encoding="utf-8")
        md_refs = re.findall(r'"([A-Za-z0-9_./-]+\.md)"', text)
        self.assertGreater(len(md_refs), 0)
        for rel in md_refs:
            self.assertTrue((DOCS_DIR / rel).is_file(), f"nav entry missing: docs/{rel}")

    def test_all_cli_subcommands_and_flags_covered_bidirectionally(self) -> None:
        real_flags, all_subcommands, _primary = _collect_parser_surface()
        ref_index = (DOCS_DIR / "reference" / "index.md").read_text(encoding="utf-8")
        ref_commands = (DOCS_DIR / "reference" / "commands.md").read_text(encoding="utf-8")
        combined_ref = ref_index + "\n" + ref_commands

        # Every subcommand and alias must appear in commands.md.
        for name in sorted(all_subcommands):
            self.assertIn(f"`{name}`", ref_commands, f"Undocumented subcommand/alias: {name}")

        # Every real CLI --flag must be documented in a Reference parameter table.
        documented_flags = set(_TABLE_FLAG_RE.findall(combined_ref))
        missing = real_flags - documented_flags
        stale = documented_flags - real_flags
        self.assertEqual(missing, set(), f"CLI flags missing from docs/reference/: {sorted(missing)}")
        self.assertEqual(stale, set(), f"Stale/unknown CLI flags in docs/reference/: {sorted(stale)}")

    def test_all_exit_codes_documented(self) -> None:
        exit_doc = (DOCS_DIR / "reference" / "exit-codes.md").read_text(encoding="utf-8")
        for name in dir(config):
            if name.startswith("EXIT_"):
                val = getattr(config, name)
                self.assertIn(f"`{name}`", exit_doc, f"Missing exit code constant: {name}")
                self.assertIn(f"`{val}`", exit_doc, f"Missing exit code value for {name}: {val}")

    def test_all_shell_scripts_documented(self) -> None:
        scripts_doc = (DOCS_DIR / "reference" / "scripts-and-build.md").read_text(encoding="utf-8")
        for script in sorted(config.SCRIPTS_DIR.glob("*.sh")):
            self.assertIn(f"`{script.name}`", scripts_doc, f"Undocumented script: {script.name}")

    def test_all_internal_markdown_links_and_anchors_resolve(self) -> None:
        md_files = sorted(DOCS_DIR.rglob("*.md"))
        self.assertGreater(len(md_files), 0)
        anchors_by_file = {
            path.resolve(): _extract_anchors(path.read_text(encoding="utf-8"))
            for path in md_files
        }

        for path in md_files:
            text = path.read_text(encoding="utf-8")
            in_fence = False
            for line_no, line in enumerate(text.splitlines(), start=1):
                if line.strip().startswith("```"):
                    in_fence = not in_fence
                    continue
                if in_fence:
                    continue
                for target in _LINK_RE.findall(line):
                    if target.startswith(("http://", "https://", "mailto:")):
                        continue
                    rel_part, _, anchor = target.partition("#")
                    dest = (path.parent / rel_part).resolve() if rel_part else path.resolve()
                    self.assertTrue(
                        dest.is_file(),
                        f"Broken link in {path.relative_to(REPO_ROOT)}:{line_no} -> {target}",
                    )
                    if anchor:
                        self.assertIn(
                            anchor,
                            anchors_by_file.get(dest, set()),
                            f"Broken anchor in {path.relative_to(REPO_ROOT)}:{line_no} -> {target}",
                        )


if __name__ == "__main__":
    unittest.main()
