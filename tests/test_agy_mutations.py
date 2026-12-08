#!/usr/bin/env python3
"""Removal controls run production copies serially with synthetic receivers."""

from __future__ import annotations

import ast
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
READ_TEST = "Agy.test_legacy_readers_cannot_see_or_restore_agy"
SCHEMA_TEST = "Agy.test_agy_schema_is_validated_before_storage"
STATE_TEST = "Agy.test_agy_redaction_scope_generation_and_purge"
PARSER_DISPATCH = ('    if source == "agy":\n'
                   '        return _parse_agy_lines(session_key, lines, start_offset, host=host,\n'
                   '                                session_id=session_id, redact_version=redact_version)')
EMPTY_PARSE = ('    if source == "agy":\n'
               '        return {"docs": [], "delta": _new_delta(), "counters": new_counters(), "codex_state": None}')


class RemovalControls(unittest.TestCase):
    def run_copy(self, mutation=None, test=None):
        with tempfile.TemporaryDirectory(prefix="agy-removal-") as temp:
            dest = Path(temp)
            runtime = dest / "memory-mcp"
            runtime.mkdir()
            for entry in (ROOT / "memory-mcp" / "MANIFEST").read_text().splitlines():
                entry = entry.strip()
                if entry and not entry.startswith("#"):
                    shutil.copy2(ROOT / "memory-mcp" / entry, runtime / entry)
            for name in ("test_sessions_agy.py", "test_sessions_app.py"):
                shutil.copy2(ROOT / "memory-mcp" / name, runtime / name)
            (dest / "es-indices-v2").mkdir()
            shutil.copy2(ROOT / "es-indices-v2" / "memory-knowledge.json", dest / "es-indices-v2")
            if mutation:
                filename, old, new = mutation
                path = runtime / filename
                source = path.read_text()
                self.assertEqual(source.count(old), 1, f"mutation anchor {filename}")
                changed = source.replace(old, new, 1)
                ast.parse(changed)
                path.write_text(changed)
            args = [sys.executable, str(runtime / "test_sessions_agy.py")]
            if test:
                args.append(test)
            result = subprocess.run(args, cwd=dest, env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
                                    capture_output=True, text=True, timeout=90)
            if mutation:
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("FAIL: " + test.split(".")[-1], result.stderr,
                              result.stdout + result.stderr)
                print(result.stdout + result.stderr, end="", flush=True)
                print(f"KILLED {filename}: {test}", flush=True)
            else:
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                print("PASS manifest-only production copy with synthetic API receiver", flush=True)

    def test_positive_distribution_control(self):
        self.run_copy()

    def test_remove_read_namespace_filter(self):
        self.run_copy(("sessions_search.py",
                       "def source_filters(req: dict, *, messages: bool) -> list:\n",
                       "def source_filters(req: dict, *, messages: bool) -> list:\n    return []\n"),
                      READ_TEST)

    def test_remove_preview_negotiation(self):
        self.run_copy(("sessions_search.py",
                       'if sessions_parse.is_agy_session(src) and source_format != "agy-text/1":',
                       "if False:"), READ_TEST)

    def test_remove_archive_family_gate(self):
        self.run_copy(("sessions_app.py", "    _refuse_agy_archive(got[0])\n", ""), READ_TEST)

    def test_remove_tool_download_gate(self):
        self.run_copy(("sessions_app.py", "    src = got[0]\n    _refuse_agy_archive(src)\n",
                       "    src = got[0]\n"), READ_TEST)

    def test_remove_parser_dispatch(self):
        self.run_copy(("sessions_parse.py", PARSER_DISPATCH, EMPTY_PARSE),
                      "Agy.test_agy_visible_messages_round_trip")

    def test_status_without_parser_is_detected(self):
        self.run_copy(("sessions_parse.py", PARSER_DISPATCH, EMPTY_PARSE),
                      "Agy.test_agy_capability_matches_implementation")

    def test_remove_projection_allowlist(self):
        self.run_copy(("sessions_parse.py", '    """Validate the entire projection before either sink sees it."""\n',
                       '    """Validate the entire projection before either sink sees it."""\n    return -1\n'),
                      SCHEMA_TEST)

    def test_remove_format_gate(self):
        self.run_copy(("sessions_app.py", 'f.get("source_format") != sessions_parse.AGY_FORMAT or kind != "main"',
                       'False or kind != "main"'), SCHEMA_TEST)

    def test_remove_namespace_gate(self):
        self.run_copy(("sessions_app.py", 'project_dir != "agy-" + session_id or jsonl_path != "agy:" + session_id',
                       'False or jsonl_path != "agy:" + session_id'), SCHEMA_TEST)

    def test_remove_main_kind_gate(self):
        self.run_copy(("sessions_app.py", 'or kind != "main"', 'or False'), SCHEMA_TEST)

    def test_remove_source_confusion_gate(self):
        self.run_copy(("sessions_parse.py", 'def validate_source_records(lines: list, source: str) -> None:\n',
                       'def validate_source_records(lines: list, source: str) -> None:\n    return\n'), SCHEMA_TEST)

    def test_remove_agy_secret_rescan(self):
        self.run_copy(("sessions_app.py", '            scan = await _run_bounded(_scan_segment, lines, version)',
                       '            scan = {"bad_lines": [], "canonical": lines} if source == "agy" else await _run_bounded(_scan_segment, lines, version)'),
                      STATE_TEST)

    def test_remove_agy_generation_replacement(self):
        self.run_copy(("sessions_app.py", 'if new_generation and existing is not None:',
                       'if new_generation and existing is not None and source != "agy":'), STATE_TEST)

    def test_remove_step_cursor(self):
        self.run_copy(("sessions_app.py", 'if agy_last_step_idx is not None:', 'if False:'), STATE_TEST)

    def test_remove_archive_incompleteness(self):
        self.run_copy(("sessions_app.py", '"archive_complete": source != "agy" and all_archived',
                       '"archive_complete": all_archived'), "Agy.test_agy_visible_messages_round_trip")


if __name__ == "__main__":
    unittest.main(verbosity=1)
