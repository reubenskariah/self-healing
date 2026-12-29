"""Offline read-only syntax & minimal-diff validator for proposed patches (never applies changes)."""
from __future__ import annotations

import ast
import json
import re

import yaml

from app.schemas.package import PatchValidation


def _parse_unified_diff(diff_text: str) -> tuple[list[str], int, int, str]:
    """Extract files touched, added lines, removed lines, and reconstructed snippet."""
    files: list[str] = []
    added = 0
    removed = 0
    reconstructed: list[str] = []
    for line in diff_text.splitlines():
        if line.startswith("+++ ") or line.startswith("--- "):
            target = line[4:].strip()
            if target and target != "/dev/null":
                clean = re.sub(r"^[ab]/", "", target)
                if clean not in files:
                    files.append(clean)
            continue
        if line.startswith("@@") or line.startswith("diff --git") or line.startswith("index "):
            continue
        if line.startswith("+"):
            added += 1
            reconstructed.append(line[1:])
        elif line.startswith("-"):
            removed += 1
        elif line.startswith(" "):
            reconstructed.append(line[1:])
    return files, added, removed, "\n".join(reconstructed)


def _apply_unified_diff_in_memory(original: str, diff_text: str) -> tuple[str | None, list[str]]:
    """Apply a unified diff strictly in memory for syntax validation. Never touches disk."""
    orig_lines = original.splitlines()
    hunk_header = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")
    hunks: list[tuple[int, list[str]]] = []
    cur_start: int | None = None
    cur_lines: list[str] = []

    for line in diff_text.splitlines():
        m = hunk_header.match(line)
        if m:
            if cur_start is not None:
                hunks.append((cur_start, cur_lines))
            cur_start = max(0, int(m.group(1)) - 1)
            cur_lines = []
            continue
        if line.startswith(("--- ", "+++ ", "diff --git", "index ")):
            continue
        if cur_start is not None and line[:1] in {" ", "+", "-"}:
            cur_lines.append(line)
    if cur_start is not None:
        hunks.append((cur_start, cur_lines))

    if not hunks:
        return None, []

    result = list(orig_lines)
    offset = 0
    notes: list[str] = []
    for start_idx, lines in hunks:
        expected = [ln[1:] for ln in lines if ln.startswith((" ", "-"))]
        replacement = [ln[1:] for ln in lines if ln.startswith((" ", "+"))]
        idx = start_idx + offset
        # Try exact position first; fall back to searching for the removed/context lines.
        if result[idx : idx + len(expected)] == expected:
            result[idx : idx + len(expected)] = replacement
            offset += len(replacement) - len(expected)
            continue
        found = -1
        if expected:
            for probe in range(len(result) - len(expected) + 1):
                if result[probe : probe + len(expected)] == expected:
                    found = probe
                    break
        if found != -1:
            result[found : found + len(expected)] = replacement
            offset += len(replacement) - len(expected)
        else:
            notes.append(f"Hunk at line {start_idx + 1} did not match original file context exactly.")
            return None, notes
    return "\n".join(result), notes


def _check_sql_syntax(sql: str) -> tuple[str, bool, list[str]]:
    try:
        import sqlglot  # type: ignore

        sqlglot.parse(sql)
        return "sqlglot", True, []
    except ImportError:
        errors: list[str] = []
        if sql.count("(") != sql.count(")"):
            errors.append("Unbalanced parentheses in SQL snippet.")
        if sql.count("'") % 2 != 0:
            errors.append("Unclosed single quote in SQL snippet.")
        return "sql_heuristic", len(errors) == 0, errors
    except Exception as exc:
        return "sqlglot", False, [str(exc)[:200]]


def validate_proposed_patch(
    proposed_diff: str,
    target_file: str,
    downstream_components: list[str] | None = None,
    original_content: str | None = None,
) -> PatchValidation:
    """Validate syntax and minimality of a proposed patch strictly offline (in memory only)."""
    if not proposed_diff or not proposed_diff.strip():
        return PatchValidation(
            validator_used="none",
            syntax_valid=None,
            errors=[],
            lines_added=0,
            lines_removed=0,
            minimal_diff_ok=True,
            files_touched=[target_file] if target_file else [],
            blast_radius_overlap=downstream_components[:5] if downstream_components else [],
            status_label="ADVISORY ONLY — NO PATCH GENERATED / NOT APPLIED",
        )

    files, added, removed, snippet = _parse_unified_diff(proposed_diff)
    if not files and target_file:
        files = [target_file]
    if added == 0 and removed == 0:
        snippet = proposed_diff
        added = len([l for l in proposed_diff.splitlines() if l.strip()])

    # If the original file is available in read-only repo_files, apply hunks purely in memory
    # so syntax checks run against the full resulting file rather than a partial hunk.
    hunk_notes: list[str] = []
    if original_content is not None and (added > 0 or removed > 0):
        patched_full, hunk_notes = _apply_unified_diff_in_memory(original_content, proposed_diff)
        if patched_full is not None:
            snippet = patched_full

    ext = (target_file or (files[0] if files else "")).lower()
    validator = "text_diff"
    valid: bool | None = True
    errors: list[str] = list(hunk_notes)

    try:
        if ext.endswith(".py"):
            validator = "python_ast"
            ast.parse(snippet)
        elif ext.endswith((".yaml", ".yml")):
            validator = "yaml_safe_load"
            yaml.safe_load(snippet)
        elif ext.endswith(".json"):
            validator = "json_loads"
            json.loads(snippet)
        elif ext.endswith(".sql"):
            validator, valid, sql_errors = _check_sql_syntax(snippet)
            errors.extend(sql_errors)
        else:
            validator = "diff_structure"
            valid = True
    except Exception as exc:
        valid = False
        errors.append(str(exc)[:240])

    # Minimal diff heuristic: <= 40 changed lines and <= 3 files.
    minimal_ok = (added + removed) <= 40 and len(files) <= 3
    status_label = (
        "SYNTAX VALID — PROPOSED, NOT APPLIED"
        if valid is True
        else ("SYNTAX WARNING — REVIEW BEFORE APPLYING (NOT APPLIED)" if valid is False else "PROPOSED — NOT APPLIED")
    )

    return PatchValidation(
        validator_used=validator,
        syntax_valid=valid,
        errors=errors,
        lines_added=added,
        lines_removed=removed,
        minimal_diff_ok=minimal_ok,
        files_touched=files,
        blast_radius_overlap=downstream_components[:6] if downstream_components else [],
        status_label=status_label,
    )
