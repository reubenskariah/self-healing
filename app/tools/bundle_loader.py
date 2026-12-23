"""Incident bundle loader supporting JSON files and optional modular bundle folders."""
from __future__ import annotations

import json
from pathlib import Path

from app.schemas.bundle import IncidentBundle


def load_bundle(bundle_path: str | Path) -> IncidentBundle:
    """Load an IncidentBundle from a JSON file or a folder containing bundle.json."""
    path = Path(bundle_path)
    if path.is_dir():
        candidate = path / "bundle.json"
        if not candidate.exists():
            raise FileNotFoundError(f"No bundle.json found in directory: {path}")
        path = candidate
    if not path.exists():
        raise FileNotFoundError(f"Incident bundle not found: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    return IncidentBundle.model_validate(data)


def list_available_bundles(bundles_dir: Path) -> list[dict[str, str]]:
    """Return metadata summary of all bundles in bundles_dir without reading eval_notes."""
    results: list[dict[str, str]] = []
    if not bundles_dir.exists():
        return results
    for path in sorted(bundles_dir.glob("*.json")):
        try:
            raw = json.loads(path.read_text(encoding="utf-8"))
            results.append(
                {
                    "bundle_id": str(raw.get("bundle_id", path.stem)),
                    "title": str(raw.get("title", path.stem)),
                    "description": str(raw.get("description", "")),
                    "triggered_at": str(raw.get("triggered_at", "")),
                    "file": str(path),
                    "alert_count": str(len(raw.get("alerts", []))),
                }
            )
        except Exception:
            continue
    return results
