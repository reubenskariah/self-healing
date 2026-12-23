"""Configuration and reproducibility settings."""
from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field
from pathlib import Path

from dotenv import load_dotenv

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / ".env")


@dataclass(frozen=True)
class Settings:
    llm_provider: str = field(default_factory=lambda: os.getenv("LLM_PROVIDER", "ollama").strip().lower())
    ollama_base_url: str = field(default_factory=lambda: os.getenv("OLLAMA_BASE_URL", "http://localhost:11434").rstrip("/"))
    ollama_model: str = field(default_factory=lambda: os.getenv("OLLAMA_MODEL", "qwen3.5:4b").strip())
    gemini_api_key: str = field(default_factory=lambda: os.getenv("GEMINI_API_KEY", "").strip())
    gemini_model: str = field(default_factory=lambda: os.getenv("GEMINI_MODEL", "gemini-2.5-flash").strip())

    temperature: float = field(default_factory=lambda: float(os.getenv("LLM_TEMPERATURE", "0.0")))
    seed: int = field(default_factory=lambda: int(os.getenv("LLM_SEED", "42")))
    max_wall_seconds: int = field(default_factory=lambda: int(os.getenv("MAX_WALL_SECONDS", "900")))
    max_tool_calls: int = field(default_factory=lambda: int(os.getenv("MAX_TOOL_CALLS", "60")))
    max_loops: int = field(default_factory=lambda: int(os.getenv("MAX_LOOPS", "2")))
    max_tokens: int = field(default_factory=lambda: int(os.getenv("MAX_TOKENS", "120000")))

    bundles_dir: Path = field(default_factory=lambda: BASE_DIR / os.getenv("BUNDLES_DIR", "bundles"))
    outputs_dir: Path = field(default_factory=lambda: BASE_DIR / os.getenv("OUTPUTS_DIR", "outputs"))
    playbooks_dir: Path = field(default_factory=lambda: BASE_DIR / os.getenv("PLAYBOOKS_DIR", "app/playbooks"))
    prompts_dir: Path = field(default_factory=lambda: BASE_DIR / "app" / "agent" / "prompts")

    def active_model(self) -> str:
        if self.llm_provider == "gemini":
            return self.gemini_model
        if self.llm_provider == "ollama":
            return self.ollama_model
        return "deterministic-local-mock"


def hash_directory(directory: Path, pattern: str = "*") -> str:
    """Compute a deterministic SHA-256 fingerprint over files in a directory."""
    if not directory.exists():
        return "none"
    hasher = hashlib.sha256()
    for path in sorted(directory.glob(pattern)):
        if path.is_file():
            hasher.update(path.name.encode("utf-8"))
            hasher.update(b"\0")
            hasher.update(path.read_bytes())
            hasher.update(b"\0")
    return hasher.hexdigest()[:16]


def get_settings() -> Settings:
    return Settings()
