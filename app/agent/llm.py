"""Provider-agnostic LLM client supporting local Ollama (qwen3.5:4b), Google Gemini, and offline CI mock."""
from __future__ import annotations

import json
import re
from typing import Any

import httpx

from app.config import Settings


class LLMError(RuntimeError):
    """Raised when an LLM provider call fails or returns unparseable output."""


class LLMClient:
    """Unified JSON-mode LLM client with pinned reproducibility params and token accounting."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.provider = settings.llm_provider
        self.model = settings.active_model()
        self.resolved_model = self.model

        self.prompt_tokens = 0
        self.completion_tokens = 0
        self.total_tokens = 0
        self.llm_calls = 0
        self.external_services: list[str] = []

        if self.provider == "gemini":
            self.external_services.append("Google Gemini REST API (generativelanguage.googleapis.com)")
        elif self.provider == "ollama":
            self.external_services.append(f"Local Ollama ({settings.ollama_base_url})")
            self._maybe_resolve_ollama_model()
        elif self.provider == "mock":
            self.external_services.append("None (offline deterministic mock for tests/smoke-run)")
        else:
            raise ValueError(f"Unsupported LLM_PROVIDER: {self.provider!r}. Use 'ollama', 'gemini', or 'mock'.")

    def _maybe_resolve_ollama_model(self) -> None:
        """If user sets OLLAMA_MODEL=qwen3.5 and Ollama has qwen3.5:4b, resolve exact tag."""
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.settings.ollama_base_url}/api/tags")
                if resp.status_code != 200:
                    return
                models = [m.get("name", "") for m in resp.json().get("models", []) if m.get("name")]
                if self.model in models:
                    self.resolved_model = self.model
                    return
                # Prefix match (e.g. "qwen3.5" -> "qwen3.5:4b")
                for name in models:
                    if name.split(":")[0].lower() == self.model.lower() or self.model.lower() in name.lower():
                        self.resolved_model = name
                        return
        except Exception:
            # Ollama may be started right before the run; fail lazily on invoke.
            pass

    def check_health(self) -> dict[str, Any]:
        if self.provider == "mock":
            return {"ok": True, "provider": "mock", "model": self.resolved_model, "note": "Offline mock mode active"}
        if self.provider == "gemini":
            ok = bool(self.settings.gemini_api_key)
            return {
                "ok": ok,
                "provider": "gemini",
                "model": self.resolved_model,
                "note": "API key configured" if ok else "GEMINI_API_KEY is missing in .env",
            }
        # Ollama check
        try:
            with httpx.Client(timeout=3.0) as client:
                resp = client.get(f"{self.settings.ollama_base_url}/api/tags")
                if resp.status_code != 200:
                    return {"ok": False, "provider": "ollama", "model": self.resolved_model, "note": f"HTTP {resp.status_code}"}
                names = [m.get("name", "") for m in resp.json().get("models", [])]
                self._maybe_resolve_ollama_model()
                found = self.resolved_model in names or any(self.model.lower() in n.lower() for n in names)
                return {
                    "ok": found,
                    "provider": "ollama",
                    "model": self.resolved_model,
                    "available_models": names,
                    "note": "Connected to local Ollama" if found else f"Model '{self.model}' not found in Ollama",
                }
        except Exception as exc:
            return {
                "ok": False,
                "provider": "ollama",
                "model": self.resolved_model,
                "note": f"Cannot reach Ollama at {self.settings.ollama_base_url}: {exc}",
            }

    def generate_json(self, system_prompt: str, user_prompt: str, stage: str = "") -> dict[str, Any]:
        """Call the configured LLM and parse a strict JSON object response."""
        if self.provider == "mock":
            raise LLMError("Mock provider uses deterministic stage handler directly.")

        last_err: Exception | None = None
        prompt_to_send = user_prompt
        for attempt in range(2):
            try:
                if self.provider == "ollama":
                    raw = self._call_ollama(system_prompt, prompt_to_send)
                else:
                    raw = self._call_gemini(system_prompt, prompt_to_send)
                return self._parse_json_object(raw)
            except Exception as exc:
                last_err = exc
                prompt_to_send = (
                    user_prompt
                    + f"\n\nPREVIOUS OUTPUT ERROR ({stage}): {exc}. "
                    "Return ONLY a single valid JSON object with no markdown commentary."
                )
        raise LLMError(f"LLM failed at stage '{stage}' after 2 attempts: {last_err}")

    def _call_ollama(self, system_prompt: str, user_prompt: str) -> str:
        self.llm_calls += 1
        payload: dict[str, Any] = {
            "model": self.resolved_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt},
            ],
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.settings.temperature,
                "seed": self.settings.seed,
                "num_ctx": 16384,
            },
        }
        # Disable extended thinking tokens on Qwen3/3.5 models for faster, stricter JSON responses.
        if "qwen3" in self.resolved_model.lower():
            payload["think"] = False
        try:
            with httpx.Client(timeout=180.0) as client:
                resp = client.post(f"{self.settings.ollama_base_url}/api/chat", json=payload)
                if resp.status_code == 400 and "think" in payload:
                    payload.pop("think", None)
                    resp = client.post(f"{self.settings.ollama_base_url}/api/chat", json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            raise LLMError(f"Ollama request failed ({self.resolved_model}): {exc}") from exc

        pt = int(data.get("prompt_eval_count") or 0)
        ct = int(data.get("eval_count") or 0)
        self.prompt_tokens += pt
        self.completion_tokens += ct
        self.total_tokens += pt + ct
        return str(data.get("message", {}).get("content", ""))

    def _call_gemini(self, system_prompt: str, user_prompt: str) -> str:
        if not self.settings.gemini_api_key:
            raise LLMError("GEMINI_API_KEY is not set. Add it to .env or switch LLM_PROVIDER=ollama.")
        self.llm_calls += 1
        url = (
            f"https://generativelanguage.googleapis.com/v1beta/models/"
            f"{self.resolved_model}:generateContent?key={self.settings.gemini_api_key}"
        )
        payload = {
            "system_instruction": {"parts": [{"text": system_prompt}]},
            "contents": [{"role": "user", "parts": [{"text": user_prompt}]}],
            "generationConfig": {
                "temperature": self.settings.temperature,
                "seed": self.settings.seed,
                "responseMimeType": "application/json",
            },
        }
        try:
            with httpx.Client(timeout=120.0) as client:
                resp = client.post(url, json=payload)
                resp.raise_for_status()
                data = resp.json()
        except Exception as exc:
            safe_msg = str(exc).replace(self.settings.gemini_api_key, "[REDACTED_GEMINI_KEY]")
            raise LLMError(f"Gemini request failed ({self.resolved_model}): {safe_msg}") from None

        usage = data.get("usageMetadata", {})
        pt = int(usage.get("promptTokenCount") or 0)
        ct = int(usage.get("candidatesTokenCount") or 0)
        self.prompt_tokens += pt
        self.completion_tokens += ct
        self.total_tokens += int(usage.get("totalTokenCount") or (pt + ct))

        candidates = data.get("candidates", [])
        if not candidates:
            raise LLMError("Gemini returned no candidates.")
        parts = candidates[0].get("content", {}).get("parts", [])
        return "".join(str(p.get("text", "")) for p in parts)

    @staticmethod
    def _parse_json_object(raw: str) -> dict[str, Any]:
        text = raw.strip()
        if not text:
            raise ValueError("Empty response from LLM.")
        # Strip markdown fences if present
        text = re.sub(r"^```(?:json)?\s*", "", text, flags=re.IGNORECASE)
        text = re.sub(r"\s*```$", "", text)
        try:
            obj = json.loads(text)
            if isinstance(obj, dict):
                return obj
        except json.JSONDecodeError:
            pass
        # Fallback: extract first outermost {...} block
        start = text.find("{")
        end = text.rfind("}")
        if start != -1 and end > start:
            obj = json.loads(text[start : end + 1])
            if isinstance(obj, dict):
                return obj
        raise ValueError(f"Could not parse JSON object from LLM output: {text[:200]}")
