"""Lightweight async Gemini client using Google's OpenAI-compatible REST endpoint.

Uses ``httpx`` (already installed — zero extra dependencies) and exposes a
``client.chat.completions.create(**kwargs)`` interface matching ``AsyncGroq`` so
existing Investigation, Response, retry, tool-calling, and validation logic works
unchanged.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import SimpleNamespace
from typing import Any

import httpx

GEMINI_OPENAI_CHAT_URL = "https://generativelanguage.googleapis.com/v1beta/openai/chat/completions"


class GeminiAPIError(RuntimeError):
    """HTTP error raised by Gemini carrying ``status_code`` and ``response``."""

    def __init__(self, status_code: int, message: str, response: httpx.Response | None = None) -> None:
        super().__init__(f"Error code: {status_code} - {message}")
        self.status_code = status_code
        self.response = response


@dataclass
class _GeminiCompletions:
    api_key: str
    timeout: float = 30.0
    base_url: str = GEMINI_OPENAI_CHAT_URL

    async def create(
        self,
        *,
        model: str,
        messages: list[dict[str, Any]],
        temperature: float | None = None,
        max_tokens: int | None = None,
        response_format: dict[str, Any] | None = None,
        tools: list[dict[str, Any]] | None = None,
        tool_choice: Any | None = None,
        **_: Any,
    ) -> SimpleNamespace:
        payload: dict[str, Any] = {
            "model": model,
            "messages": messages,
        }
        if temperature is not None:
            payload["temperature"] = temperature
        if max_tokens is not None:
            payload["max_tokens"] = max_tokens
        if response_format is not None:
            payload["response_format"] = response_format
        if tools is not None:
            payload["tools"] = tools
        if tool_choice is not None:
            payload["tool_choice"] = tool_choice

        headers = {
            "Authorization": f"Bearer {self.api_key}",
            "Content-Type": "application/json",
        }
        async with httpx.AsyncClient(timeout=self.timeout) as client:
            resp = await client.post(self.base_url, headers=headers, json=payload)

        if resp.status_code >= 400:
            raise GeminiAPIError(resp.status_code, resp.text[:600], response=resp)

        data = resp.json()
        raw_choices = data.get("choices") or []
        choices: list[SimpleNamespace] = []
        for ch in raw_choices:
            raw_msg = ch.get("message") or {}
            raw_tcs = raw_msg.get("tool_calls") or []
            tcs = [
                SimpleNamespace(
                    id=tc.get("id", ""),
                    type=tc.get("type", "function"),
                    function=SimpleNamespace(
                        name=(tc.get("function") or {}).get("name", ""),
                        arguments=(tc.get("function") or {}).get("arguments", "{}"),
                    ),
                    extra_content=tc.get("extra_content"),
                )
                for tc in raw_tcs
            ]
            msg = SimpleNamespace(
                role=raw_msg.get("role", "assistant"),
                content=raw_msg.get("content"),
                reasoning=raw_msg.get("reasoning"),
                tool_calls=tcs if tcs else None,
                extra_content=raw_msg.get("extra_content"),
            )
            choices.append(SimpleNamespace(
                index=ch.get("index", 0),
                finish_reason=ch.get("finish_reason"),
                message=msg,
            ))

        raw_usage = data.get("usage") or {}
        usage = SimpleNamespace(
            prompt_tokens=int(raw_usage.get("prompt_tokens") or 0),
            completion_tokens=int(raw_usage.get("completion_tokens") or 0),
            total_tokens=int(raw_usage.get("total_tokens") or 0),
        )
        return SimpleNamespace(
            id=data.get("id", ""),
            model=data.get("model", model),
            choices=choices,
            usage=usage,
        )


class AsyncGeminiClient:
    """Drop-in minimal async wrapper matching ``AsyncGroq.chat.completions.create``."""

    def __init__(self, api_key: str, timeout: float = 30.0, max_retries: int = 0) -> None:
        self.api_key = api_key
        self.timeout = timeout
        self.max_retries = max_retries
        self.chat = SimpleNamespace(
            completions=_GeminiCompletions(api_key=api_key, timeout=timeout)
        )


def resolve_active_llm(
    *,
    llm_provider: str = "",
    gemini_api_key: str = "",
    gemini_model: str = "gemini-3.5-flash-lite",
    groq_api_key: str = "",
    groq_model: str = "openai/gpt-oss-20b",
) -> tuple[str, str, str]:
    """Return ``(provider, api_key, model)``. Prefers Gemini when its key is configured."""
    pref = (llm_provider or "").strip().lower()
    if pref == "gemini" or (pref != "groq" and gemini_api_key):
        return "gemini", gemini_api_key, (gemini_model or "gemini-3.5-flash-lite")
    if pref == "groq" or groq_api_key:
        return "groq", groq_api_key, (groq_model or "openai/gpt-oss-20b")
    return "gemini", "", (gemini_model or "gemini-3.5-flash-lite")
