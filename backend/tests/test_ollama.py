from types import SimpleNamespace

import pytest

from app.agents import investigation
from app.agents.investigation import extract_json


def test_extract_json_plain():
    report = extract_json('{"summary":"test","confidence":75}')
    assert report["summary"] == "test"
    assert report["confidence"] == 75


def test_extract_json_fenced():
    report = extract_json('```json\n{"summary":"test","confidence":75}\n```')
    assert report["summary"] == "test"


@pytest.mark.asyncio
async def test_investigate_reports_missing_provider(monkeypatch):
    monkeypatch.setattr(
        investigation,
        "get_settings",
        lambda: SimpleNamespace(
            ollama_api_key="",
            ollama_base_url="https://example.invalid/v1",
            gemini_api_key="",
            groq_api_key="",
        ),
    )

    with pytest.raises(RuntimeError, match="no AI provider is configured"):
        await investigation.investigate({"events": []})
