from types import SimpleNamespace

import pytest

from app.agents import investigation
from app.agents.investigation import extract_json


def test_extract_json_plain():
    report = extract_json('{"summary":"test","confidence":75}')
    assert report["summary"] == "test"


def test_extract_json_fenced():
    report = extract_json('```json\n{"summary":"test","confidence":75}\n```')
    assert report["summary"] == "test"


@pytest.mark.asyncio
async def test_investigate_reports_missing_groq_key(monkeypatch):
    monkeypatch.setattr(
        investigation,
        "get_settings",
        lambda: SimpleNamespace(groq_api_key="", groq_model="openai/gpt-oss-20b", groq_timeout_seconds=45),
    )

    with pytest.raises(RuntimeError, match="GROQ_API_KEY is not configured"):
        await investigation.investigate({"events": []})
