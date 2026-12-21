from app.agents.investigation import extract_json


def test_extract_json_plain():
    report = extract_json('{"summary":"test","confidence":75}')
    assert report["summary"] == "test"
    assert report["confidence"] == 75


def test_extract_json_fenced():
    report = extract_json('```json\n{"summary":"test","confidence":75}\n```')
    assert report["summary"] == "test"
