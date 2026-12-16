import json
from app.services.scanner import _extract_ffuf_records


def test_ffuf_json_results_are_normalized():
    output = json.dumps({"results": [{"url": "https://www.example.com/admin", "status": 200, "length": 123}]})
    rows = _extract_ffuf_records(output)
    assert len(rows) == 1
    assert rows[0]["url"] == "https://www.example.com/admin"
    assert rows[0]["status"] == 200
