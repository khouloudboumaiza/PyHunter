from pyhunter.soar import build_payload, send_webhook


class FakeResp:
    def __init__(self, code):
        self.status_code = code


class FakeSession:
    def __init__(self, resp=None, raise_exc=None):
        self.resp, self.raise_exc, self.calls = resp, raise_exc, []

    def post(self, url, json=None, timeout=None):
        self.calls.append((url, json, timeout))
        if self.raise_exc:
            raise self.raise_exc
        return self.resp


def _report():
    return {"generated_at": "2026-11-16T00:00:00Z",
            "summary": {"alerts": 1, "by_severity": {"critique": 1}, "iocs": 1},
            "alerts": [{"alert_id": "BF-001-x-1", "rule_id": "BF-001", "titre": "Brute force SSH",
                        "severite": "critique", "attack": "T1110", "src_ip": "1.2.3.4",
                        "start_iso": "2026-11-16T00:00:00Z", "end_iso": "2026-11-16T00:01:00Z",
                        "iocs": [{"type": "ip", "value": "1.2.3.4"}], "note": ""}]}


def test_payload_shape():
    payload = build_payload(_report())
    assert payload["source"] == "PyHunter" and len(payload["alerts"]) == 1
    assert payload["alerts"][0]["rule_id"] == "BF-001"


def test_webhook_success():
    s = FakeSession(FakeResp(200))
    result = send_webhook(_report(), "https://example.com/hook", session=s)
    assert result == {"sent": True, "status": "ok", "http_code": 200, "alerts_sent": 1}
    assert s.calls[0][0] == "https://example.com/hook"


def test_webhook_http_error():
    s = FakeSession(FakeResp(500))
    result = send_webhook(_report(), "https://example.com/hook", session=s)
    assert result["sent"] is False and result["status"] == "http_error"


def test_webhook_connection_error_does_not_raise():
    s = FakeSession(raise_exc=ConnectionError("refused"))
    result = send_webhook(_report(), "https://example.com/hook", session=s)
    assert result["sent"] is False and result["status"] == "error" and "refused" in result["detail"]
