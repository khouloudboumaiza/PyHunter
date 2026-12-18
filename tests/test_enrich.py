from pyhunter.enrich.cache import Cache
from pyhunter.enrich.virustotal import VirusTotal


class FakeResp:
    def __init__(self, code, body=None):
        self.status_code, self._body = code, body or {}

    def json(self):
        return self._body


class FakeSession:
    def __init__(self, resp):
        self.resp, self.calls = resp, 0

    def get(self, url, headers=None, timeout=None):
        self.calls += 1
        return self.resp


OK = FakeResp(200, {"data": {"attributes": {"reputation": -5,
      "last_analysis_stats": {"malicious": 7, "suspicious": 1, "harmless": 60}}}})


def test_private_ip_not_queried():
    s = FakeSession(OK)
    r = VirusTotal("key", Cache(":memory:"), session=s, delay=0).lookup("ip", "10.0.0.5")
    assert r["status"] == "private" and s.calls == 0


def test_api_then_cache():
    s, cache = FakeSession(OK), Cache(":memory:")
    vt = VirusTotal("key", cache, session=s, delay=0)
    first = vt.lookup("domain", "evil.com")
    second = vt.lookup("domain", "evil.com")
    assert first["source"] == "api" and first["verdict"] == "malveillant" and first["malicious"] == 7
    assert second["source"] == "cache" and s.calls == 1


def test_offline_uses_cache_only():
    s, cache = FakeSession(OK), Cache(":memory:")
    VirusTotal("key", cache, session=s, delay=0).lookup("domain", "evil.com")
    off = VirusTotal("key", cache, offline=True, session=s, delay=0)
    assert off.lookup("domain", "evil.com")["source"] == "cache"
    assert off.lookup("domain", "other.com")["status"] == "offline_miss"
    assert s.calls == 1


def test_no_api_key():
    assert VirusTotal(None, Cache(":memory:"), delay=0).lookup("domain", "x.com")["status"] == "no_key"


def test_not_found_is_cached():
    s, cache = FakeSession(FakeResp(404)), Cache(":memory:")
    vt = VirusTotal("key", cache, session=s, delay=0)
    vt.lookup("domain", "new.com"); vt.lookup("domain", "new.com")
    assert s.calls == 1


def test_rate_limited_not_cached():
    s, cache = FakeSession(FakeResp(429)), Cache(":memory:")
    vt = VirusTotal("key", cache, session=s, delay=0)
    assert vt.lookup("domain", "a.com")["status"] == "rate_limited"
    assert cache.get("domain:a.com") is None
