"""Enrichissement des IOC via l'API VirusTotal v3 (cache + mode hors ligne)."""
import ipaddress
import time

API = "https://www.virustotal.com/api/v3"


def is_private(value):
    try:
        ip = ipaddress.ip_address(value)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def _verdict(malicious, suspicious):
    if malicious > 0:
        return "malveillant"
    if suspicious > 0:
        return "suspect"
    return "aucune détection"


class VirusTotal:
    def __init__(self, api_key=None, cache=None, offline=False, delay=15.0, session=None):
        self.api_key, self.cache, self.offline, self.delay = api_key, cache, offline, delay
        self.session = session
        self._last_call = 0.0

    def _result(self, ioc_type, value, status, source="none", **extra):
        res = {"ioc": value, "type": ioc_type, "status": status, "source": source,
               "malicious": 0, "suspicious": 0, "harmless": 0, "reputation": None,
               "verdict": "inconnu"}
        res.update(extra)
        return res

    def lookup(self, ioc_type, value):
        if ioc_type == "ip" and is_private(value):
            return self._result(ioc_type, value, "private", verdict="adresse interne (non interrogée)")
        key = "%s:%s" % (ioc_type, value)
        if self.cache:
            cached = self.cache.get(key)
            if cached:
                cached["source"] = "cache"
                return cached
        if self.offline:
            return self._result(ioc_type, value, "offline_miss", verdict="absent du cache (mode hors ligne)")
        if not self.api_key:
            return self._result(ioc_type, value, "no_key", verdict="clé API absente (VT_API_KEY)")
        return self._query(ioc_type, value, key)

    def _query(self, ioc_type, value, key):
        if self.session is None:
            import requests
            self.session = requests
        wait = self.delay - (time.time() - self._last_call)
        if wait > 0 and self._last_call:
            time.sleep(wait)
        endpoint = "ip_addresses" if ioc_type == "ip" else "domains"
        try:
            resp = self.session.get("%s/%s/%s" % (API, endpoint, value),
                                    headers={"x-apikey": self.api_key}, timeout=15)
        except Exception as exc:
            return self._result(ioc_type, value, "error", verdict="erreur réseau : %s" % exc)
        finally:
            self._last_call = time.time()
        if resp.status_code == 404:
            res = self._result(ioc_type, value, "not_found", "api", verdict="inconnu de VirusTotal")
        elif resp.status_code == 429:
            return self._result(ioc_type, value, "rate_limited", verdict="quota API dépassé")
        elif resp.status_code != 200:
            return self._result(ioc_type, value, "error", verdict="HTTP %d" % resp.status_code)
        else:
            attrs = resp.json().get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            mal, sus = stats.get("malicious", 0), stats.get("suspicious", 0)
            res = self._result(ioc_type, value, "ok", "api", malicious=mal, suspicious=sus,
                               harmless=stats.get("harmless", 0), reputation=attrs.get("reputation"),
                               verdict=_verdict(mal, sus))
        if self.cache:
            self.cache.set(key, res)
        return res
