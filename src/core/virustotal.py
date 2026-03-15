"""
VirusTotal API client - Free tier compliant.

Rules (enforced):
- Max 4 requests per minute PER API key
- Each IP → exactly one API only (round-robin; no duplicate lookups)
- Multiple keys = faster (4 req/min × N keys)
"""
import time
import threading
import requests

from ..config import load_api_keys, VT_REQUESTS_PER_MINUTE, VT_WINDOW_SECONDS, VT_TIMEOUT


class VirusTotalClient:
    """
    VirusTotal API client.
    - Multiple API keys, 4 requests/minute per key
    - Each IP → exactly one API (round-robin by index)
    """

    def __init__(self, api_keys=None):
        self.api_keys = api_keys or load_api_keys()
        self._request_times = {i: [] for i in range(len(self.api_keys))}
        self._locks = {i: threading.Lock() for i in range(len(self.api_keys))}

    def _wait_for_rate_limit(self, api_index: int) -> None:
        """VT Free: max 4 req/min per key. Blocks until a slot is free."""
        with self._locks[api_index]:
            now = time.time()
            times = [t for t in self._request_times[api_index] if now - t < VT_WINDOW_SECONDS]
            self._request_times[api_index] = times

            if len(times) >= VT_REQUESTS_PER_MINUTE:
                wait = times[0] + VT_WINDOW_SECONDS - time.time()
                if wait > 0:
                    time.sleep(wait)
                    self._request_times[api_index] = times[1:]

            self._request_times[api_index].append(time.time())

    def scan_ip(self, ip: str, api_index: int, threshold: int = 3) -> str:
        """
        Scan one IP with the given API key.
        Returns: 'CLEAN' | 'MALICIOUS' | 'SUSPICIOUS (N)' | 'RATE LIMITED' | 'UNKNOWN' | 'ERROR'
        """
        self._wait_for_rate_limit(api_index)
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
        headers = {"accept": "application/json", "x-apikey": self.api_keys[api_index]}

        try:
            resp = requests.get(url, headers=headers, timeout=VT_TIMEOUT)
            if resp.status_code == 200:
                stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
                total_mal = stats.get("malicious", 0)
                if total_mal >= threshold:
                    return "MALICIOUS"
                if total_mal > 0:
                    return f"SUSPICIOUS ({total_mal})"
                return "CLEAN"
            if resp.status_code == 204:
                return "RATE LIMITED"
            if resp.status_code == 404:
                return "UNKNOWN"
            return "ERROR"
        except Exception:
            return "ERROR"
