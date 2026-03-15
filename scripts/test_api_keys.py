#!/usr/bin/env python3
"""Test VirusTotal API keys for validity."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import requests
from src.config import load_api_keys


def main():
    keys = load_api_keys()
    print("TESTING VIRUSTOTAL API KEYS...")
    print("=" * 50)

    for i, key in enumerate(keys, 1):
        url = "https://www.virustotal.com/api/v3/ip_addresses/8.8.8.8"
        headers = {"x-apikey": key}
        try:
            resp = requests.get(url, headers=headers, timeout=10)
            if resp.status_code == 200:
                print(f"[OK] Key {i}: VALID - ...{key[-4:]}")
            elif resp.status_code == 204:
                print(f"[!] Key {i}: RATE LIMITED - ...{key[-4:]}")
            elif resp.status_code in (401, 403):
                print(f"[X] Key {i}: INVALID/EXPIRED - ...{key[-4:]}")
            elif resp.status_code == 429:
                print(f"[!] Key {i}: QUOTA EXCEEDED - ...{key[-4:]}")
            else:
                print(f"[?] Key {i}: UNKNOWN ({resp.status_code}) - ...{key[-4:]}")
        except requests.exceptions.ConnectionError:
            print(f"[X] Key {i}: NETWORK ERROR - Check internet")
        except Exception as e:
            print(f"[X] Key {i}: ERROR - {str(e)[:40]}")

    print("=" * 50)


if __name__ == "__main__":
    main()
