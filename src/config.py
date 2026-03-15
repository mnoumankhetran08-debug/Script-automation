"""
Configuration: API keys, constants, and theme colors.
"""
import os
import json

# ─── Theme (Cyber Security Dark) ────────────────────────────────────────────
THEME = {
    "bg_color": "#0a0e1a",
    "fg_color": "#00ff9d",
    "accent_color": "#ff3333",
    "secondary_bg": "#1a1f2f",
    "text_color": "#e0e0e0",
}

# ─── VirusTotal Free Tier Limits (per API key) ───────────────────────────────
# Request rate: 4 lookups / min (strict - enforced per key)
# Daily: 500, Monthly: 15.5K (not enforced in code)
VT_REQUESTS_PER_MINUTE = 4
VT_WINDOW_SECONDS = 60
VT_TIMEOUT = 15

# ─── API Keys ───────────────────────────────────────────────────────────────
# Load from config.json only (single source of truth)
def load_api_keys():
    """Load API keys from config.json. Returns empty list if not found."""
    config_paths = [
        os.path.join(os.path.dirname(__file__), "..", "config.json"),
        os.path.join(os.path.dirname(__file__), "..", "config", "api_keys.json"),
    ]
    for path in config_paths:
        if os.path.isfile(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    keys = data.get("api_keys", data.get("virustotal_keys", []))
                    if keys:
                        return keys
            except (json.JSONDecodeError, IOError):
                pass
    return []  # No config.json - add api_keys to config.json
