# Pakistan IP Security Scanner

Scans Pakistan IPs via VirusTotal API with rate limiting (4 req/min per key).

## Project Structure

```
script develp/
├── main.py              # Entry point — run the app
├── requirements.txt
├── config.json          # Your API keys (create from config.example.json)
├── config.example.json  # Template for config.json
│
├── src/                 # Main package
│   ├── __init__.py
│   ├── config.py        # API keys, constants, theme
│   ├── app.py           # Main IPScannerApp
│   ├── core/            # Scanning logic
│   │   ├── virustotal.py   # VT API client + rate limiting
│   │   └── file_reader.py  # Read xlsx/csv/txt, filter Pakistan IPs
│   └── ui/              # UI components
│       ├── theme.py
│       └── widgets.py      # Progress bar, timer, button hover
│
├── scripts/
│   └── test_api_keys.py    # Test VirusTotal API keys
│
├── build.bat            # Build EXE
└── dist/                # PyInstaller output
```

## Run

```bash
pip install -r requirements.txt
python main.py
```

## Configuration

**Single config file:** All scripts use `config.json` for API keys.

1. Copy `config.example.json` to `config.json`
2. Add your VirusTotal API keys to `config.json`:

```json
{
  "api_keys": [
    "key1...",
    "key2...",
    "key3..."
  ]
}
```

Run `python scripts/test_api_keys.py` to verify your keys.

## VirusTotal Free Tier

- 4 requests/minute per API key
- Each IP → exactly one API (no duplicate lookups)
- Use multiple keys to speed up scanning
"# Script-automation" 
