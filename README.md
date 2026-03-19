# SecureEye — Biometric Security Audit Platform

A web-based penetration testing dashboard with Face ID authentication.

## Quick Start (Windows)

1. Double-click `START.bat`
2. Open http://localhost:8000 in your browser
3. Register an account → set up Face ID → start scanning!

## Manual Start

```bash
cd backend
pip install -r ../requirements.txt
python main.py
```

Then open http://localhost:8000

## Features
- Face ID biometric login (webcam)
- Username + password authentication
- Port scanner (nmap + socket fallback)
- Vulnerability assessment (20+ CVE checks)
- Risk scoring (0-100)
- PDF audit report export
- Dashboard with charts
- Full scan history
- Light / Dark theme toggle

## Project Structure
```
secureeye/
├── START.bat          ← double-click to run on Windows
├── requirements.txt
├── frontend/
│   └── index.html     ← entire web UI (one file)
└── backend/
    ├── main.py        ← FastAPI server
    ├── auth.py        ← login + Face ID
    ├── database.py    ← SQLite storage
    ├── scanner.py     ← port scanner + vuln checker
    └── reporter.py    ← PDF report generator
```

## Legal Notice
Only scan systems you own or have written authorization to test.
