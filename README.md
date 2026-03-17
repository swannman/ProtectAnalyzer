# ProtectAnalyzer

A command-line tool that connects to a [UniFi Protect](https://ui.com/camera-security) NVR, fetches camera snapshots and recent detection events, then uses Claude's vision capabilities to generate a home security status report.

## Features

- Connects to UniFi Protect NVR via the [uiprotect](https://github.com/uilibs/uiprotect) library
- Fetches live snapshots from all connected cameras
- Retrieves recent detection events (person, vehicle, animal, package, motion)
- Fetches thumbnails from person detection events
- Sends snapshots and event data to Claude for AI-powered security analysis
- Outputs a structured risk assessment with per-camera analysis and recommendations

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

Copy `.env.example` to `.env` and fill in your credentials:

```bash
cp .env.example .env
```

## Usage

```bash
python main.py
```

## Configuration

| Variable | Required | Description |
|---|---|---|
| `UFP_HOST` | Yes | IP or hostname of your UniFi Protect NVR |
| `UFP_PORT` | No | Port number (default: 443) |
| `UFP_USERNAME` | Yes | Local user account on the NVR |
| `UFP_PASSWORD` | Yes | Local user account password |
| `UFP_SSL_VERIFY` | No | Whether to verify SSL certificates (default: false) |
| `ANTHROPIC_API_KEY` | Yes | Anthropic API key for Claude vision analysis |
