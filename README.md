# ⬡ PhishGuard — Phishing Detection Tool

A local desktop application built to detect potentially malicious and phishing URLs using **heuristic analysis and external threat intelligence APIs**.

**PhishGuard** combines rule-based URL analysis with services such as **VirusTotal** and **Google Safe Browsing** to identify suspicious indicators and provide a clearer risk assessment.

Built as a hands-on cybersecurity project to explore **phishing detection, URL analysis, threat intelligence, and security automation**.

## Setup

### Requirements

* Python 3.10+
* No external packages required for core functionality

### Run

```bash
cd phishing_detector
python main.py
```

### Configure API Keys

API integrations are optional but recommended. Edit `config/settings.py`:

```python
VIRUSTOTAL_API_KEY = "your_key"
GOOGLE_SAFE_BROWSING_API_KEY = "your_key"
SMTP_EMAIL = "your_email@gmail.com"
SMTP_PASSWORD = "your_app_password"
```

You can also configure the API keys using environment variables:

```bash
export VIRUSTOTAL_API_KEY=your_key
export GSB_API_KEY=your_key
python main.py
```

## Detection Layers

| Layer                   | Method                                   | Works Offline?     |
| ----------------------- | ---------------------------------------- | ------------------ |
| 🔍 Heuristics           | Rule-based URL analysis                  | ✅ Yes              |
| 🛡️ VirusTotal          | Threat intelligence and AV engine checks | ❌ API key required |
| 🌐 Google Safe Browsing | Google's threat intelligence database    | ❌ API key required |

## Features

* 🔍 Heuristic-based phishing URL detection
* 🛡️ VirusTotal and Google Safe Browsing integration
* 📊 Risk scoring, confidence analysis, and scan history
* 📄 Automated security report generation
* 📧 Gmail-based report delivery
* 🗄️ SQLite-based user authentication
* 💻 Local desktop application interface

## Project Structure

```text
phishing_detector/
├── main.py
├── config/
│   └── settings.py
├── gui/
│   ├── login_window.py
│   └── main_window.py
├── app/
│   ├── analyzer/
│   │   ├── heuristics.py
│   │   ├── api_checker.py
│   │   └── scanner.py
│   ├── auth/
│   │   └── db.py
│   └── utils/
│       ├── report_generator.py
│       └── email_sender.py
├── database/
│   └── users.db
└── reports/
```

## Educational Use

This project was developed for **educational and cybersecurity learning purposes**, focusing on understanding phishing detection techniques, URL analysis, threat intelligence APIs, and security automation.
