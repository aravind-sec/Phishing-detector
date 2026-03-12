import os
import sys
from dotenv import load_dotenv

# Load .env from project root
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
load_dotenv(os.path.join(BASE_DIR, ".env"))

APP_NAME     = "PhishGuard"
APP_VERSION  = "1.0.0"

# Paths
DATABASE_PATH = os.path.join(BASE_DIR, "database", "users.db")
DB_PATH       = DATABASE_PATH  # alias used by db.py
REPORTS_DIR   = os.path.join(BASE_DIR, "reports")
MODEL_PATH    = os.path.join(BASE_DIR, "models", "phishing_model.pkl")
os.makedirs(REPORTS_DIR, exist_ok=True)

# API Keys
VIRUSTOTAL_API_KEY           = os.getenv("VIRUSTOTAL_API_KEY", "")
GOOGLE_SAFE_BROWSING_API_KEY = os.getenv("GSB_API_KEY", "")

# SMTP
SMTP_EMAIL    = os.getenv("SMTP_EMAIL", "")
SMTP_PASSWORD = os.getenv("SMTP_PASSWORD", "")

# Theme
THEME_BG     = "#0a0a0f"
THEME_ACCENT = "#00ff88"
THEME_DANGER = "#ff3366"
THEME_WARNING= "#ffaa00"
THEME_TEXT   = "#e0e0e0"
THEME_CARD   = "#12121a"
THEME_BORDER = "#1e1e2e"

THEME = {
    "bg":     THEME_BG,
    "fg":     THEME_TEXT,
    "accent": THEME_ACCENT,
}
