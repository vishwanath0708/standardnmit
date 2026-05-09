"""
VaultShield — Local Development Settings (SQLite + InMemory)
============================================================
Overrides for running locally without PostgreSQL/Redis.
Usage: DJANGO_SETTINGS_MODULE=vaultshield.settings_dev python manage.py runserver
"""

from vaultshield.settings import *  # noqa: F401, F403

# Use SQLite for local dev
DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.sqlite3",
        "NAME": BASE_DIR / "db.sqlite3",
    }
}

# In-memory channel layer (no Redis needed)
CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels.layers.InMemoryChannelLayer",
    }
}

# Disable Redis cache — use local memory
CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
    }
}

# Celery: run tasks synchronously in dev
CELERY_TASK_ALWAYS_EAGER = True
CELERY_TASK_EAGER_PROPAGATES = True

# Use verbose logging formatter instead of JSON (avoid needing pythonjsonlogger)
LOGGING["handlers"]["file"] = {
    "class": "logging.handlers.RotatingFileHandler",
    "filename": str(BASE_DIR / "logs" / "vaultshield.log"),
    "maxBytes": 50 * 1024 * 1024,
    "backupCount": 10,
    "formatter": "verbose",
}

DEBUG = True

# ── VaultShield Configuration ──
import os as _os
_PROTECTED_DIR = str(BASE_DIR / "protected")
_os.makedirs(_PROTECTED_DIR, exist_ok=True)

VAULTSHIELD = {
    "PROTECTED_DIRECTORIES": [_PROTECTED_DIR],
    "RISK_THRESHOLD_SOFT_BLOCK": 0.85,
    "RISK_THRESHOLD_HARD_KILL": 0.95,
    "CDP_DEBOUNCE_SECONDS": 2.0,
    "CDP_MAX_FILE_SIZE_MB": 500,
}

# Allow frontend (Vite on :3000) to call backend API without CORS issues
CORS_ALLOW_ALL_ORIGINS = True
CORS_ALLOW_CREDENTIALS = True

# Allow unauthenticated API access in dev (no JWT login required)
REST_FRAMEWORK = {
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.AllowAny",
    ],
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework.authentication.SessionAuthentication",
    ],
}
