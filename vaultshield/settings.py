"""
VaultShield — Production Django Settings
=========================================
Ransomware detection, prevention, and file recovery platform.
"""

import os
from datetime import timedelta
from pathlib import Path

# ═══════════════════════════════════════════════════════════════
# BASE CONFIGURATION
# ═══════════════════════════════════════════════════════════════

BASE_DIR = Path(__file__).resolve().parent.parent

SECRET_KEY = os.environ.get(
    "SECRET_KEY",
    "django-insecure-dev-key-change-in-production-immediately",
)

DEBUG = os.environ.get("DEBUG", "true").lower() in ("true", "1", "yes")

ALLOWED_HOSTS = os.environ.get("ALLOWED_HOSTS", "*").split(",")

# ═══════════════════════════════════════════════════════════════
# INSTALLED APPS
# ═══════════════════════════════════════════════════════════════

INSTALLED_APPS = [
    # Django core
    "daphne",
    "django.contrib.admin",
    "django.contrib.auth",
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.messages",
    "django.contrib.staticfiles",
    # Third party
    "rest_framework",
    "corsheaders",
    "channels",
    "django_filters",
    "drf_spectacular",
    "django_celery_beat",
    # VaultShield apps
    "apps.threat_engine",
    "apps.dag_vault",
    "apps.dag_chain",
    "apps.p2p_mesh",
    "apps.orchestrator",
]

# ═══════════════════════════════════════════════════════════════
# MIDDLEWARE
# ═══════════════════════════════════════════════════════════════

MIDDLEWARE = [
    "corsheaders.middleware.CorsMiddleware",
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
    "django.contrib.messages.middleware.MessageMiddleware",
    "django.middleware.clickjacking.XFrameOptionsMiddleware",
]

ROOT_URLCONF = "vaultshield.urls"

TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [BASE_DIR / "templates"],
        "APP_DIRS": True,
        "OPTIONS": {
            "context_processors": [
                "django.template.context_processors.debug",
                "django.template.context_processors.request",
                "django.contrib.auth.context_processors.auth",
                "django.contrib.messages.context_processors.messages",
            ],
        },
    },
]

WSGI_APPLICATION = "vaultshield.wsgi.application"
ASGI_APPLICATION = "vaultshield.asgi.application"

# ═══════════════════════════════════════════════════════════════
# DATABASE — PostgreSQL for metadata
# ═══════════════════════════════════════════════════════════════

DATABASES = {
    "default": {
        "ENGINE": "django.db.backends.postgresql",
        "NAME": os.environ.get("POSTGRES_DB", "vaultshield"),
        "USER": os.environ.get("POSTGRES_USER", "vaultshield"),
        "PASSWORD": os.environ.get("POSTGRES_PASSWORD", "vaultshield_secret"),
        "HOST": os.environ.get("POSTGRES_HOST", "localhost"),
        "PORT": os.environ.get("POSTGRES_PORT", "5432"),
        "CONN_MAX_AGE": 600,
        "OPTIONS": {
            "connect_timeout": 10,
        },
    }
}

# ═══════════════════════════════════════════════════════════════
# CACHE & CHANNELS — Redis
# ═══════════════════════════════════════════════════════════════

REDIS_URL = os.environ.get("REDIS_URL", "redis://localhost:6379/0")

CACHES = {
    "default": {
        "BACKEND": "django.core.cache.backends.redis.RedisCache",
        "LOCATION": REDIS_URL,
        "TIMEOUT": 300,
        "OPTIONS": {
            "db": 0,
        },
    }
}

CHANNEL_LAYERS = {
    "default": {
        "BACKEND": "channels_redis.core.RedisChannelLayer",
        "CONFIG": {
            "hosts": [os.environ.get("REDIS_URL", "redis://localhost:6379/0")],
            "capacity": 1500,
            "expiry": 60,
        },
    },
}

# ═══════════════════════════════════════════════════════════════
# CELERY — Async task queue
# ═══════════════════════════════════════════════════════════════

CELERY_BROKER_URL = os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/1")
CELERY_RESULT_BACKEND = os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/2")
CELERY_ACCEPT_CONTENT = ["json"]
CELERY_TASK_SERIALIZER = "json"
CELERY_RESULT_SERIALIZER = "json"
CELERY_TIMEZONE = "UTC"
CELERY_TASK_TRACK_STARTED = True
CELERY_TASK_TIME_LIMIT = 3600
CELERY_TASK_SOFT_TIME_LIMIT = 3300
CELERY_WORKER_PREFETCH_MULTIPLIER = 1
CELERY_TASK_ROUTES = {
    "apps.threat_engine.tasks.*": {"queue": "threats"},
    "apps.dag_vault.tasks.*": {"queue": "snapshots"},
    "apps.orchestrator.tasks.*": {"queue": "default"},
}

# ═══════════════════════════════════════════════════════════════
# DJANGO REST FRAMEWORK
# ═══════════════════════════════════════════════════════════════

REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": [
        "rest_framework_simplejwt.authentication.JWTAuthentication",
        "rest_framework.authentication.SessionAuthentication",
    ],
    "DEFAULT_PERMISSION_CLASSES": [
        "rest_framework.permissions.IsAuthenticated",
    ],
    "DEFAULT_FILTER_BACKENDS": [
        "django_filters.rest_framework.DjangoFilterBackend",
        "rest_framework.filters.SearchFilter",
        "rest_framework.filters.OrderingFilter",
    ],
    "DEFAULT_PAGINATION_CLASS": "rest_framework.pagination.PageNumberPagination",
    "PAGE_SIZE": 50,
    "DEFAULT_SCHEMA_CLASS": "drf_spectacular.openapi.AutoSchema",
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {
        "anon": "10000/hour",
        "user": "10000/hour",
    },
    "EXCEPTION_HANDLER": "rest_framework.views.exception_handler",
}

# ═══════════════════════════════════════════════════════════════
# JWT SETTINGS
# ═══════════════════════════════════════════════════════════════

SIMPLE_JWT = {
    "ACCESS_TOKEN_LIFETIME": timedelta(minutes=30),
    "REFRESH_TOKEN_LIFETIME": timedelta(days=7),
    "ROTATE_REFRESH_TOKENS": True,
    "BLACKLIST_AFTER_ROTATION": True,
    "ALGORITHM": "HS256",
    "SIGNING_KEY": SECRET_KEY,
    "AUTH_HEADER_TYPES": ("Bearer",),
}

# ═══════════════════════════════════════════════════════════════
# DRF SPECTACULAR (OpenAPI 3.0)
# ═══════════════════════════════════════════════════════════════

SPECTACULAR_SETTINGS = {
    "TITLE": "VaultShield API",
    "DESCRIPTION": "Ransomware Detection, Prevention & File Recovery Platform",
    "VERSION": "1.0.0",
    "SERVE_INCLUDE_SCHEMA": False,
    "SCHEMA_PATH_PREFIX": "/api/v1/",
    "COMPONENT_SPLIT_REQUEST": True,
}

# ═══════════════════════════════════════════════════════════════
# CORS
# ═══════════════════════════════════════════════════════════════

CORS_ALLOW_ALL_ORIGINS = DEBUG
CORS_ALLOWED_ORIGINS = os.environ.get(
    "CORS_ALLOWED_ORIGINS", "http://localhost:3000"
).split(",")

# ═══════════════════════════════════════════════════════════════
# STATIC FILES
# ═══════════════════════════════════════════════════════════════

STATIC_URL = "/static/"
STATIC_ROOT = BASE_DIR / "staticfiles"
MEDIA_URL = "/media/"
MEDIA_ROOT = BASE_DIR / "media"

# ═══════════════════════════════════════════════════════════════
# AUTH
# ═══════════════════════════════════════════════════════════════

AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.UserAttributeSimilarityValidator"},
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator", "OPTIONS": {"min_length": 12}},
    {"NAME": "django.contrib.auth.password_validation.CommonPasswordValidator"},
    {"NAME": "django.contrib.auth.password_validation.NumericPasswordValidator"},
]

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"
LANGUAGE_CODE = "en-us"
TIME_ZONE = "UTC"
USE_I18N = True
USE_TZ = True

# ═══════════════════════════════════════════════════════════════
# VAULTSHIELD CUSTOM SETTINGS
# ═══════════════════════════════════════════════════════════════

VAULTSHIELD = {
    # Chunk store
    "ROCKSDB_PATH": os.environ.get("ROCKSDB_PATH", str(BASE_DIR / "data" / "rocksdb")),
    "CHUNK_STORE_PATH": os.environ.get("CHUNK_STORE_PATH", str(BASE_DIR / "data" / "chunks")),
    "DAG_DATA_PATH": os.environ.get("DAG_DATA_PATH", str(BASE_DIR / "data" / "dag")),
    # Detection thresholds
    "SOFT_BLOCK_CONFIDENCE": 0.85,
    "HARD_KILL_CONFIDENCE": 0.95,
    "RENAME_ALERT_THRESHOLD": 50,  # files in window
    "RENAME_ALERT_WINDOW_SECONDS": 10,
    # Canary settings
    "CANARY_FILES_PER_DIRECTORY": 3,
    "CANARY_FILE_EXTENSIONS": [".docx", ".xlsx", ".pdf", ".txt", ".csv"],
    # CDP settings
    "CDP_DEBOUNCE_SECONDS": 2,
    "CDP_MAX_FILE_SIZE_MB": 500,
    # Recovery settings
    "RECOVERY_PARALLEL_WORKERS": 8,
    "RECOVERY_VERIFY_HASHES": True,
    # P2P settings
    "P2P_LISTEN_PORT": 9000,
    "P2P_DHT_BOOTSTRAP_NODES": [],
    "P2P_ERASURE_DATA_SHARDS": 16,
    "P2P_ERASURE_PARITY_SHARDS": 8,
    # Snapshot policy
    "SNAPSHOT_RETENTION_DAYS": 365,
    "DELTA_CHAIN_MAX_HOPS": 30,
    "FULL_SNAPSHOT_INTERVAL_HOURS": 168,  # weekly
    # Quarantine
    "QUARANTINE_RECHECK_HOURS": 72,
    "QUARANTINE_PATH": str(BASE_DIR / "data" / "quarantine"),
    # Protected directories
    "PROTECTED_DIRECTORIES": os.environ.get(
        "PROTECTED_DIRECTORIES", "/protected"
    ).split(","),
    # Ed25519 key paths
    "SIGNING_KEY_PATH": os.environ.get(
        "SIGNING_KEY_PATH", str(BASE_DIR / "data" / "keys" / "signing.key")
    ),
    "VERIFY_KEY_PATH": os.environ.get(
        "VERIFY_KEY_PATH", str(BASE_DIR / "data" / "keys" / "verify.key")
    ),
}

# ═══════════════════════════════════════════════════════════════
# LOGGING
# ═══════════════════════════════════════════════════════════════

LOGGING = {
    "version": 1,
    "disable_existing_loggers": False,
    "formatters": {
        "verbose": {
            "format": "[{asctime}] {levelname} {name} {module}.{funcName}:{lineno} — {message}",
            "style": "{",
        },
        "json": {
            "()": "pythonjsonlogger.jsonlogger.JsonFormatter",
            "format": "%(asctime)s %(levelname)s %(name)s %(module)s %(funcName)s %(lineno)d %(message)s",
        },
    },
    "handlers": {
        "console": {
            "class": "logging.StreamHandler",
            "formatter": "verbose",
        },
        "file": {
            "class": "logging.handlers.RotatingFileHandler",
            "filename": str(BASE_DIR / "logs" / "vaultshield.log"),
            "maxBytes": 50 * 1024 * 1024,  # 50MB
            "backupCount": 10,
            "formatter": "json",
        },
    },
    "root": {
        "handlers": ["console"],
        "level": "INFO",
    },
    "loggers": {
        "vaultshield": {
            "handlers": ["console"],
            "level": "DEBUG" if DEBUG else "INFO",
            "propagate": False,
        },
        "apps.threat_engine": {
            "handlers": ["console"],
            "level": "DEBUG" if DEBUG else "INFO",
            "propagate": False,
        },
        "apps.dag_vault": {
            "handlers": ["console"],
            "level": "DEBUG" if DEBUG else "INFO",
            "propagate": False,
        },
        "django": {
            "handlers": ["console"],
            "level": "WARNING",
            "propagate": False,
        },
    },
}

# Create log directory
os.makedirs(BASE_DIR / "logs", exist_ok=True)
