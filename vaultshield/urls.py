"""
VaultShield — Root URL Configuration
=====================================
All module APIs are namespaced under /api/v1/ for clean microservice-style routing.
"""

from django.contrib import admin
from django.urls import include, path
from drf_spectacular.views import (
    SpectacularAPIView,
    SpectacularRedocView,
    SpectacularSwaggerView,
)
from rest_framework_simplejwt.views import TokenObtainPairView, TokenRefreshView

urlpatterns = [
    # ── Admin ──────────────────────────────────────────────
    path("admin/", admin.site.urls),
    # ── Authentication ─────────────────────────────────────
    path("api/v1/auth/token/", TokenObtainPairView.as_view(), name="token_obtain"),
    path("api/v1/auth/token/refresh/", TokenRefreshView.as_view(), name="token_refresh"),
    # ── Module APIs ────────────────────────────────────────
    path("api/v1/", include("apps.orchestrator.urls", namespace="orchestrator")),
    path("api/v1/threats/", include("apps.threat_engine.urls", namespace="threat_engine")),
    path("api/v1/dag/", include("apps.dag_vault.urls", namespace="dag_vault")),
    path("api/v1/chain/", include("apps.dag_chain.urls", namespace="dag_chain")),
    path("api/v1/peers/", include("apps.p2p_mesh.urls", namespace="p2p_mesh")),
    # ── OpenAPI / Swagger ──────────────────────────────────
    path("api/schema/", SpectacularAPIView.as_view(), name="schema"),
    path("api/docs/", SpectacularSwaggerView.as_view(url_name="schema"), name="swagger-ui"),
    path("api/redoc/", SpectacularRedocView.as_view(url_name="schema"), name="redoc"),
]
