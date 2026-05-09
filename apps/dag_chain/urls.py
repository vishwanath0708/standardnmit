from django.urls import path
from apps.orchestrator import views

app_name = "dag_chain"

urlpatterns = [
    path("attest/<str:node_id>/", views.ChainAttestView.as_view(), name="chain-attest"),
    path("proof/<str:node_id>/", views.ChainProofView.as_view(), name="chain-proof"),
    path("stats/", views.ChainStatsView.as_view(), name="chain-stats"),
]
