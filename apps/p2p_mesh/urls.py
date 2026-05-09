from django.urls import path
from apps.orchestrator import views

app_name = "p2p_mesh"

urlpatterns = [
    path("status/", views.PeerStatusView.as_view(), name="peer-status"),
]
