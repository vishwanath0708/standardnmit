from django.urls import path
from apps.orchestrator import views

app_name = "dag_vault"

urlpatterns = [
    path("history/<path:file_path>/", views.DAGHistoryView.as_view(), name="dag-history"),
    path("diff/<str:node1>/<str:node2>/", views.DAGDiffView.as_view(), name="dag-diff"),
    path("node/<str:node_id>/", views.DAGNodeDetailView.as_view(), name="dag-node"),
]
