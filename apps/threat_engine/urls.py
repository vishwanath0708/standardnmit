from django.urls import path
from . import views

app_name = "threat_engine"

urlpatterns = [
    path("active/", views.ActiveThreatsView.as_view(), name="active-threats"),
    path("scan/file/", views.ScanFileView.as_view(), name="scan-file"),
    path("scan/directory/", views.ScanDirectoryView.as_view(), name="scan-directory"),
    path("canaries/", views.CanaryStatusView.as_view(), name="canary-status"),
    path("yara/rules/", views.YaraRulesView.as_view(), name="yara-rules"),
    path("ml/status/", views.MLModelStatusView.as_view(), name="ml-status"),
]
