from django.urls import path
from . import views

app_name = "orchestrator"

urlpatterns = [
    path("health/", views.HealthCheckView.as_view(), name="health"),
    path("system/stats/", views.SystemStatsView.as_view(), name="system-stats"),
    path("scan/file/", views.ScanFileView.as_view(), name="scan-file"),
    path("scan/directory/", views.ScanDirectoryView.as_view(), name="scan-directory"),
    path("threats/active/", views.ActiveThreatsView.as_view(), name="active-threats"),
    path("recover/file/", views.RecoverFileView.as_view(), name="recover-file"),
    path("recover/bulk/", views.BulkRecoverView.as_view(), name="recover-bulk"),
    path("backup/snapshot/", views.BackupSnapshotView.as_view(), name="backup-snapshot"),
    path("dag/files/", views.DAGFilesView.as_view(), name="dag-files"),
    path("dag/<path:file_path>/history/", views.DAGHistoryView.as_view(), name="dag-history"),
    path("dag/diff/<str:node1>/<str:node2>/", views.DAGDiffView.as_view(), name="dag-diff"),
    path("dag/node/<str:node_id>/", views.DAGNodeDetailView.as_view(), name="dag-node"),
    path("peers/status/", views.PeerStatusView.as_view(), name="peer-status"),
    path("peers/add/", views.PeerAddView.as_view(), name="peer-add"),
    path("peers/distribute/", views.PeerDistributeView.as_view(), name="peer-distribute"),
    path("peers/sync/", views.PeerSyncView.as_view(), name="peer-sync"),
    path("chain/attest/<str:node_id>/", views.ChainAttestView.as_view(), name="chain-attest"),
    path("chain/proof/<str:node_id>/", views.ChainProofView.as_view(), name="chain-proof"),
    path("chain/stats/", views.ChainStatsView.as_view(), name="chain-stats"),
    path("pipeline/stats/", views.PipelineStatsView.as_view(), name="pipeline-stats"),
    path("pipeline/events/", views.RecentEventsView.as_view(), name="recent-events"),
    path("watcher/status/", views.WatcherStatusView.as_view(), name="watcher-status"),
    path("watcher/start/", views.StartWatcherView.as_view(), name="watcher-start"),
]
