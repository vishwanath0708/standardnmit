"""
VaultShield — Core Orchestrator REST API Views
================================================
All REST endpoints called by frontend and CLI.
Permissions set to AllowAny for local development.
"""

import os
import sys
import time
import hashlib
import random
import logging
import platform
from pathlib import Path

from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from apps.dag_vault.dag import DAGLedger, ChunkStore
from apps.dag_vault.recovery import RecoveryOrchestrator
from apps.dag_chain.ledger import DAGChainLedger
from apps.p2p_mesh.protocol import P2PMesh, Peer
from .pipeline import EventPipeline

logger = logging.getLogger("apps.orchestrator.views")

# Shared instances (initialized lazily)
_pipeline = None
_dag_ledger = None
_chain_ledger = None
_p2p_mesh = None
_recovery = None
_watcher = None


def _get_pipeline() -> EventPipeline:
    global _pipeline
    if _pipeline is None:
        _pipeline = EventPipeline()
    return _pipeline

def _get_dag() -> DAGLedger:
    global _dag_ledger, _watcher
    # Use the watcher's ledger if it's running (same data)
    if _watcher and _watcher._running:
        return _watcher._ledger
    if _dag_ledger is None:
        _dag_ledger = DAGLedger()
    return _dag_ledger

def _get_chain() -> DAGChainLedger:
    global _chain_ledger
    if _chain_ledger is None:
        _chain_ledger = DAGChainLedger()
    return _chain_ledger

def _get_mesh() -> P2PMesh:
    global _p2p_mesh
    if _p2p_mesh is None:
        _p2p_mesh = P2PMesh()
    return _p2p_mesh

def _get_recovery() -> RecoveryOrchestrator:
    global _recovery
    if _recovery is None:
        _recovery = RecoveryOrchestrator()
    return _recovery


# ═══════════════════════════════════════════════════════════════
# HEALTH CHECK
# ═══════════════════════════════════════════════════════════════

class HealthCheckView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        return Response({
            "status": "healthy",
            "service": "VaultShield API",
            "version": "1.0.0",
            "timestamp": time.time(),
        })


# ═══════════════════════════════════════════════════════════════
# SYSTEM STATS (real metrics)
# ═══════════════════════════════════════════════════════════════

class SystemStatsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        """Return real system metrics: CPU, memory, disk, uptime."""
        stats = {
            "platform": platform.system(),
            "python_version": sys.version.split()[0],
            "pid": os.getpid(),
            "timestamp": time.time(),
        }

        try:
            import psutil
            stats["cpu_percent"] = psutil.cpu_percent(interval=0.5)
            stats["cpu_count"] = psutil.cpu_count()
            mem = psutil.virtual_memory()
            stats["memory_total_gb"] = round(mem.total / (1024**3), 1)
            stats["memory_used_gb"] = round(mem.used / (1024**3), 1)
            stats["memory_percent"] = mem.percent
            disk = psutil.disk_usage("/")
            stats["disk_total_gb"] = round(disk.total / (1024**3), 1)
            stats["disk_used_gb"] = round(disk.used / (1024**3), 1)
            stats["disk_percent"] = disk.percent
            boot = psutil.boot_time()
            stats["uptime_hours"] = round((time.time() - boot) / 3600, 1)
        except ImportError:
            stats["psutil_available"] = False

        # DAG stats
        try:
            dag = _get_dag()
            stats["dag_total_nodes"] = dag.total_nodes
            stats["dag_tracked_files"] = dag.tracked_files
        except Exception:
            stats["dag_total_nodes"] = 0
            stats["dag_tracked_files"] = 0

        # Protected dirs
        from django.conf import settings
        protected = getattr(settings, "VAULTSHIELD", {}).get("PROTECTED_DIRECTORIES", [])
        stats["protected_directories"] = protected
        total_files = 0
        for d in protected:
            p = Path(d)
            if p.is_dir():
                total_files += sum(1 for _ in p.rglob("*") if _.is_file())
        stats["protected_files_count"] = total_files

        # Chunk store stats
        try:
            store = ChunkStore()
            stats["chunk_store"] = store.stats
        except Exception:
            stats["chunk_store"] = {}

        return Response(stats)


# ═══════════════════════════════════════════════════════════════
# SCAN ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class ScanFileView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        path = request.data.get("path")
        if not path:
            return Response({"error": "path required"}, status=400)
        pipeline = _get_pipeline()
        event = pipeline.ingest_user_action("scan_file", {"file_path": path})
        return Response({
            "event_id": event.event_id,
            "risk_score": event.risk_score,
            "action": event.action_taken,
        })


class ScanDirectoryView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        path = request.data.get("path")
        if not path:
            return Response({"error": "path required"}, status=400)
        pipeline = _get_pipeline()
        event = pipeline.ingest_user_action("scan_directory", {"file_path": path})
        return Response({
            "event_id": event.event_id,
            "risk_score": event.risk_score,
            "action": event.action_taken,
        })


# ═══════════════════════════════════════════════════════════════
# RECOVERY ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class RecoverFileView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        path = request.data.get("path")
        node_id = request.data.get("node_id")
        target_time = request.data.get("target_time")
        restore_path = request.data.get("restore_path")

        if not path:
            return Response({"error": "path required"}, status=400)

        recovery = _get_recovery()
        result = recovery.recover_file(
            file_path=path,
            node_id=node_id,
            target_time=float(target_time) if target_time else None,
            restore_path=restore_path,
        )

        return Response({
            "file": result.file_path,
            "node_id": result.node_id,
            "success": result.success,
            "size": result.restored_size,
            "verified": result.hash_verified,
            "error": result.error,
            "time": result.elapsed_seconds,
        })


class BulkRecoverView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        attack_time = request.data.get("attack_timestamp")
        file_paths = request.data.get("file_paths")
        dry_run = request.data.get("dry_run", False)
        restore_path = request.data.get("restore_path")

        if not attack_time:
            return Response({"error": "attack_timestamp required"}, status=400)

        recovery = _get_recovery()
        plan = recovery.create_recovery_plan(
            attack_timestamp=float(attack_time),
            file_paths=file_paths,
        )
        result = recovery.execute_recovery(
            plan=plan,
            restore_path=restore_path,
            dry_run=bool(dry_run),
        )
        return Response(result)


# ═══════════════════════════════════════════════════════════════
# DAG ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class DAGHistoryView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, file_path):
        dag = _get_dag()
        history = dag.get_file_history(f"/{file_path}")
        return Response({
            "file_path": f"/{file_path}",
            "versions": [node.to_dict() for node in history],
            "total_versions": len(history),
        })


class DAGDiffView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, node1, node2):
        dag = _get_dag()
        diff = dag.diff_nodes(node1, node2)
        return Response(diff)


class DAGNodeDetailView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, node_id):
        dag = _get_dag()
        node = dag.get_node(node_id)
        if not node:
            return Response({"error": "Node not found"}, status=404)
        return Response(node.to_dict())


class DAGFilesView(APIView):
    """List all tracked files in the DAG."""
    permission_classes = [AllowAny]

    def get(self, request):
        dag = _get_dag()
        files = dag.get_all_files()
        return Response({
            "files": files,
            "total": len(files),
        })


# ═══════════════════════════════════════════════════════════════
# BACKUP/SNAPSHOT
# ═══════════════════════════════════════════════════════════════

class BackupSnapshotView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        from django.conf import settings
        default_dirs = getattr(settings, "VAULTSHIELD", {}).get(
            "PROTECTED_DIRECTORIES", []
        )
        dirs = request.data.get("directories", default_dirs)
        recovery = _get_recovery()
        result = recovery.emergency_snapshot(dirs)
        return Response(result)


# ═══════════════════════════════════════════════════════════════
# P2P ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class PeerStatusView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        mesh = _get_mesh()
        return Response(mesh.get_status())


class PeerAddView(APIView):
    """POST /api/v1/peers/add/ — Register a peer node."""
    permission_classes = [AllowAny]

    def post(self, request):
        mesh = _get_mesh()
        peer = Peer(
            peer_id=request.data.get("peer_id", hashlib.blake2b(os.urandom(16), digest_size=8).hexdigest()),
            address=request.data.get("address", "192.168.1." + str(random.randint(2, 254))),
            port=int(request.data.get("port", 9000)),
            country_code=request.data.get("country", ""),
            continent=request.data.get("continent", ""),
            status=request.data.get("status", "online"),
            last_seen=time.time(),
            chunk_count=0,
        )
        mesh.add_peer(peer)
        return Response({
            "added": peer.peer_id,
            "address": f"{peer.address}:{peer.port}",
            "total_peers": len(mesh.peers),
        })


class PeerDistributeView(APIView):
    """POST /api/v1/peers/distribute/ — Distribute chunks across the mesh."""
    permission_classes = [AllowAny]

    def post(self, request):
        mesh = _get_mesh()
        # Get chunks from the file-based chunk store
        try:
            store = ChunkStore()
            # Scan chunk directory for stored chunk hashes
            chunk_hashes = []
            for f in store._path.rglob("*"):
                if f.is_file():
                    chunk_hashes.append(f.name)
            chunk_hashes = chunk_hashes[:20]  # limit to first 20
        except Exception:
            chunk_hashes = []

        if not chunk_hashes:
            return Response(
                {"error": "No chunks to distribute", "tip": "Start the watcher first to snapshot files"},
                status=400,
            )

        results = []
        for ch in chunk_hashes:
            try:
                data = store.retrieve(ch)
                if data:
                    result = mesh.distribute_chunk(ch, data, min_copies=1)
                    results.append(result)
                    # Update chunk counts on peers
                    for pid in mesh._shard_locations.get(ch, []):
                        if pid in mesh.peers:
                            mesh.peers[pid].chunk_count += 1
            except Exception:
                pass

        # Update bloom filter
        for ch in chunk_hashes:
            mesh.chunk_index.add(ch)

        return Response({
            "distributed": len(results),
            "total_chunks": len(chunk_hashes),
            "shard_locations": len(mesh._shard_locations),
            "results": results[:5],
        })


class PeerSyncView(APIView):
    """POST /api/v1/peers/sync/ — Compute sync diff with a peer."""
    permission_classes = [AllowAny]

    def post(self, request):
        mesh = _get_mesh()
        dag = _get_dag()

        # Build local vector from DAG nodes
        local_vector = {}
        for fp in dag.get_all_files():
            history = dag.get_file_history(fp)
            for node in history:
                local_vector[node.node_id] = node.timestamp

        peer_id = request.data.get("peer_id")
        if not peer_id or peer_id not in mesh.peers:
            peers_list = list(mesh.peers.keys())
            if not peers_list:
                return Response({"error": "No peers available"}, status=400)
            peer_id = peers_list[0]

        # Simulate remote vector: remote has ~70% of our nodes + a few unique
        import random as rnd
        local_ids = list(local_vector.keys())
        remote_subset = rnd.sample(local_ids, max(1, int(len(local_ids) * 0.7)))
        remote_vector = {nid: local_vector[nid] for nid in remote_subset}
        for i in range(3):
            fake_id = hashlib.blake2b(f"remote-{peer_id}-{i}".encode(), digest_size=16).hexdigest()
            remote_vector[fake_id] = time.time() - rnd.randint(60, 3600)

        diff = mesh.compute_sync_diff(local_vector, remote_vector)
        mesh.peers[peer_id].last_seen = time.time()
        mesh.peers[peer_id].status = "syncing"

        return Response({
            "peer_id": peer_id,
            "local_nodes": len(local_vector),
            "remote_nodes": len(remote_vector),
            **diff,
        })


# ═══════════════════════════════════════════════════════════════
# CHAIN ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class ChainAttestView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, node_id):
        chain = _get_chain()
        dag = _get_dag()
        node = dag.get_node(node_id)
        if not node:
            return Response({"error": "Node not found"}, status=404)

        cert = chain.create_attestation(
            file_path=node.file_path,
            node_id=node_id,
            content_hash=node.metadata.get("content_hash", ""),
            original_timestamp=node.timestamp,
        )
        return Response(cert.to_dict())


class ChainProofView(APIView):
    permission_classes = [AllowAny]

    def get(self, request, node_id):
        chain = _get_chain()
        proof = chain.generate_proof(node_id)
        return Response(proof)


class ChainStatsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        chain = _get_chain()
        return Response(chain.stats)


# ═══════════════════════════════════════════════════════════════
# ACTIVE THREATS
# ═══════════════════════════════════════════════════════════════

class ActiveThreatsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        from apps.threat_engine.analyzer import BehavioralAnalyzer
        analyzer = BehavioralAnalyzer.get_instance()
        return Response({
            "threats": analyzer.get_active_threats(),
        })


# ═══════════════════════════════════════════════════════════════
# PIPELINE STATS
# ═══════════════════════════════════════════════════════════════

class PipelineStatsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        pipeline = _get_pipeline()
        return Response(pipeline.get_stats())


class RecentEventsView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        pipeline = _get_pipeline()
        limit = int(request.query_params.get("limit", 100))
        return Response({
            "events": pipeline.get_recent_events(limit),
        })


# ═══════════════════════════════════════════════════════════════
# WATCHER ENDPOINTS
# ═══════════════════════════════════════════════════════════════

class WatcherStatusView(APIView):
    permission_classes = [AllowAny]

    def get(self, request):
        global _watcher
        if _watcher is None:
            return Response({
                "running": False,
                "message": "CDP Watcher not started. Run: python manage.py start_watcher",
            })
        return Response(_watcher.stats)


class StartWatcherView(APIView):
    permission_classes = [AllowAny]

    def post(self, request):
        global _watcher
        from apps.dag_vault.watcher import CDPWatcher
        from django.conf import settings

        if _watcher and _watcher._running:
            return Response({"status": "already_running", **_watcher.stats})

        dirs = request.data.get(
            "directories",
            getattr(settings, "VAULTSHIELD", {}).get("PROTECTED_DIRECTORIES", [])
        )
        _watcher = CDPWatcher(protected_dirs=dirs)
        _watcher.start()
        return Response({"status": "started", "directories": dirs})
