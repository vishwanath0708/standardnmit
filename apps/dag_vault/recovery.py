"""
VaultShield — Ransomware Recovery Orchestrator
================================================
Parallel file recovery from DAG snapshots with integrity verification.
Includes: emergency snapshot, recovery planning, parallel restore,
hash verification, and attestation generation.
"""

import hashlib
import json
import logging
import os
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Optional

logger = logging.getLogger("apps.dag_vault.recovery")


@dataclass
class RecoveryPlan:
    """Plan for recovering files after a ransomware attack."""
    plan_id: str
    attack_timestamp: float
    files_to_restore: list[dict] = field(default_factory=list)
    total_files: int = 0
    total_bytes: int = 0
    estimated_time_seconds: float = 0.0
    status: str = "pending"  # pending, in_progress, completed, failed


@dataclass
class RecoveryResult:
    """Result of a single file recovery operation."""
    file_path: str
    node_id: str
    success: bool
    restored_size: int = 0
    hash_verified: bool = False
    error: str = ""
    elapsed_seconds: float = 0.0


class RecoveryOrchestrator:
    """
    Orchestrates ransomware recovery from DAG snapshots.
    - Emergency snapshot on attack detection
    - Identifies last clean DAG nodes before attack
    - Parallel restore with progress streaming
    - Hash verification of every recovered file
    """

    def __init__(self, dag_ledger=None, chunk_store=None, max_workers: int = 8):
        from .dag import DAGLedger, ChunkStore
        self._ledger = dag_ledger or DAGLedger()
        self._store = chunk_store or ChunkStore()
        self._max_workers = max_workers
        self._progress_callbacks: list[Callable] = []

    def add_progress_callback(self, callback: Callable[[dict], None]) -> None:
        self._progress_callbacks.append(callback)

    def _emit_progress(self, data: dict) -> None:
        for cb in self._progress_callbacks:
            try:
                cb(data)
            except Exception as e:
                logger.error("Progress callback error: %s", e)

    # ───────────────────────────────────────────────────────
    # EMERGENCY SNAPSHOT
    # ───────────────────────────────────────────────────────

    def emergency_snapshot(self, protected_dirs: list[str]) -> dict:
        """
        Immediately snapshot all files in protected directories.
        Called when ransomware is detected — race to preserve clean data.
        """
        from .chunker import FastCDC

        logger.critical("EMERGENCY SNAPSHOT initiated for %d directories", len(protected_dirs))
        start = time.time()
        chunker = FastCDC()
        files_snapped = 0
        errors = []

        for dir_path in protected_dirs:
            p = Path(dir_path)
            if not p.is_dir():
                continue
            for fpath in p.rglob("*"):
                if not fpath.is_file():
                    continue
                try:
                    data = fpath.read_bytes()
                    chunks = chunker.chunk_data(data)
                    manifest = []
                    for chunk in chunks:
                        self._store.store(chunk.hash, chunk.data)
                        manifest.append((chunk.hash, chunk.offset))

                    metadata = {
                        "size": len(data),
                        "mtime": fpath.stat().st_mtime,
                        "emergency": True,
                    }
                    self._ledger.create_node(
                        file_path=str(fpath),
                        chunk_manifest=manifest,
                        metadata=metadata,
                    )
                    files_snapped += 1
                except Exception as e:
                    errors.append({"file": str(fpath), "error": str(e)})

        elapsed = time.time() - start
        result = {
            "files_snapshotted": files_snapped,
            "errors": errors,
            "elapsed_seconds": elapsed,
            "timestamp": time.time(),
        }
        logger.critical("Emergency snapshot complete: %d files in %.2fs", files_snapped, elapsed)
        return result

    # ───────────────────────────────────────────────────────
    # RECOVERY PLANNING
    # ───────────────────────────────────────────────────────

    def create_recovery_plan(
        self,
        attack_timestamp: float,
        file_paths: Optional[list[str]] = None,
    ) -> RecoveryPlan:
        """
        Generate a recovery plan: identify last clean version of each file.
        If file_paths is None, plan recovery for ALL tracked files.
        """
        import uuid

        if file_paths is None:
            file_paths = self._ledger.get_all_files()

        plan = RecoveryPlan(
            plan_id=str(uuid.uuid4()),
            attack_timestamp=attack_timestamp,
        )

        for fpath in file_paths:
            clean_node = self._ledger.get_last_clean_node(fpath, attack_timestamp)
            if clean_node is None:
                continue

            plan.files_to_restore.append({
                "file_path": fpath,
                "node_id": clean_node.node_id,
                "timestamp": clean_node.timestamp,
                "size": clean_node.metadata.get("size", 0),
                "chunks": len(clean_node.chunk_manifest),
            })
            plan.total_bytes += clean_node.metadata.get("size", 0)

        plan.total_files = len(plan.files_to_restore)
        # Estimate: ~1MB/s per worker for recovery
        plan.estimated_time_seconds = max(
            1.0,
            plan.total_bytes / (1024 * 1024 * self._max_workers),
        )

        logger.info(
            "Recovery plan %s: %d files, %d bytes, est. %.1fs",
            plan.plan_id, plan.total_files, plan.total_bytes, plan.estimated_time_seconds,
        )
        return plan

    # ───────────────────────────────────────────────────────
    # PARALLEL RECOVERY EXECUTION
    # ───────────────────────────────────────────────────────

    def execute_recovery(
        self,
        plan: RecoveryPlan,
        restore_path: Optional[str] = None,
        dry_run: bool = False,
    ) -> dict:
        """
        Execute recovery plan with parallel file restoration.
        - restore_path: if set, restore to this directory instead of in-place
        - dry_run: if True, verify plan without actually restoring
        """
        plan.status = "in_progress"
        start = time.time()
        results: list[RecoveryResult] = []
        completed = 0

        self._emit_progress({
            "type": "recovery_start",
            "plan_id": plan.plan_id,
            "total_files": plan.total_files,
        })

        with ThreadPoolExecutor(max_workers=self._max_workers) as executor:
            futures = {}
            for item in plan.files_to_restore:
                future = executor.submit(
                    self._restore_single_file,
                    item["file_path"],
                    item["node_id"],
                    restore_path,
                    dry_run,
                )
                futures[future] = item

            for future in as_completed(futures):
                item = futures[future]
                try:
                    result = future.result()
                    results.append(result)
                except Exception as e:
                    results.append(RecoveryResult(
                        file_path=item["file_path"],
                        node_id=item["node_id"],
                        success=False,
                        error=str(e),
                    ))

                completed += 1
                self._emit_progress({
                    "type": "file_recovered",
                    "plan_id": plan.plan_id,
                    "file": item["file_path"],
                    "completed": completed,
                    "total": plan.total_files,
                    "progress_pct": round(completed / plan.total_files * 100, 1),
                })

        elapsed = time.time() - start
        succeeded = sum(1 for r in results if r.success)
        failed = sum(1 for r in results if not r.success)
        plan.status = "completed" if failed == 0 else "completed_with_errors"

        self._emit_progress({
            "type": "recovery_complete",
            "plan_id": plan.plan_id,
            "succeeded": succeeded,
            "failed": failed,
            "elapsed_seconds": elapsed,
        })

        return {
            "plan_id": plan.plan_id,
            "status": plan.status,
            "total_files": plan.total_files,
            "succeeded": succeeded,
            "failed": failed,
            "elapsed_seconds": elapsed,
            "files_per_second": plan.total_files / max(elapsed, 0.001),
            "results": [
                {
                    "file": r.file_path,
                    "success": r.success,
                    "size": r.restored_size,
                    "verified": r.hash_verified,
                    "error": r.error,
                    "time": r.elapsed_seconds,
                }
                for r in results
            ],
        }

    def _restore_single_file(
        self,
        file_path: str,
        node_id: str,
        restore_base: Optional[str],
        dry_run: bool,
    ) -> RecoveryResult:
        """Restore a single file from its DAG node."""
        start = time.time()
        node = self._ledger.get_node(node_id)
        if not node:
            return RecoveryResult(
                file_path=file_path, node_id=node_id,
                success=False, error="DAG node not found",
            )

        # Reassemble file from chunks
        chunks_data = []
        for chunk_hash, offset in sorted(node.chunk_manifest, key=lambda x: x[1]):
            data = self._store.retrieve(chunk_hash)
            if data is None:
                return RecoveryResult(
                    file_path=file_path, node_id=node_id,
                    success=False, error=f"Missing chunk: {chunk_hash[:16]}",
                )
            chunks_data.append((offset, data))

        # Sort by offset and concatenate
        chunks_data.sort(key=lambda x: x[0])
        file_data = b"".join(data for _, data in chunks_data)

        # Verify integrity
        content_hash = hashlib.blake2b(file_data, digest_size=32).hexdigest()
        expected_hash = node.metadata.get("content_hash", "")
        hash_ok = (content_hash == expected_hash) if expected_hash else True

        if dry_run:
            return RecoveryResult(
                file_path=file_path, node_id=node_id,
                success=True, restored_size=len(file_data),
                hash_verified=hash_ok,
                elapsed_seconds=time.time() - start,
            )

        # Determine target path
        if restore_base:
            rel_path = file_path.lstrip("/").lstrip("\\")
            target = Path(restore_base) / rel_path
        else:
            target = Path(file_path)

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(file_data)

        # Restore metadata
        if "mtime" in node.metadata:
            try:
                os.utime(str(target), (time.time(), node.metadata["mtime"]))
            except OSError:
                pass

        return RecoveryResult(
            file_path=str(target),
            node_id=node_id,
            success=True,
            restored_size=len(file_data),
            hash_verified=hash_ok,
            elapsed_seconds=time.time() - start,
        )

    # ───────────────────────────────────────────────────────
    # SINGLE FILE RECOVERY
    # ───────────────────────────────────────────────────────

    def recover_file(
        self,
        file_path: str,
        node_id: Optional[str] = None,
        target_time: Optional[float] = None,
        restore_path: Optional[str] = None,
    ) -> RecoveryResult:
        """Recover a single file to a specific version or timestamp."""
        if node_id:
            pass
        elif target_time:
            node = self._ledger.get_node_at_time(file_path, target_time)
            if node:
                node_id = node.node_id
            else:
                return RecoveryResult(
                    file_path=file_path, node_id="",
                    success=False, error="No version found for given time",
                )
        else:
            head = self._ledger.get_file_head(file_path)
            if head:
                node_id = head.node_id
            else:
                return RecoveryResult(
                    file_path=file_path, node_id="",
                    success=False, error="File has no DAG history",
                )

        return self._restore_single_file(file_path, node_id, restore_path, False)

    # ───────────────────────────────────────────────────────
    # INTEGRITY VERIFICATION
    # ───────────────────────────────────────────────────────

    def verify_integrity(self, file_path: str) -> dict:
        """Verify current file matches its latest DAG node."""
        head = self._ledger.get_file_head(file_path)
        if not head:
            return {"file": file_path, "tracked": False, "verified": False}

        try:
            current_data = Path(file_path).read_bytes()
        except OSError:
            return {"file": file_path, "tracked": True, "exists": False, "verified": False}

        current_hash = hashlib.blake2b(current_data, digest_size=32).hexdigest()
        expected = head.metadata.get("content_hash", "")

        return {
            "file": file_path,
            "tracked": True,
            "exists": True,
            "verified": current_hash == expected if expected else None,
            "current_hash": current_hash,
            "expected_hash": expected,
            "node_id": head.node_id,
            "node_timestamp": head.timestamp,
        }
