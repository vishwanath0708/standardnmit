"""
VaultShield — Continuous Data Protection Watcher
==================================================
Event-driven file system watcher using watchdog (cross-platform inotify/FSEvents).
On every file change: chunk, diff against last DAG node, store only changed chunks.
Includes predictive snapshot and debounced event processing.
"""

import hashlib
import logging
import os
import threading
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Callable, Optional

from watchdog.events import FileSystemEvent, FileSystemEventHandler  # type: ignore
from watchdog.observers import Observer  # type: ignore

logger = logging.getLogger("apps.dag_vault.watcher")


class CDPEventHandler(FileSystemEventHandler):
    """
    Handles file system events for Continuous Data Protection.
    Debounces rapid changes and triggers DAG snapshots on CLOSE_WRITE.
    """

    def __init__(
        self,
        snapshot_callback: Callable[[str, str], None],
        debounce_seconds: float = 2.0,
        max_file_size_mb: int = 500,
        ignored_patterns: Optional[list[str]] = None,
    ):
        super().__init__()
        self._snapshot_cb = snapshot_callback
        self._debounce = debounce_seconds
        self._max_size = max_file_size_mb * 1024 * 1024
        self._ignored = ignored_patterns or [
            "*.tmp", "*.swp", "*.swo", "*~", ".git/*", "__pycache__/*",
            "*.pyc", ".DS_Store", "Thumbs.db", "*.lock",
        ]
        self._pending: dict[str, float] = {}  # path -> last_event_time
        self._lock = threading.Lock()
        self._timer: Optional[threading.Timer] = None
        self._running = True

        # Start debounce processor
        self._start_processor()

    def _should_ignore(self, path: str) -> bool:
        """Check if file matches ignore patterns."""
        from fnmatch import fnmatch
        name = os.path.basename(path)
        for pattern in self._ignored:
            if fnmatch(name, pattern) or fnmatch(path, pattern):
                return True
        return False

    def on_modified(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._queue_event(event.src_path, "modified")

    def on_created(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._queue_event(event.src_path, "created")

    def on_moved(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        # Track extension change — critical for ransomware detection
        old_ext = os.path.splitext(event.src_path)[1].lower()
        new_ext = os.path.splitext(event.dest_path)[1].lower()
        self._queue_event(event.dest_path, "moved")
        self._snapshot_cb(event.src_path, "renamed_from")
        # Feed behavioral analyzer with rename event
        if old_ext != new_ext:
            try:
                from apps.threat_engine.analyzer import BehavioralAnalyzer, FileEvent as BFileEvent
                analyzer = BehavioralAnalyzer.get_instance()
                analyzer.ingest_event(BFileEvent(
                    event_type="rename",
                    pid=os.getpid(),
                    process_name="external",
                    file_path=event.dest_path,
                    timestamp=time.time(),
                    metadata={"old_extension": old_ext, "new_extension": new_ext, "old_path": event.src_path},
                ))
            except Exception:
                pass

    def on_deleted(self, event: FileSystemEvent) -> None:
        if event.is_directory:
            return
        self._snapshot_cb(event.src_path, "deleted")
        # Feed behavioral analyzer with deletion event
        try:
            from apps.threat_engine.analyzer import BehavioralAnalyzer, FileEvent as BFileEvent
            analyzer = BehavioralAnalyzer.get_instance()
            analyzer.ingest_event(BFileEvent(
                event_type="unlink",
                pid=os.getpid(),
                process_name="external",
                file_path=event.src_path,
                timestamp=time.time(),
            ))
        except Exception:
            pass

    def _queue_event(self, path: str, event_type: str) -> None:
        """Queue event with debouncing."""
        if self._should_ignore(path):
            return
        try:
            size = os.path.getsize(path)
            if size > self._max_size:
                logger.debug("Skipping oversized file: %s (%d MB)", path, size // (1024*1024))
                return
        except OSError:
            return

        with self._lock:
            self._pending[path] = time.time()

    def _start_processor(self) -> None:
        """Process debounced events periodically."""
        if not self._running:
            return
        self._process_pending()
        self._timer = threading.Timer(self._debounce, self._start_processor)
        self._timer.daemon = True
        self._timer.start()

    def _process_pending(self) -> None:
        """Process all pending events that have passed the debounce window."""
        now = time.time()
        to_process = []

        with self._lock:
            expired = [
                path for path, ts in self._pending.items()
                if now - ts >= self._debounce
            ]
            for path in expired:
                to_process.append(path)
                del self._pending[path]

        for path in to_process:
            if os.path.exists(path):
                try:
                    self._snapshot_cb(path, "modified")
                except Exception as e:
                    logger.error("Snapshot callback failed for %s: %s", path, e)

    def stop(self) -> None:
        self._running = False
        if self._timer:
            self._timer.cancel()


class CDPWatcher:
    """
    Continuous Data Protection watcher.
    Monitors protected directories and creates DAG snapshots on file changes.
    Automatically scans every changed file for ransomware threats.
    """

    def __init__(
        self,
        protected_dirs: Optional[list[str]] = None,
        debounce_seconds: float = 2.0,
        max_file_size_mb: int = 500,
    ):
        from .chunker import FastCDC  # type: ignore
        from .dag import ChunkStore, DAGLedger  # type: ignore

        self._dirs = protected_dirs or []
        self._chunker = FastCDC()
        self._ledger = DAGLedger()
        self._store = ChunkStore()
        self._observer = Observer()
        self._handler = CDPEventHandler(
            snapshot_callback=self._on_file_change,
            debounce_seconds=debounce_seconds,
            max_file_size_mb=max_file_size_mb,
        )
        self._running = False
        self._stats = {
            "snapshots_created": 0,
            "bytes_processed": 0,
            "chunks_stored": 0,
            "chunks_deduped": 0,
            "errors": 0,
            "auto_scans": 0,
            "threats_detected": 0,
        }

        # Threat detection engines (lazy-loaded)
        self._yara_engine = None
        self._ml_classifier = None

        # Predictive snapshot model
        self._access_patterns: dict[str, list[float]] = defaultdict(list)

    def start(self) -> None:
        """Start watching all protected directories."""
        if self._running:
            return

        for dir_path in self._dirs:
            if os.path.isdir(dir_path):
                self._observer.schedule(self._handler, dir_path, recursive=True)
                logger.info("CDP watching: %s", dir_path)
            else:
                logger.warning("Directory not found, skipping: %s", dir_path)

        self._observer.start()
        self._running = True
        logger.info("CDP watcher started for %d directories", len(self._dirs))

        # Auto-plant canary files in protected directories
        self._plant_canaries()

    def stop(self) -> None:
        """Stop the watcher."""
        self._running = False
        self._handler.stop()
        self._observer.stop()
        self._observer.join(timeout=5)
        logger.info("CDP watcher stopped")

    def add_directory(self, dir_path: str) -> bool:
        """Add a new directory to watch."""
        if not os.path.isdir(dir_path):
            return False
        self._dirs.append(dir_path)
        if self._running:
            self._observer.schedule(self._handler, dir_path, recursive=True)
        logger.info("Added CDP directory: %s", dir_path)
        return True

    def _on_file_change(self, file_path: str, event_type: str) -> None:
        """Handle a file change event — create DAG snapshot + auto threat scan."""
        if event_type == "deleted":
            # Record deletion in DAG (empty manifest)
            self._ledger.create_node(
                file_path=file_path,
                chunk_manifest=[],
                metadata={"deleted": True, "timestamp": time.time()},
            )
            return

        if event_type == "renamed_from":
            return  # Will be handled by renamed_to

        try:
            data = Path(file_path).read_bytes()
        except OSError as e:
            logger.debug("Cannot read %s: %s", file_path, e)
            self._stats["errors"] += 1
            return

        # Check if file actually changed
        head = self._ledger.get_file_head(file_path)
        content_hash = hashlib.blake2b(data, digest_size=32).hexdigest()
        if head and head.metadata.get("content_hash") == content_hash:
            return  # No change

        # Chunk the file
        chunks = self._chunker.chunk_data(data)
        manifest = []
        new_chunks = 0
        deduped_chunks = 0

        for chunk in chunks:
            is_new = self._store.store(chunk.hash, chunk.data)
            manifest.append((chunk.hash, chunk.offset))
            if is_new:
                new_chunks += 1
            else:
                deduped_chunks += 1

        # Compute delta if parent exists
        delta = b""
        if head and head.chunk_manifest:
            try:
                import bsdiff4  # type: ignore
                old_data = self._reassemble_from_node(head)
                if old_data:
                    delta = bsdiff4.diff(old_data, data)
            except ImportError:
                pass
            except Exception as e:
                logger.debug("Delta computation failed: %s", e)

        # Create DAG node
        stat = Path(file_path).stat()
        metadata = {
            "size": len(data),
            "content_hash": content_hash,
            "mtime": stat.st_mtime,
            "mode": stat.st_mode,
        }

        self._ledger.create_node(
            file_path=file_path,
            chunk_manifest=manifest,
            metadata=metadata,
            delta_patch=delta,
        )

        self._stats["snapshots_created"] += 1
        self._stats["bytes_processed"] += len(data)
        self._stats["chunks_stored"] += new_chunks
        self._stats["chunks_deduped"] += deduped_chunks

        # Track access pattern for predictive snapshot
        self._access_patterns[file_path].append(time.time())
        # Keep only last 100 timestamps
        if len(self._access_patterns[file_path]) > 100:
            self._access_patterns[file_path] = self._access_patterns[file_path][-100:]

        logger.debug(
            "CDP snapshot: %s (%d chunks, %d new, %d deduped)",
            file_path, len(chunks), new_chunks, deduped_chunks,
        )

        # Feed behavioral analyzer with write event (real entropy)
        try:
            from apps.threat_engine.analyzer import BehavioralAnalyzer, FileEvent as BFileEvent
            analyzer = BehavioralAnalyzer.get_instance()
            # Compute real Shannon entropy
            import numpy as np
            freq = np.zeros(256)
            for b in data[:8192]:  # First 8KB for speed
                freq[b] += 1
            freq = freq[freq > 0] / min(len(data), 8192)
            entropy = float(-np.sum(freq * np.log2(freq)))

            analyzer.ingest_event(BFileEvent(
                event_type="high_entropy" if entropy > 7.0 else "write",
                pid=os.getpid(),
                process_name="external",
                file_path=file_path,
                timestamp=time.time(),
                entropy_score=entropy,
                write_size=len(data),
            ))
        except Exception as e:
            logger.debug("Behavioral event feed failed: %s", e)

        # ── AUTO THREAT SCAN ──
        # Automatically scan every changed file for ransomware indicators
        self._auto_threat_scan(file_path, data)

    # ───────────────────────────────────────────────────────
    # CANARY FILE DEPLOYMENT
    # ───────────────────────────────────────────────────────

    # File extensions that naturally have high entropy (skip ML false positives)
    _HIGH_ENTROPY_WHITELIST = frozenset([
        '.zip', '.gz', '.bz2', '.xz', '.7z', '.rar', '.tar',
        '.jpg', '.jpeg', '.png', '.gif', '.webp', '.bmp', '.ico',
        '.mp3', '.mp4', '.avi', '.mkv', '.flac', '.ogg', '.wav',
        '.pdf', '.woff', '.woff2', '.ttf', '.otf',
        '.pyc', '.pyo', '.class', '.o', '.so', '.dll', '.exe',
    ])

    def _plant_canaries(self) -> None:
        """Auto-plant canary (honeypot) files in all protected directories."""
        try:
            from apps.threat_engine.analyzer import BehavioralAnalyzer
            analyzer = BehavioralAnalyzer.get_instance()
            total_planted = 0
            for dir_path in self._dirs:
                if os.path.isdir(dir_path):
                    planted = analyzer.plant_canary_files(dir_path)
                    total_planted += len(planted)
            if total_planted > 0:
                logger.info("Planted %d canary files across %d directories", total_planted, len(self._dirs))
        except Exception as e:
            logger.debug("Canary planting skipped: %s", e)

    # ───────────────────────────────────────────────────────
    # AUTO THREAT DETECTION
    # ───────────────────────────────────────────────────────

    def _auto_threat_scan(self, file_path: str, data: bytes) -> None:
        """
        Automatically scan a changed file for ransomware indicators.
        Runs YARA + ML + Behavioral analysis and pushes alerts via WebSocket.
        This is called on every file change — no human intervention needed.
        """
        try:
            # Lazy-load threat engines (avoids circular imports at init time)
            if self._yara_engine is None:
                from apps.threat_engine.yara_engine import YaraEngine  # type: ignore
                self._yara_engine = YaraEngine()
            if self._ml_classifier is None:
                from apps.threat_engine.ml.classifier import RansomwareClassifier  # type: ignore
                self._ml_classifier = RansomwareClassifier()

            from apps.threat_engine.analyzer import BehavioralAnalyzer  # type: ignore

            self._stats["auto_scans"] += 1

            # Skip false-positive-prone file types (compressed/media have natural high entropy)
            ext = os.path.splitext(file_path)[1].lower()
            is_whitelisted = ext in self._HIGH_ENTROPY_WHITELIST

            # Run all 3 detection layers
            yara_result = self._yara_engine.scan_file(file_path)
            ml_result = self._ml_classifier.classify_file(file_path)
            analyzer = BehavioralAnalyzer.get_instance()
            behavioral = analyzer.get_file_risk_context(file_path)

            # Aggregate risk score
            risk_scores = []
            if yara_result.get("matches"):
                risk_scores.append(0.95)  # YARA always counts
            if not is_whitelisted:
                # ML entropy scores only count for non-compressed/media files
                if ml_result.get("confidence", 0) > 0.5:
                    risk_scores.append(ml_result["confidence"])
                if behavioral.get("risk_score", 0) > 0.5:
                    risk_scores.append(behavioral["risk_score"])

            aggregate_risk = max(risk_scores) if risk_scores else 0.0

            if aggregate_risk <= 0.3:
                return  # File is clean, no alert needed

            # ── THREAT DETECTED ──
            self._stats["threats_detected"] += 1

            risk_level = (
                "critical" if aggregate_risk > 0.95
                else "high" if aggregate_risk > 0.85
                else "medium" if aggregate_risk > 0.5
                else "low"
            )

            matched_rules = [
                m.get("rule", "unknown")
                for m in yara_result.get("matches", [])
            ]

            logger.warning(
                "AUTO-DETECTED THREAT: %s — risk=%.2f level=%s yara=%s",
                file_path, aggregate_risk, risk_level, matched_rules,
            )

            # Generate a ThreatAlert and add to the behavioral analyzer
            import uuid
            alert = {
                "alert_id": str(uuid.uuid4()),
                "severity": risk_level,
                "category": "auto_scan",
                "description": (
                    f"Auto-detected: {file_path} — "
                    f"{risk_level} risk ({aggregate_risk*100:.0f}%) "
                    f"[YARA: {len(matched_rules)} rules, "
                    f"ML: {'ransomware' if ml_result.get('is_ransomware') else 'benign'}, "
                    f"Entropy: {ml_result.get('file_entropy', 0):.2f}]"
                ),
                "timestamp": time.time(),
                "source_pid": 0,
                "source_process": "cdp_watcher",
                "affected_files": [file_path],
                "risk_score": aggregate_risk,
                "mitre_technique": "T1486" if aggregate_risk > 0.85 else "",
                "file_path": file_path,
                "status": "active",
            }

            # Push to the behavioral analyzer's active threats list
            from apps.threat_engine.analyzer import ThreatAlert  # type: ignore
            threat_alert = ThreatAlert(
                alert_id=alert["alert_id"],
                severity=risk_level,
                category="auto_scan",
                description=alert["description"],
                timestamp=time.time(),
                source_pid=0,
                source_process="cdp_watcher",
                affected_files=[file_path],
                risk_score=aggregate_risk,
                mitre_technique=alert["mitre_technique"],
            )
            analyzer._active_threats.append(threat_alert)

            # Push real-time alert via WebSocket (so frontend updates instantly)
            try:
                from channels.layers import get_channel_layer  # type: ignore
                from asgiref.sync import async_to_sync  # type: ignore
                import json

                channel_layer = get_channel_layer()
                if channel_layer:
                    async_to_sync(channel_layer.group_send)(
                        "events",
                        {
                            "type": "broadcast_event",
                            "message": json.dumps({
                                "type": "threat",
                                "data": {
                                    "alerts": [alert],
                                    "risk_score": aggregate_risk,
                                },
                                "timestamp": time.time(),
                            }),
                        },
                    )
            except Exception as ws_err:
                logger.debug("WebSocket push failed: %s", ws_err)

            # Inject into pipeline event feed for Recovery tab visibility
            try:
                from apps.orchestrator.views import _get_pipeline  # type: ignore
                pipeline = _get_pipeline()
                pipeline.ingest_user_action("threat_detected", {
                    "file_path": file_path,
                    "risk_score": aggregate_risk,
                    "risk_level": risk_level,
                    "yara_rules": matched_rules,
                    "entropy": ml_result.get("file_entropy", 0),
                    "scan_type": "auto_cdp_scan",
                })
            except Exception:
                pass

        except Exception as e:
            logger.error("Auto threat scan failed for %s: %s", file_path, e)

    def _reassemble_from_node(self, node) -> Optional[bytes]:
        """Reassemble file data from a DAG node's chunk manifest."""
        parts = []
        for chunk_hash, offset in sorted(node.chunk_manifest, key=lambda x: x[1]):
            data = self._store.retrieve(chunk_hash)
            if data is None:
                return None
            parts.append((offset, data))
        parts.sort(key=lambda x: x[0])
        return b"".join(d for _, d in parts)

    # ───────────────────────────────────────────────────────
    # PREDICTIVE SNAPSHOT
    # ───────────────────────────────────────────────────────

    def predict_modification_probability(self, file_path: str) -> float:
        """
        Predict probability of file modification in next 60 seconds.
        Based on time-of-day patterns and recent access frequency.
        """
        timestamps = self._access_patterns.get(file_path, [])
        if len(timestamps) < 3:
            return 0.1  # Default low probability

        now = time.time()

        # Feature 1: Recent access frequency (last 5 minutes)
        recent = sum(1 for t in timestamps if now - t < 300)
        freq_score = min(recent / 10.0, 1.0)

        # Feature 2: Time-of-day pattern matching
        import datetime
        current_hour = datetime.datetime.now().hour
        hour_counts = defaultdict(int)
        for ts in timestamps:
            h = datetime.datetime.fromtimestamp(ts).hour
            hour_counts[h] += 1
        total = sum(hour_counts.values())
        tod_score = hour_counts.get(current_hour, 0) / max(total, 1)

        # Feature 3: Inter-arrival time regularity
        if len(timestamps) >= 3:
            intervals = [timestamps[i+1] - timestamps[i] for i in range(len(timestamps)-1)]
            avg_interval = sum(intervals) / len(intervals)
            time_since_last = now - timestamps[-1]
            if avg_interval > 0 and time_since_last < avg_interval * 2:
                interval_score = max(0, 1.0 - (time_since_last / avg_interval))
            else:
                interval_score = 0.0
        else:
            interval_score = 0.0

        # Weighted combination
        probability = 0.4 * freq_score + 0.3 * tod_score + 0.3 * interval_score
        return min(probability, 1.0)

    def run_predictive_snapshots(self) -> list[str]:
        """
        Create intention checkpoints for files with high modification probability.
        Called periodically by Celery beat.
        """
        snapshots = []
        for file_path in list(self._access_patterns.keys()):
            prob = self.predict_modification_probability(file_path)
            if prob > 0.6:
                if os.path.exists(file_path):
                    self._on_file_change(file_path, "predictive")
                    snapshots.append(file_path)
                    logger.info("Predictive snapshot: %s (prob=%.2f)", file_path, prob)
        return snapshots

    @property
    def stats(self) -> dict:
        return {
            **self._stats,
            "watched_directories": len(self._dirs),
            "tracked_files": len(self._access_patterns),
            "running": self._running,
            "auto_detection": True,
        }
