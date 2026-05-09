"""
VaultShield — Core Orchestrator Event Pipeline
================================================
Central nervous system that routes events through the detection→response chain.
eBPF event → Threat Engine → Risk Score → Snapshot → Alert → Response Action.
"""

import json
import logging
import os
import time
import uuid
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Callable, Optional

logger = logging.getLogger("apps.orchestrator.pipeline")


class ResponseAction(str, Enum):
    """Available response actions for threat events."""
    MONITOR = "MONITOR"
    SOFT_BLOCK = "SOFT_BLOCK"
    PROCESS_KILL = "PROCESS_KILL"
    NETWORK_ISOLATE = "NETWORK_ISOLATE"
    FULL_QUARANTINE = "FULL_QUARANTINE"
    AUTO_RECOVER = "AUTO_RECOVER"


@dataclass
class PipelineEvent:
    """Event flowing through the orchestrator pipeline."""
    event_id: str
    event_type: str
    source: str         # "ebpf", "watcher", "yara", "ml", "user"
    timestamp: float
    data: dict = field(default_factory=dict)
    risk_score: float = 0.0
    action_taken: str = ""
    processed: bool = False


class EventPipeline:
    """
    Core event pipeline that orchestrates the full detection→response flow.
    Events flow: Ingest → Analyze → Score → Decide → Act → Notify.
    """

    # Risk thresholds (from settings)
    SOFT_BLOCK_THRESHOLD = 0.85
    HARD_KILL_THRESHOLD = 0.95

    def __init__(self):
        self._handlers: list[Callable[[PipelineEvent], PipelineEvent]] = []
        self._event_log: list[PipelineEvent] = []
        self._notification_callbacks: list[Callable[[dict], None]] = []
        self._running = False

        # Register default pipeline stages
        self._register_default_stages()

    def _register_default_stages(self) -> None:
        """Register the standard pipeline processing stages."""
        self._handlers = [
            self._stage_enrich,
            self._stage_analyze,
            self._stage_score,
            self._stage_decide,
            self._stage_act,
            self._stage_notify,
        ]

    def add_notification_callback(self, callback: Callable[[dict], None]) -> None:
        """Add a callback for event notifications (e.g., WebSocket broadcast)."""
        self._notification_callbacks.append(callback)

    # ───────────────────────────────────────────────────────
    # PIPELINE PROCESSING
    # ───────────────────────────────────────────────────────

    def process_event(self, event: PipelineEvent) -> PipelineEvent:
        """Process an event through all pipeline stages."""
        logger.debug("Pipeline processing: %s (%s)", event.event_id, event.event_type)

        for handler in self._handlers:
            try:
                event = handler(event)
            except Exception as e:
                logger.error("Pipeline stage %s failed: %s", handler.__name__, e)

        event.processed = True
        self._event_log.append(event)
        return event

    def ingest_ebpf_event(self, raw_event: dict) -> PipelineEvent:
        """Ingest a raw eBPF event into the pipeline."""
        event = PipelineEvent(
            event_id=str(uuid.uuid4()),
            event_type=raw_event.get("event_type", "unknown"),
            source="ebpf",
            timestamp=raw_event.get("timestamp", time.time()),
            data=raw_event,
        )
        return self.process_event(event)

    def ingest_watcher_event(self, file_path: str, change_type: str) -> PipelineEvent:
        """Ingest a file watcher event."""
        event = PipelineEvent(
            event_id=str(uuid.uuid4()),
            event_type=change_type,
            source="watcher",
            timestamp=time.time(),
            data={"file_path": file_path, "change_type": change_type},
        )
        return self.process_event(event)

    def ingest_user_action(self, action: str, data: dict) -> PipelineEvent:
        """Ingest a user-initiated action."""
        event = PipelineEvent(
            event_id=str(uuid.uuid4()),
            event_type=action,
            source="user",
            timestamp=time.time(),
            data=data,
        )
        return self.process_event(event)

    # ───────────────────────────────────────────────────────
    # PIPELINE STAGES
    # ───────────────────────────────────────────────────────

    def _stage_enrich(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 1: Enrich event with additional context."""
        # Add process info if PID available
        pid = event.data.get("pid")
        if pid:
            try:
                import psutil
                proc = psutil.Process(pid)
                event.data["process_info"] = {
                    "name": proc.name(),
                    "exe": proc.exe(),
                    "cmdline": proc.cmdline(),
                    "ppid": proc.ppid(),
                    "create_time": proc.create_time(),
                    "cpu_percent": proc.cpu_percent(),
                    "memory_mb": proc.memory_info().rss / (1024 * 1024),
                }
            except Exception:
                pass

        return event

    def _stage_analyze(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 2: Run through threat analysis engines."""
        from apps.threat_engine.analyzer import BehavioralAnalyzer, FileEvent

        analyzer = BehavioralAnalyzer.get_instance()

        # Convert pipeline event to FileEvent for analyzer
        file_event = FileEvent(
            event_type=event.event_type,
            pid=event.data.get("pid", 0),
            process_name=event.data.get("process_name", event.data.get("comm", "unknown")),
            file_path=event.data.get("file_path", event.data.get("filename", "")),
            timestamp=event.timestamp,
            entropy_score=event.data.get("entropy_score", 0.0),
            write_size=event.data.get("write_size", 0),
            metadata=event.data,
        )

        alerts = analyzer.ingest_event(file_event)
        if alerts:
            event.data["alerts"] = [
                {
                    "alert_id": a.alert_id,
                    "severity": a.severity,
                    "category": a.category,
                    "description": a.description,
                    "risk_score": a.risk_score,
                    "mitre_technique": a.mitre_technique,
                }
                for a in alerts
            ]
            # Use highest alert risk score
            event.risk_score = max(a.risk_score for a in alerts)

        # Check for ransom notes on new text files
        file_path = event.data.get("file_path", "")
        if event.event_type in ("created", "modified") and file_path.endswith((".txt", ".html", ".hta")):
            note_alert = analyzer.detect_ransom_note(file_path)
            if note_alert:
                event.risk_score = max(event.risk_score, note_alert.risk_score)
                alerts_list = event.data.setdefault("alerts", [])
                alerts_list.append({
                    "alert_id": note_alert.alert_id,
                    "severity": note_alert.severity,
                    "category": note_alert.category,
                    "description": note_alert.description,
                    "risk_score": note_alert.risk_score,
                })

        return event

    def _stage_score(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 3: Compute aggregate risk score."""
        scores = [event.risk_score]

        # Factor in entropy
        entropy = event.data.get("entropy_score", 0.0)
        if entropy > 7.0:
            scores.append(0.7 + (entropy - 7.0) * 0.3)

        # Factor in mass rename
        if event.event_type in ("mass_rename", "MASS_RENAME"):
            scores.append(0.98)

        # Factor in ML prediction
        ml_score = event.data.get("ml_confidence", 0.0)
        if ml_score > 0.5:
            scores.append(ml_score)

        event.risk_score = max(scores) if scores else 0.0
        return event

    def _stage_decide(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 4: Decide response action based on risk score."""
        if event.risk_score >= self.HARD_KILL_THRESHOLD:
            event.action_taken = ResponseAction.FULL_QUARANTINE.value
        elif event.risk_score >= self.SOFT_BLOCK_THRESHOLD:
            event.action_taken = ResponseAction.SOFT_BLOCK.value
        elif event.risk_score >= 0.5:
            event.action_taken = ResponseAction.MONITOR.value
        else:
            event.action_taken = ""

        if event.action_taken:
            logger.warning(
                "Action decided: %s (risk=%.3f) for %s",
                event.action_taken, event.risk_score, event.event_type,
            )

        return event

    def _stage_act(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 5: Execute the decided action — REAL process management."""
        action = event.action_taken
        if not action:
            return event

        pid = event.data.get("pid")

        if action == ResponseAction.FULL_QUARANTINE.value:
            logger.critical("FULL QUARANTINE for PID %s", pid)
            # 1. Emergency snapshot of protected dirs
            self._trigger_emergency_snapshot(event)
            # 2. Kill the process for real
            kill_result = self._kill_process(pid)
            event.data["action_result"] = kill_result

        elif action == ResponseAction.SOFT_BLOCK.value:
            logger.warning("SOFT BLOCK for PID %s", pid)
            self._trigger_emergency_snapshot(event)
            # Suspend the process (SIGSTOP)
            suspend_result = self._suspend_process(pid)
            event.data["action_result"] = suspend_result

        elif action == ResponseAction.PROCESS_KILL.value:
            logger.warning("PROCESS KILL for PID %s", pid)
            kill_result = self._kill_process(pid)
            event.data["action_result"] = kill_result

        elif action == ResponseAction.MONITOR.value:
            event.data["action_result"] = "monitoring_increased"

        return event

    def _kill_process(self, pid: int | None) -> str:
        """Kill a process by PID using psutil. Returns result string."""
        if pid is None:
            return "no_pid_provided"
        if pid < 100:
            logger.warning("Refusing to kill system process PID %d", pid)
            return "refused_system_process"
        if pid == os.getpid():
            logger.warning("Refusing to kill own process PID %d", pid)
            return "refused_self"
        try:
            import psutil
            proc = psutil.Process(pid)
            proc_name = proc.name()
            proc.kill()
            logger.critical("KILLED process %s (PID %d)", proc_name, pid)
            return f"killed:{proc_name}"
        except ImportError:
            # Fallback to os.kill
            import signal
            try:
                os.kill(pid, signal.SIGKILL)
                logger.critical("KILLED PID %d via os.kill", pid)
                return f"killed_via_signal:{pid}"
            except ProcessLookupError:
                return "process_not_found"
            except PermissionError:
                return "permission_denied"
        except Exception as e:
            logger.error("Failed to kill PID %s: %s", pid, e)
            return f"error:{e}"

    def _suspend_process(self, pid: int | None) -> str:
        """Suspend (SIGSTOP) a process by PID. Returns result string."""
        if pid is None:
            return "no_pid_provided"
        if pid < 100:
            return "refused_system_process"
        if pid == os.getpid():
            return "refused_self"
        try:
            import psutil
            proc = psutil.Process(pid)
            proc_name = proc.name()
            proc.suspend()
            logger.warning("SUSPENDED process %s (PID %d)", proc_name, pid)
            return f"suspended:{proc_name}"
        except ImportError:
            import signal
            try:
                os.kill(pid, signal.SIGSTOP)
                return f"suspended_via_signal:{pid}"
            except ProcessLookupError:
                return "process_not_found"
            except PermissionError:
                return "permission_denied"
        except Exception as e:
            logger.error("Failed to suspend PID %s: %s", pid, e)
            return f"error:{e}"

    def _stage_notify(self, event: PipelineEvent) -> PipelineEvent:
        """Stage 6: Broadcast event to all notification channels."""
        if event.risk_score < 0.3 and not event.action_taken:
            return event

        notification = {
            "event_id": event.event_id,
            "event_type": event.event_type,
            "risk_score": event.risk_score,
            "action": event.action_taken,
            "timestamp": event.timestamp,
            "source": event.source,
            "file_path": event.data.get("file_path", ""),
            "alerts": event.data.get("alerts", []),
        }

        for callback in self._notification_callbacks:
            try:
                callback(notification)
            except Exception as e:
                logger.error("Notification callback failed: %s", e)

        return event

    def _trigger_emergency_snapshot(self, event: PipelineEvent) -> None:
        """Trigger an emergency snapshot via the recovery orchestrator."""
        try:
            from apps.dag_vault.recovery import RecoveryOrchestrator
            from django.conf import settings

            orchestrator = RecoveryOrchestrator()
            dirs = getattr(settings, "VAULTSHIELD", {}).get(
                "PROTECTED_DIRECTORIES", ["/protected"]
            )
            result = orchestrator.emergency_snapshot(dirs)
            event.data["emergency_snapshot"] = result
        except Exception as e:
            logger.error("Emergency snapshot failed: %s", e)

    # ───────────────────────────────────────────────────────
    # QUERY METHODS
    # ───────────────────────────────────────────────────────

    def get_recent_events(self, limit: int = 100) -> list[dict]:
        """Get recent pipeline events."""
        events = self._event_log[-limit:]
        return [
            {
                "event_id": e.event_id,
                "event_type": e.event_type,
                "source": e.source,
                "risk_score": e.risk_score,
                "action": e.action_taken,
                "timestamp": e.timestamp,
                "file_path": e.data.get("file_path", ""),
                "risk_level": e.data.get("risk_level", ""),
                "yara_rules": e.data.get("yara_rules", []),
                "entropy": e.data.get("entropy", 0),
            }
            for e in reversed(events)
        ]

    def get_stats(self) -> dict:
        total = len(self._event_log)
        high_risk = sum(1 for e in self._event_log if e.risk_score > 0.85)
        actions = sum(1 for e in self._event_log if e.action_taken)
        return {
            "total_events_processed": total,
            "high_risk_events": high_risk,
            "actions_taken": actions,
            "pipeline_stages": len(self._handlers),
        }
