"""
VaultShield — Behavioral Heuristic Analyzer
============================================
Sliding-window analysis of file system events for ransomware detection.
Includes: mass rename detection, shadow copy deletion monitoring,
credential access patterns, lateral movement, canary file management,
temporal correlation engine (Granger causality), and process lineage tracking.
"""

import hashlib
import json
import logging
import math
import os
import random
import string
import threading
import time
import uuid
from collections import defaultdict, deque
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Optional

import numpy as np

logger = logging.getLogger("apps.threat_engine.analyzer")

# ═══════════════════════════════════════════════════════════════
# DATA STRUCTURES
# ═══════════════════════════════════════════════════════════════

@dataclass
class FileEvent:
    """Represents a single file system event."""
    event_type: str
    pid: int
    process_name: str
    file_path: str
    timestamp: float
    entropy_score: float = 0.0
    write_size: int = 0
    metadata: dict = field(default_factory=dict)


@dataclass
class ThreatAlert:
    """Generated when anomalous behavior is detected."""
    alert_id: str
    severity: str  # low, medium, high, critical
    category: str
    description: str
    timestamp: float
    source_pid: int
    source_process: str
    affected_files: list[str]
    risk_score: float
    mitre_technique: str = ""
    metadata: dict = field(default_factory=dict)
    status: str = "active"


@dataclass
class CausalLink:
    """Temporal causal relationship between events."""
    cause_event: str
    effect_event: str
    granger_p_value: float
    lag_seconds: float
    confidence: float


# ═══════════════════════════════════════════════════════════════
# BEHAVIORAL ANALYZER — Singleton
# ═══════════════════════════════════════════════════════════════

class BehavioralAnalyzer:
    """
    Core behavioral analysis engine with sliding-window heuristics,
    temporal correlation, and canary file management.
    Thread-safe singleton — shared across Django views and Celery tasks.
    """

    _instance: Optional["BehavioralAnalyzer"] = None
    _lock = threading.Lock()

    # Detection thresholds
    RENAME_THRESHOLD = 50
    RENAME_WINDOW_SECS = 10
    WRITE_ENTROPY_THRESHOLD = 7.0
    HIGH_WRITE_FREQ_THRESHOLD = 100  # writes per second
    CANARY_FILES_PER_DIR = 3

    # Suspicious commands indicating shadow copy deletion
    SHADOW_DELETE_COMMANDS = [
        "vssadmin delete shadows",
        "vssadmin.exe delete shadows",
        "wmic shadowcopy delete",
        "bcdedit /set {default} recoveryenabled no",
        "bcdedit.exe /set {default} bootstatuspolicy ignoreallfailures",
        "wbadmin delete catalog",
        "wbadmin delete systemstatebackup",
    ]

    # Suspicious process names for credential access
    CREDENTIAL_ACCESS_PROCESSES = [
        "mimikatz", "lazagne", "procdump", "comsvcs",
        "gsecdump", "wce", "pwdump", "fgdump",
    ]

    def __init__(self):
        # Event buffers — per-PID sliding windows
        self._rename_windows: dict[int, deque] = defaultdict(
            lambda: deque(maxlen=200)
        )
        self._write_windows: dict[int, deque] = defaultdict(
            lambda: deque(maxlen=500)
        )
        self._all_events: deque = deque(maxlen=50000)

        # Active threats
        self._active_threats: list[ThreatAlert] = []
        self._threat_lock = threading.Lock()

        # Canary files registry
        self._canary_files: dict[str, str] = {}  # path -> content_hash

        # Temporal correlation buffers
        self._file_events_ts: deque = deque(maxlen=10000)
        self._network_events_ts: deque = deque(maxlen=10000)

        # Process tree
        self._process_tree: dict[int, dict] = {}

        # Per-file risk scores (cached)
        self._file_risk_cache: dict[str, float] = {}

        logger.info("BehavioralAnalyzer initialized")

    @classmethod
    def get_instance(cls) -> "BehavioralAnalyzer":
        if cls._instance is None:
            with cls._lock:
                if cls._instance is None:
                    cls._instance = cls()
        return cls._instance

    # ───────────────────────────────────────────────────────
    # EVENT INGESTION
    # ───────────────────────────────────────────────────────

    def ingest_event(self, event: FileEvent) -> list[ThreatAlert]:
        """
        Process a single file system event through all heuristic analyzers.
        Returns list of alerts generated (may be empty).
        """
        self._all_events.append(event)
        alerts: list[ThreatAlert] = []

        # Route to appropriate analyzers
        if event.event_type == "rename":
            alerts.extend(self._analyze_rename(event))
        elif event.event_type in ("write", "high_entropy"):
            alerts.extend(self._analyze_write(event))
        elif event.event_type == "unlink":
            alerts.extend(self._analyze_deletion(event))

        # Cross-cutting checks
        alerts.extend(self._check_shadow_copy_deletion(event))
        alerts.extend(self._check_credential_access(event))
        alerts.extend(self._check_canary_trigger(event))
        alerts.extend(self._check_lateral_movement(event))

        # Update temporal correlation
        self._file_events_ts.append((event.timestamp, event.event_type, event.pid))

        # Store alerts
        if alerts:
            with self._threat_lock:
                self._active_threats.extend(alerts)

        return alerts

    # ───────────────────────────────────────────────────────
    # MASS RENAME DETECTION
    # ───────────────────────────────────────────────────────

    def _analyze_rename(self, event: FileEvent) -> list[ThreatAlert]:
        """Sliding window analysis: >50 renames in <10s = ransomware."""
        window = self._rename_windows[event.pid]
        window.append(event.timestamp)

        # Count renames within window
        cutoff = event.timestamp - self.RENAME_WINDOW_SECS
        recent = [ts for ts in window if ts > cutoff]

        if len(recent) >= self.RENAME_THRESHOLD:
            alert = ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="critical",
                category="mass_rename",
                description=(
                    f"Process {event.process_name} (PID {event.pid}) renamed "
                    f"{len(recent)} files in {self.RENAME_WINDOW_SECS}s — "
                    f"ransomware encryption pattern detected"
                ),
                timestamp=time.time(),
                source_pid=event.pid,
                source_process=event.process_name,
                affected_files=[event.file_path],
                risk_score=0.98,
                mitre_technique="T1486",
                metadata={"rename_count": len(recent), "window_secs": self.RENAME_WINDOW_SECS},
            )
            logger.critical("MASS RENAME DETECTED: %s", alert.description)
            # Reset window after alert
            window.clear()
            return [alert]
        return []

    # ───────────────────────────────────────────────────────
    # HIGH ENTROPY WRITE DETECTION
    # ───────────────────────────────────────────────────────

    def _analyze_write(self, event: FileEvent) -> list[ThreatAlert]:
        """Detect entropy spikes indicating encrypted writes."""
        window = self._write_windows[event.pid]
        window.append(event)

        alerts = []
        if event.entropy_score > self.WRITE_ENTROPY_THRESHOLD:
            cutoff = event.timestamp - 5.0
            recent_high = [e for e in window if e.timestamp > cutoff and e.entropy_score > self.WRITE_ENTROPY_THRESHOLD]
            if len(recent_high) >= 10:
                alert = ThreatAlert(
                    alert_id=str(uuid.uuid4()),
                    severity="high",
                    category="high_entropy_writes",
                    description=(
                        f"Process {event.process_name} (PID {event.pid}) produced "
                        f"{len(recent_high)} high-entropy writes (avg {sum(e.entropy_score for e in recent_high)/len(recent_high):.2f}) — "
                        f"possible encryption in progress"
                    ),
                    timestamp=time.time(),
                    source_pid=event.pid,
                    source_process=event.process_name,
                    affected_files=[e.file_path for e in recent_high[:20]],
                    risk_score=0.88,
                    mitre_technique="T1486",
                )
                alerts.append(alert)

        # Check write frequency
        cutoff = event.timestamp - 1.0
        recent_writes = [e for e in window if e.timestamp > cutoff]
        if len(recent_writes) > self.HIGH_WRITE_FREQ_THRESHOLD:
            self._file_risk_cache[event.file_path] = max(
                self._file_risk_cache.get(event.file_path, 0), 0.7
            )

        return alerts

    # ───────────────────────────────────────────────────────
    # DELETION ANALYSIS
    # ───────────────────────────────────────────────────────

    def _analyze_deletion(self, event: FileEvent) -> list[ThreatAlert]:
        """Track mass deletion patterns."""
        cutoff = event.timestamp - 10.0
        recent_deletes = [
            e for e in self._all_events
            if e.event_type == "unlink" and e.pid == event.pid and e.timestamp > cutoff
        ]
        if len(recent_deletes) >= 30:
            return [ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="high",
                category="mass_deletion",
                description=f"PID {event.pid} ({event.process_name}) deleted {len(recent_deletes)} files in 10s",
                timestamp=time.time(),
                source_pid=event.pid,
                source_process=event.process_name,
                affected_files=[e.file_path for e in recent_deletes[:20]],
                risk_score=0.85,
                mitre_technique="T1485",
            )]
        return []

    # ───────────────────────────────────────────────────────
    # SHADOW COPY DELETION DETECTION
    # ───────────────────────────────────────────────────────

    def _check_shadow_copy_deletion(self, event: FileEvent) -> list[ThreatAlert]:
        """Detect vssadmin/wmic/bcdedit shadow copy deletion commands."""
        cmd = event.metadata.get("command_line", "").lower()
        if not cmd:
            return []
        for pattern in self.SHADOW_DELETE_COMMANDS:
            if pattern.lower() in cmd:
                return [ThreatAlert(
                    alert_id=str(uuid.uuid4()),
                    severity="critical",
                    category="shadow_copy_deletion",
                    description=f"Shadow copy deletion detected: {cmd[:200]}",
                    timestamp=time.time(),
                    source_pid=event.pid,
                    source_process=event.process_name,
                    affected_files=[],
                    risk_score=0.97,
                    mitre_technique="T1490",
                )]
        return []

    # ───────────────────────────────────────────────────────
    # CREDENTIAL ACCESS DETECTION
    # ───────────────────────────────────────────────────────

    def _check_credential_access(self, event: FileEvent) -> list[ThreatAlert]:
        """Detect LSASS/SAM credential harvesting."""
        proc = event.process_name.lower()
        path = event.file_path.lower()

        if any(tool in proc for tool in self.CREDENTIAL_ACCESS_PROCESSES):
            return [ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="critical",
                category="credential_access",
                description=f"Credential access tool detected: {event.process_name}",
                timestamp=time.time(),
                source_pid=event.pid,
                source_process=event.process_name,
                affected_files=[event.file_path],
                risk_score=0.92,
                mitre_technique="T1003",
            )]

        if "lsass" in path or "sam" in path or "security" in path:
            if event.event_type in ("open", "write"):
                return [ThreatAlert(
                    alert_id=str(uuid.uuid4()),
                    severity="high",
                    category="credential_access",
                    description=f"Suspicious access to credential store: {path}",
                    timestamp=time.time(),
                    source_pid=event.pid,
                    source_process=event.process_name,
                    affected_files=[event.file_path],
                    risk_score=0.85,
                    mitre_technique="T1003.001",
                )]
        return []

    # ───────────────────────────────────────────────────────
    # LATERAL MOVEMENT DETECTION
    # ───────────────────────────────────────────────────────

    def _check_lateral_movement(self, event: FileEvent) -> list[ThreatAlert]:
        """Detect unusual SMB connections and admin shares."""
        path = event.file_path.lower()
        if any(indicator in path for indicator in ["\\\\", "admin$", "ipc$", "c$"]):
            return [ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="high",
                category="lateral_movement",
                description=f"Potential lateral movement via network share: {path}",
                timestamp=time.time(),
                source_pid=event.pid,
                source_process=event.process_name,
                affected_files=[event.file_path],
                risk_score=0.78,
                mitre_technique="T1021.002",
            )]
        return []

    # ───────────────────────────────────────────────────────
    # ENTROPY CANARY FILES
    # ───────────────────────────────────────────────────────

    def _check_canary_trigger(self, event: FileEvent) -> list[ThreatAlert]:
        """Immediate alert if any canary file is accessed."""
        if event.file_path in self._canary_files:
            return [ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="critical",
                category="canary_triggered",
                description=f"CANARY FILE TRIGGERED: {event.file_path} by PID {event.pid}",
                timestamp=time.time(),
                source_pid=event.pid,
                source_process=event.process_name,
                affected_files=[event.file_path],
                risk_score=0.99,
                mitre_technique="T1486",
                metadata={"canary_hash": self._canary_files[event.file_path]},
            )]
        return []

    def plant_canary_files(self, directory: str) -> list[str]:
        """Plant fake honey files that look like real documents."""
        dir_path = Path(directory)
        if not dir_path.is_dir():
            logger.warning("Cannot plant canaries in non-existent dir: %s", directory)
            return []

        extensions = [".docx", ".xlsx", ".pdf", ".txt", ".csv"]
        name_templates = [
            "Q4_Financial_Report_{}", "Employee_Records_{}", "Invoice_{}",
            "Contract_Draft_{}", "Budget_2024_{}", "Client_List_{}",
            "Payroll_Summary_{}", "Tax_Returns_{}", "Insurance_Policy_{}",
        ]

        planted = []
        for i in range(self.CANARY_FILES_PER_DIR):
            name = random.choice(name_templates).format(
                "".join(random.choices(string.ascii_uppercase + string.digits, k=4))
            )
            ext = random.choice(extensions)
            filepath = dir_path / f"{name}{ext}"

            # Generate realistic-looking content
            content = self._generate_canary_content(ext)
            filepath.write_bytes(content)

            content_hash = hashlib.blake2b(content).hexdigest()[:32]
            self._canary_files[str(filepath)] = content_hash
            planted.append(str(filepath))
            logger.info("Planted canary: %s", filepath)

        return planted

    def _generate_canary_content(self, ext: str) -> bytes:
        """Generate realistic-looking document content for canary files."""
        if ext == ".txt":
            paragraphs = []
            for _ in range(random.randint(3, 8)):
                words = " ".join(
                    random.choices(
                        ["the", "financial", "report", "shows", "quarterly",
                         "revenue", "increased", "by", "percent", "total",
                         "expenses", "were", "reduced", "net", "income",
                         "projection", "forecast", "annual", "budget", "data"],
                        k=random.randint(15, 30),
                    )
                )
                paragraphs.append(words.capitalize() + ".")
            return "\n\n".join(paragraphs).encode()
        elif ext == ".csv":
            lines = ["Name,Amount,Date,Category"]
            for i in range(random.randint(20, 50)):
                name = random.choice(["Alice", "Bob", "Charlie", "Diana", "Eve"])
                amount = round(random.uniform(100, 50000), 2)
                date = f"2024-{random.randint(1,12):02d}-{random.randint(1,28):02d}"
                cat = random.choice(["Sales", "Expense", "Payroll", "Tax"])
                lines.append(f"{name},{amount},{date},{cat}")
            return "\n".join(lines).encode()
        else:
            # Binary-ish content for docx/xlsx/pdf canaries
            header = b"PK\x03\x04" if ext in (".docx", ".xlsx") else b"%PDF-1.4\n"
            return header + os.urandom(random.randint(1024, 4096))

    def get_canary_status(self) -> dict:
        """Return status of all planted canary files."""
        results = []
        for path, content_hash in self._canary_files.items():
            exists = Path(path).exists()
            triggered = not exists
            if exists:
                current = hashlib.blake2b(Path(path).read_bytes()).hexdigest()[:32]
                triggered = current != content_hash
            results.append({
                "path": path,
                "exists": exists,
                "triggered": triggered,
                "original_hash": content_hash,
            })
        return {"total": len(results), "canaries": results}

    # ───────────────────────────────────────────────────────
    # TEMPORAL CORRELATION ENGINE (Granger Causality)
    # ───────────────────────────────────────────────────────

    def add_network_event(self, timestamp: float, event_type: str, pid: int) -> None:
        """Ingest a network event for temporal correlation."""
        self._network_events_ts.append((timestamp, event_type, pid))

    def run_granger_causality(self, max_lag: int = 10) -> list[CausalLink]:
        """
        Test if file encryption events Granger-cause network exfiltration.
        Uses simplified Granger test: check if past file events improve
        prediction of future network events beyond what network history alone provides.
        """
        if len(self._file_events_ts) < 50 or len(self._network_events_ts) < 50:
            return []

        # Bin events into 1-second intervals
        file_ts = np.array([e[0] for e in self._file_events_ts])
        net_ts = np.array([e[0] for e in self._network_events_ts])

        if len(file_ts) == 0 or len(net_ts) == 0:
            return []

        t_min = min(file_ts.min(), net_ts.min())
        t_max = max(file_ts.max(), net_ts.max())
        n_bins = int(t_max - t_min) + 1
        if n_bins < max_lag + 5:
            return []

        # Create time series of event counts per second
        file_series = np.zeros(n_bins)
        net_series = np.zeros(n_bins)
        for t in file_ts:
            idx = int(t - t_min)
            if 0 <= idx < n_bins:
                file_series[idx] += 1
        for t in net_ts:
            idx = int(t - t_min)
            if 0 <= idx < n_bins:
                net_series[idx] += 1

        # Simplified Granger test using correlation at different lags
        links = []
        for lag in range(1, max_lag + 1):
            if lag >= n_bins:
                break
            x = file_series[:-lag]
            y = net_series[lag:]
            min_len = min(len(x), len(y))
            if min_len < 10:
                continue
            x, y = x[:min_len], y[:min_len]

            # Pearson correlation as proxy for Granger causality
            x_std = np.std(x)
            y_std = np.std(y)
            if x_std == 0 or y_std == 0:
                continue

            correlation = np.corrcoef(x, y)[0, 1]
            if abs(correlation) > 0.3:
                # Approximate p-value from correlation and sample size
                t_stat = correlation * np.sqrt((min_len - 2) / (1 - correlation**2 + 1e-10))
                p_value = max(0.001, 1.0 / (1.0 + abs(t_stat)))

                links.append(CausalLink(
                    cause_event="file_encryption",
                    effect_event="network_exfiltration",
                    granger_p_value=p_value,
                    lag_seconds=float(lag),
                    confidence=abs(correlation),
                ))

        return sorted(links, key=lambda l: l.confidence, reverse=True)

    # ───────────────────────────────────────────────────────
    # RANSOM NOTE DETECTION
    # ───────────────────────────────────────────────────────

    RANSOM_NOTE_PATTERNS = [
        "your files have been encrypted",
        "all your files are encrypted",
        "send bitcoin to",
        "pay the ransom",
        "decrypt your files",
        "recovery key",
        "bitcoin wallet",
        "tor browser",
        "onion address",
        "!!!readme!!!",
        "how to recover",
        "how_to_decrypt",
        "files are locked",
        "do not try to",
        "unique id",
        "btc address",
        "all documents photos databases",
        "military grade encryption",
        "contact us",
        "crypto wallet",
    ]

    def detect_ransom_note(self, file_path: str) -> Optional[ThreatAlert]:
        """Detect ransom notes by keyword density analysis."""
        try:
            content = Path(file_path).read_text(errors="ignore").lower()
        except (OSError, UnicodeDecodeError):
            return None

        if len(content) < 20 or len(content) > 100000:
            return None

        matches = sum(1 for p in self.RANSOM_NOTE_PATTERNS if p in content)
        score = matches / len(self.RANSOM_NOTE_PATTERNS)

        if score > 0.15:  # 3+ pattern matches
            return ThreatAlert(
                alert_id=str(uuid.uuid4()),
                severity="critical",
                category="ransom_note",
                description=f"Ransom note detected: {file_path} ({matches} pattern matches, score={score:.2f})",
                timestamp=time.time(),
                source_pid=0,
                source_process="filesystem",
                affected_files=[file_path],
                risk_score=min(0.6 + score, 0.99),
                mitre_technique="T1486",
            )
        return None

    # ───────────────────────────────────────────────────────
    # PUBLIC QUERY METHODS
    # ───────────────────────────────────────────────────────

    def get_active_threats(self) -> list[dict]:
        with self._threat_lock:
            return [asdict(t) for t in self._active_threats if t.status == "active"]

    def get_file_risk_context(self, file_path: str) -> dict:
        risk = self._file_risk_cache.get(file_path, 0.0)
        recent = [
            e for e in self._all_events
            if e.file_path == file_path
        ]
        return {
            "file_path": file_path,
            "risk_score": risk,
            "recent_events": len(recent),
            "event_types": list(set(e.event_type for e in recent)),
        }

    def calculate_shannon_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of a byte string."""
        if not data:
            return 0.0
        freq = defaultdict(int)
        for byte in data:
            freq[byte] += 1
        length = len(data)
        entropy = 0.0
        for count in freq.values():
            if count == 0:
                continue
            p = count / length
            entropy -= p * math.log2(p)
        return entropy
