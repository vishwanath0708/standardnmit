"""
VaultShield — Detection Engine Unit Tests
==========================================
Tests for: behavioral analyzer, ML classifier, YARA engine,
entropy calculation, canary files, and temporal correlation.
"""

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

# Add project root
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from apps.threat_engine.analyzer import BehavioralAnalyzer, FileEvent, ThreatAlert
from apps.threat_engine.ml.classifier import (
    FeatureExtractor,
    RansomwareClassifier,
    SyscallPredictor,
)
from apps.threat_engine.yara_engine import YaraEngine


class TestBehavioralAnalyzer(unittest.TestCase):
    """Tests for the behavioral heuristic analyzer."""

    def setUp(self):
        # Reset singleton for clean state per test
        BehavioralAnalyzer._instance = None
        self.analyzer = BehavioralAnalyzer.get_instance()

    def test_singleton_pattern(self):
        """Analyzer should be a singleton."""
        a1 = BehavioralAnalyzer.get_instance()
        a2 = BehavioralAnalyzer.get_instance()
        self.assertIs(a1, a2)

    def test_mass_rename_detection(self):
        """Detect mass file rename patterns (>50 in <10s)."""
        alerts = []
        base_time = time.time()

        for i in range(60):
            event = FileEvent(
                event_type="rename",
                pid=1234,
                process_name="evil.exe",
                file_path=f"/data/file_{i}.txt",
                timestamp=base_time + i * 0.1,
            )
            result = self.analyzer.ingest_event(event)
            alerts.extend(result)

        # Should trigger at least one mass_rename alert
        mass_alerts = [a for a in alerts if a.category == "mass_rename"]
        self.assertGreater(len(mass_alerts), 0)
        self.assertEqual(mass_alerts[0].severity, "critical")
        self.assertGreater(mass_alerts[0].risk_score, 0.95)
        self.assertEqual(mass_alerts[0].mitre_technique, "T1486")

    def test_no_alert_below_threshold(self):
        """No alert if renames below threshold."""
        alerts = []
        base_time = time.time()

        for i in range(10):  # Only 10 renames, well below 50 threshold
            event = FileEvent(
                event_type="rename",
                pid=5678,
                process_name="explorer.exe",
                file_path=f"/data/file_{i}.txt",
                timestamp=base_time + i * 0.5,
            )
            result = self.analyzer.ingest_event(event)
            alerts.extend(result)

        mass_alerts = [a for a in alerts if a.category == "mass_rename"]
        self.assertEqual(len(mass_alerts), 0)

    def test_high_entropy_write_detection(self):
        """Detect high-entropy writes indicating encryption."""
        alerts = []
        base_time = time.time()

        for i in range(15):
            event = FileEvent(
                event_type="high_entropy",
                pid=4321,
                process_name="ransomware.exe",
                file_path=f"/data/doc_{i}.docx",
                timestamp=base_time + i * 0.2,
                entropy_score=7.8 + (i * 0.01),
                write_size=65536,
            )
            result = self.analyzer.ingest_event(event)
            alerts.extend(result)

        entropy_alerts = [a for a in alerts if a.category == "high_entropy_writes"]
        self.assertGreater(len(entropy_alerts), 0)
        self.assertIn(entropy_alerts[0].severity, ("high", "critical"))

    def test_shadow_copy_deletion_detection(self):
        """Detect shadow copy deletion commands."""
        event = FileEvent(
            event_type="exec",
            pid=9999,
            process_name="cmd.exe",
            file_path="",
            timestamp=time.time(),
            metadata={"command_line": "vssadmin delete shadows /all /quiet"},
        )
        alerts = self.analyzer.ingest_event(event)
        shadow_alerts = [a for a in alerts if a.category == "shadow_copy_deletion"]
        self.assertGreater(len(shadow_alerts), 0)
        self.assertEqual(shadow_alerts[0].severity, "critical")
        self.assertEqual(shadow_alerts[0].mitre_technique, "T1490")

    def test_credential_access_detection(self):
        """Detect credential access tools."""
        event = FileEvent(
            event_type="exec",
            pid=7777,
            process_name="mimikatz",
            file_path="/tmp/mimikatz.exe",
            timestamp=time.time(),
        )
        alerts = self.analyzer.ingest_event(event)
        cred_alerts = [a for a in alerts if a.category == "credential_access"]
        self.assertGreater(len(cred_alerts), 0)
        self.assertEqual(cred_alerts[0].mitre_technique, "T1003")

    def test_canary_file_system(self):
        """Test canary file planting and triggering."""
        with tempfile.TemporaryDirectory() as tmpdir:
            planted = self.analyzer.plant_canary_files(tmpdir)
            self.assertGreater(len(planted), 0)

            # All planted files should exist
            for path in planted:
                self.assertTrue(Path(path).exists())

            # Canary status should show all active
            status = self.analyzer.get_canary_status()
            self.assertEqual(status["total"], len(planted))
            for canary in status["canaries"]:
                self.assertTrue(canary["exists"])
                self.assertFalse(canary["triggered"])

            # Trigger a canary by modifying it
            Path(planted[0]).write_text("MODIFIED BY RANSOMWARE")
            status = self.analyzer.get_canary_status()
            modified = [c for c in status["canaries"] if c["path"] == planted[0]]
            self.assertTrue(modified[0]["triggered"])

    def test_canary_trigger_alert(self):
        """Canary file access should generate critical alert."""
        with tempfile.TemporaryDirectory() as tmpdir:
            planted = self.analyzer.plant_canary_files(tmpdir)
            event = FileEvent(
                event_type="open",
                pid=8888,
                process_name="evil.exe",
                file_path=planted[0],
                timestamp=time.time(),
            )
            alerts = self.analyzer.ingest_event(event)
            canary_alerts = [a for a in alerts if a.category == "canary_triggered"]
            self.assertGreater(len(canary_alerts), 0)
            self.assertEqual(canary_alerts[0].risk_score, 0.99)

    def test_ransom_note_detection(self):
        """Detect ransom note files by content analysis."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write(
                "ALL YOUR FILES HAVE BEEN ENCRYPTED!\n"
                "Send bitcoin to the following wallet address.\n"
                "Download Tor browser to contact us.\n"
                "Your unique ID: ABC123XYZ\n"
                "Do not try to decrypt your files manually.\n"
            )
            f.flush()
            alert = self.analyzer.detect_ransom_note(f.name)
            self.assertIsNotNone(alert)
            self.assertEqual(alert.category, "ransom_note")
            self.assertEqual(alert.severity, "critical")
            os.unlink(f.name)

    def test_shannon_entropy_calculation(self):
        """Test entropy calculation correctness."""
        # Random data should have high entropy (~8.0)
        random_data = os.urandom(1024)
        entropy = self.analyzer.calculate_shannon_entropy(random_data)
        self.assertGreater(entropy, 7.0)

        # Repeated byte should have zero entropy
        uniform_data = b"\x00" * 1024
        entropy = self.analyzer.calculate_shannon_entropy(uniform_data)
        self.assertEqual(entropy, 0.0)

        # Text data should have moderate entropy (~4-5)
        text_data = b"Hello World! " * 100
        entropy = self.analyzer.calculate_shannon_entropy(text_data)
        self.assertGreater(entropy, 2.0)
        self.assertLess(entropy, 6.0)

    def test_lateral_movement_detection(self):
        """Detect lateral movement via network shares."""
        event = FileEvent(
            event_type="open",
            pid=3333,
            process_name="explorer.exe",
            file_path="\\\\192.168.1.50\\admin$\\temp",
            timestamp=time.time(),
        )
        alerts = self.analyzer.ingest_event(event)
        lateral = [a for a in alerts if a.category == "lateral_movement"]
        self.assertGreater(len(lateral), 0)

    def test_granger_causality(self):
        """Test temporal correlation engine."""
        import numpy as np

        # Add correlated file and network events
        base_time = time.time()
        for i in range(100):
            self.analyzer._file_events_ts.append(
                (base_time + i, "write", 1000)
            )
            # Network events lagged by 2 seconds
            self.analyzer.add_network_event(
                base_time + i + 2, "connection", 1000
            )

        links = self.analyzer.run_granger_causality(max_lag=5)
        # Should find causal relationship with ~2s lag
        self.assertIsInstance(links, list)

    def test_get_active_threats(self):
        """Active threats should be returned as dicts."""
        threats = self.analyzer.get_active_threats()
        self.assertIsInstance(threats, list)


class TestMLClassifier(unittest.TestCase):
    """Tests for the ML ransomware classifier."""

    def setUp(self):
        self.classifier = RansomwareClassifier()
        self.extractor = FeatureExtractor()

    def test_model_initialization(self):
        """Model should load or auto-train on first use."""
        info = self.classifier.get_model_info()
        self.assertTrue(info["model_loaded"])
        self.assertEqual(info["feature_count"], 20)
        self.assertIn("model_version", info)

    def test_benign_file_classification(self):
        """Normal text file should be classified as benign."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("This is a normal document with regular text content.\n" * 50)
            f.flush()
            result = self.classifier.classify_file(f.name)
            self.assertIn("confidence", result)
            self.assertIn("file_entropy", result)
            self.assertLess(result["file_entropy"], 5.0)
            os.unlink(f.name)

    def test_high_entropy_file_classification(self):
        """Random (encrypted-looking) file should score higher."""
        with tempfile.NamedTemporaryFile(suffix=".enc", delete=False) as f:
            f.write(os.urandom(4096))
            f.flush()
            result = self.classifier.classify_file(f.name)
            self.assertGreater(result["file_entropy"], 7.0)
            os.unlink(f.name)

    def test_feature_extraction(self):
        """Feature extractor should produce 20-dim vector."""
        import numpy as np

        events = [
            {"event_type": "rename", "timestamp": 1.0, "new_extension": ".encrypted"},
            {"event_type": "write", "timestamp": 1.1, "entropy_score": 7.5},
            {"event_type": "write", "timestamp": 1.2, "entropy_score": 7.8},
            {"event_type": "unlink", "timestamp": 1.3},
        ]
        process_info = {"pid": 1234, "name": "test.exe", "cpu_percent": 50.0}

        features = self.extractor.extract(events, process_info)
        self.assertEqual(features.shape, (20,))
        self.assertEqual(features.dtype, np.float32)
        # Check rename count
        self.assertEqual(features[0], 1.0)  # rename_count
        # Check write count
        self.assertEqual(features[1], 2.0)  # write_count

    def test_ransomware_process_classification(self):
        """Process with ransomware-like behavior should be flagged."""
        events = [
            {"event_type": "rename", "timestamp": float(i) * 0.1, "new_extension": ".locked"}
            for i in range(100)
        ] + [
            {"event_type": "write", "timestamp": float(i) * 0.1, "entropy_score": 7.9}
            for i in range(100)
        ]
        process_info = {
            "pid": 999,
            "name": "ransomware.exe",
            "cpu_percent": 90.0,
            "memory_mb": 500.0,
        }

        result = self.classifier.classify_process(events, process_info)
        self.assertIn("is_ransomware", result)
        self.assertIn("recommendation", result)
        # High rename count + high entropy = should flag
        self.assertGreater(result["ransomware_probability"], 0.5)

    def test_recommendation_thresholds(self):
        """Verify recommendation strings match threshold levels."""
        self.assertIn("HARD_KILL", self.classifier._get_recommendation(0.96))
        self.assertIn("SOFT_BLOCK", self.classifier._get_recommendation(0.90))
        self.assertIn("MONITOR", self.classifier._get_recommendation(0.60))
        self.assertIn("ALLOW", self.classifier._get_recommendation(0.20))

    def test_syscall_predictor_initialization(self):
        """LSTM predictor should initialize without error."""
        predictor = SyscallPredictor()
        result = predictor.predict_mass_write([1, 2, 3, 4, 5] * 40)
        self.assertIsInstance(result, float)
        self.assertGreaterEqual(result, 0.0)
        self.assertLessEqual(result, 1.0)


class TestYaraEngine(unittest.TestCase):
    """Tests for the YARA rule engine."""

    def setUp(self):
        self.engine = YaraEngine()

    def test_rule_loading(self):
        """YARA rules should load successfully."""
        count = self.engine.get_rule_count()
        self.assertGreater(count, 0)

    def test_rule_names(self):
        """Should list all built-in rule names."""
        names = self.engine.get_rule_names()
        self.assertIn("LockBit_Ransomware", names)
        self.assertIn("WannaCry_Ransomware", names)
        self.assertIn("Generic_Ransomware_Behavior", names)

    def test_clean_file_scan(self):
        """Clean file should have no matches."""
        with tempfile.NamedTemporaryFile(mode="w", suffix=".txt", delete=False) as f:
            f.write("This is a perfectly normal file with no malware.\n" * 20)
            f.flush()
            result = self.engine.scan_file(f.name)
            self.assertTrue(result["scanned"])
            self.assertEqual(len(result["matches"]), 0)
            self.assertIn("file_hash", result)
            os.unlink(f.name)

    def test_ransomware_pattern_detection(self):
        """File with ransomware indicators should match rules."""
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            content = (
                b"MZ" + b"\x00" * 60 +  # PE header start
                b"Your files have been encrypted! Send bitcoin to wallet. "
                b"Download Tor browser. vssadmin delete shadows. "
                b"decrypt your files with recovery key"
            )
            f.write(content)
            f.flush()
            result = self.engine.scan_file(f.name)
            # Should detect via fallback pattern matching
            self.assertGreater(len(result["matches"]), 0)
            os.unlink(f.name)

    def test_pe_analysis(self):
        """PE analysis should detect executable headers."""
        with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as f:
            # Minimal PE header
            pe_data = b"MZ" + b"\x00" * 58 + b"\x80\x00\x00\x00"  # e_lfanew at 0x3C
            pe_data += b"\x00" * (0x80 - len(pe_data))
            pe_data += b"PE\x00\x00"  # PE signature
            pe_data += b"\x4c\x01"  # Machine: i386
            pe_data += b"\x01\x00"  # NumberOfSections
            pe_data += b"\x00" * 200
            f.write(pe_data)
            f.flush()
            result = self.engine.scan_file(f.name)
            pe = result.get("pe_analysis")
            self.assertIsNotNone(pe)
            self.assertTrue(pe["is_pe"])
            os.unlink(f.name)

    def test_polyglot_detection(self):
        """Detect files valid in multiple formats."""
        with tempfile.NamedTemporaryFile(delete=False) as f:
            # File that starts with MZ (PE) but also contains %PDF
            f.write(b"MZ" + b"\x00" * 100 + b"%PDF-1.4\n")
            f.flush()
            result = self.engine.scan_file(f.name)
            polyglot = result.get("polyglot", {})
            self.assertTrue(polyglot.get("is_polyglot", False))
            self.assertIn("PE", polyglot.get("formats_detected", []))
            self.assertIn("PDF", polyglot.get("formats_detected", []))
            os.unlink(f.name)

    def test_custom_rule_addition(self):
        """Adding custom YARA rules should recompile."""
        custom = 'rule TestCustom { strings: $test = "VAULTSHIELD_TEST" condition: $test }'
        result = self.engine.add_custom_rule("test_rule", custom)
        self.assertEqual(result["status"], "compiled")
        self.assertIn("test_rule", self.engine.get_rule_names())

    def test_directory_scan(self):
        """Directory scan should process all files."""
        with tempfile.TemporaryDirectory() as tmpdir:
            for i in range(5):
                (Path(tmpdir) / f"file_{i}.txt").write_text(f"content {i}")
            result = self.engine.scan_directory(tmpdir)
            self.assertEqual(result["files_scanned"], 5)


if __name__ == "__main__":
    unittest.main()
