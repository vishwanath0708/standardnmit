"""Threat engine REST views — thin wrappers calling the actual engine modules."""

import logging
from pathlib import Path

from rest_framework import status
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.views import APIView

from .analyzer import BehavioralAnalyzer
from .ml.classifier import RansomwareClassifier
from .yara_engine import YaraEngine

logger = logging.getLogger(__name__)


class ActiveThreatsView(APIView):
    """GET /api/v1/threats/active/ — List all currently active threat alerts."""

    permission_classes = [AllowAny]

    def get(self, request):
        analyzer = BehavioralAnalyzer.get_instance()
        threats = analyzer.get_active_threats()
        return Response(
            {
                "count": len(threats),
                "threats": threats,
            }
        )


class ScanFileView(APIView):
    """POST /api/v1/threats/scan/file/ — Scan a specific file for threats."""

    permission_classes = [AllowAny]

    def post(self, request):
        file_path = request.data.get("path")
        if not file_path:
            return Response(
                {"error": "path is required"}, status=status.HTTP_400_BAD_REQUEST
            )
        target = Path(file_path)
        if not target.exists():
            return Response(
                {"error": f"File not found: {file_path}"},
                status=status.HTTP_404_NOT_FOUND,
            )

        results = {}

        # YARA scan
        yara_eng = YaraEngine()
        results["yara"] = yara_eng.scan_file(str(target))

        # ML classification
        classifier = RansomwareClassifier()
        results["ml"] = classifier.classify_file(str(target))

        # Behavioral context
        analyzer = BehavioralAnalyzer.get_instance()
        results["behavioral"] = analyzer.get_file_risk_context(str(target))

        # Aggregate risk score
        risk_scores = []
        if results["yara"]["matches"]:
            risk_scores.append(0.95)
        if results["ml"].get("confidence", 0) > 0.5:
            risk_scores.append(results["ml"]["confidence"])
        if results["behavioral"].get("risk_score", 0) > 0.5:
            risk_scores.append(results["behavioral"]["risk_score"])

        aggregate_risk = max(risk_scores) if risk_scores else 0.0

        risk_level = (
            "critical" if aggregate_risk > 0.95
            else "high" if aggregate_risk > 0.85
            else "medium" if aggregate_risk > 0.5
            else "low"
        )

        # Push high-risk scans to the pipeline event feed
        # so Recovery wizard can see them as attack events
        if aggregate_risk > 0.5:
            try:
                from apps.orchestrator.views import _get_pipeline
                pipeline = _get_pipeline()
                matched_rules = [
                    m.get("rule", "unknown")
                    for m in results["yara"].get("matches", [])
                ]
                pipeline.ingest_user_action("threat_detected", {
                    "file_path": str(target),
                    "risk_score": aggregate_risk,
                    "risk_level": risk_level,
                    "yara_rules": matched_rules,
                    "entropy": results["ml"].get("file_entropy", 0),
                    "scan_type": "file_scan",
                })
                # Override the risk_score on the event
                if pipeline._event_log:
                    pipeline._event_log[-1].risk_score = aggregate_risk
            except Exception:
                pass  # Don't fail the scan if pipeline injection fails

        return Response(
            {
                "file": str(target),
                "aggregate_risk": round(aggregate_risk, 4),
                "risk_level": risk_level,
                "details": results,
            }
        )


class ScanDirectoryView(APIView):
    """POST /api/v1/threats/scan/directory/ — Scan entire directory."""

    permission_classes = [AllowAny]

    def post(self, request):
        dir_path = request.data.get("path")
        if not dir_path:
            return Response(
                {"error": "path is required"}, status=status.HTTP_400_BAD_REQUEST
            )
        target = Path(dir_path)
        if not target.is_dir():
            return Response(
                {"error": f"Directory not found: {dir_path}"},
                status=status.HTTP_404_NOT_FOUND,
            )

        yara_eng = YaraEngine()
        results = yara_eng.scan_directory(str(target))

        return Response(
            {
                "directory": str(target),
                "files_scanned": results["files_scanned"],
                "threats_found": results["threats_found"],
                "matches": results["matches"],
            }
        )


class CanaryStatusView(APIView):
    """GET /api/v1/threats/canaries/ — Status of entropy canary files."""

    permission_classes = [AllowAny]

    def get(self, request):
        analyzer = BehavioralAnalyzer.get_instance()
        return Response(analyzer.get_canary_status())


class YaraRulesView(APIView):
    """GET/POST /api/v1/threats/yara/rules/ — Manage YARA rules."""

    permission_classes = [AllowAny]

    def get(self, request):
        engine = YaraEngine()
        return Response(
            {
                "rules_loaded": engine.get_rule_count(),
                "rule_names": engine.get_rule_names(),
            }
        )

    def post(self, request):
        rule_source = request.data.get("rule")
        rule_name = request.data.get("name", "custom_rule")
        if not rule_source:
            return Response(
                {"error": "rule source is required"},
                status=status.HTTP_400_BAD_REQUEST,
            )
        engine = YaraEngine()
        result = engine.add_custom_rule(rule_name, rule_source)
        return Response(result, status=status.HTTP_201_CREATED)


class MLModelStatusView(APIView):
    """GET /api/v1/threats/ml/status/ — ML model info and performance metrics."""

    permission_classes = [AllowAny]

    def get(self, request):
        classifier = RansomwareClassifier()
        return Response(classifier.get_model_info())
