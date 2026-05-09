from django.db import models


class ThreatEvent(models.Model):
    """Recorded threat event from detection engines."""

    class Severity(models.TextChoices):
        LOW = "low", "Low"
        MEDIUM = "medium", "Medium"
        HIGH = "high", "High"
        CRITICAL = "critical", "Critical"

    class Status(models.TextChoices):
        ACTIVE = "active", "Active"
        MITIGATED = "mitigated", "Mitigated"
        FALSE_POSITIVE = "false_positive", "False Positive"
        INVESTIGATING = "investigating", "Investigating"

    event_id = models.CharField(max_length=64, unique=True, db_index=True)
    timestamp = models.DateTimeField(auto_now_add=True, db_index=True)
    severity = models.CharField(max_length=10, choices=Severity.choices, db_index=True)
    status = models.CharField(max_length=20, choices=Status.choices, default=Status.ACTIVE)
    source = models.CharField(max_length=50)  # e.g. "ebpf", "yara", "ml", "behavioral"
    description = models.TextField()
    file_path = models.CharField(max_length=4096, blank=True)
    process_name = models.CharField(max_length=256, blank=True)
    process_pid = models.IntegerField(null=True, blank=True)
    risk_score = models.FloatField(default=0.0)
    mitre_technique = models.CharField(max_length=20, blank=True)  # e.g. T1486
    metadata = models.JSONField(default=dict, blank=True)
    resolved_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["severity", "status"]),
            models.Index(fields=["source", "timestamp"]),
        ]

    def __str__(self) -> str:
        return f"[{self.severity}] {self.source}: {self.description[:80]}"


class CanaryFile(models.Model):
    """Entropy canary (honey) files planted across protected directories."""

    file_path = models.CharField(max_length=4096, unique=True)
    directory = models.CharField(max_length=4096, db_index=True)
    content_hash = models.CharField(max_length=64)
    created_at = models.DateTimeField(auto_now_add=True)
    last_checked = models.DateTimeField(auto_now=True)
    is_triggered = models.BooleanField(default=False)
    triggered_at = models.DateTimeField(null=True, blank=True)
    triggered_by_pid = models.IntegerField(null=True, blank=True)

    def __str__(self) -> str:
        status = "TRIGGERED" if self.is_triggered else "active"
        return f"Canary[{status}]: {self.file_path}"


class ProcessLineage(models.Model):
    """Cryptographic process lineage for forensic tracking."""

    pid = models.IntegerField(db_index=True)
    parent_pid = models.IntegerField()
    grandparent_pid = models.IntegerField(null=True)
    process_name = models.CharField(max_length=256)
    command_line = models.TextField(blank=True)
    file_path = models.CharField(max_length=4096)
    operation = models.CharField(max_length=20)  # open, write, rename, unlink, etc.
    timestamp = models.DateTimeField(auto_now_add=True)
    signature = models.BinaryField(null=True)  # Ed25519 signature
    dag_node_id = models.CharField(max_length=64, blank=True)

    class Meta:
        ordering = ["-timestamp"]
        indexes = [
            models.Index(fields=["pid", "timestamp"]),
        ]
