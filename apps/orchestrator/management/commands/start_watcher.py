"""
VaultShield — CDP File Watcher Management Command
===================================================
Starts the Continuous Data Protection watcher on configured
protected directories. Monitors file changes in real-time and
creates DAG snapshots automatically.

Usage:
    DJANGO_SETTINGS_MODULE=vaultshield.settings_dev python manage.py start_watcher
    DJANGO_SETTINGS_MODULE=vaultshield.settings_dev python manage.py start_watcher --dirs /home/user/documents /home/user/data
"""

import signal
import sys

from django.conf import settings
from django.core.management.base import BaseCommand


class Command(BaseCommand):
    help = "Start the VaultShield CDP file watcher for real-time file protection."

    def add_arguments(self, parser):
        parser.add_argument(
            "--dirs",
            nargs="+",
            type=str,
            help="Directories to watch (overrides settings).",
        )
        parser.add_argument(
            "--debounce",
            type=float,
            default=None,
            help="Debounce interval in seconds (default: 2.0).",
        )
        parser.add_argument(
            "--max-size",
            type=int,
            default=None,
            help="Max file size in MB to snapshot (default: 500).",
        )

    def handle(self, *args, **options):
        from apps.dag_vault.watcher import CDPWatcher
        from apps.orchestrator.pipeline import EventPipeline

        vs_config = getattr(settings, "VAULTSHIELD", {})

        dirs = options["dirs"] or vs_config.get("PROTECTED_DIRECTORIES", [])
        debounce = options["debounce"] or vs_config.get("CDP_DEBOUNCE_SECONDS", 2.0)
        max_size = options["max_size"] or vs_config.get("CDP_MAX_FILE_SIZE_MB", 500)

        if not dirs:
            self.stderr.write(self.style.ERROR(
                "No directories configured. Use --dirs or set VAULTSHIELD.PROTECTED_DIRECTORIES in settings."
            ))
            sys.exit(1)

        self.stdout.write(self.style.SUCCESS("═" * 60))
        self.stdout.write(self.style.SUCCESS("  VaultShield CDP Watcher"))
        self.stdout.write(self.style.SUCCESS("═" * 60))
        self.stdout.write(f"  Debounce:  {debounce}s")
        self.stdout.write(f"  Max Size:  {max_size} MB")
        self.stdout.write(f"  Watching:  {len(dirs)} directories")
        for d in dirs:
            self.stdout.write(f"    → {d}")
        self.stdout.write("")

        # Create watcher
        watcher = CDPWatcher(
            protected_dirs=dirs,
            debounce_seconds=debounce,
            max_file_size_mb=max_size,
        )

        # Connect to the event pipeline so file events get threat-analyzed
        pipeline = EventPipeline()

        def on_watcher_event(file_path, event_type):
            """Bridge watcher events into the pipeline."""
            pipeline.ingest_watcher_event(file_path, event_type)

        # The watcher's snapshot callback already handles DAG versioning;
        # we also want pipeline analysis on every event, so we wrap it.
        original_cb = watcher._handler._snapshot_cb

        def combined_cb(file_path, event_type):
            original_cb(file_path, event_type)
            pipeline.ingest_watcher_event(file_path, event_type)

        watcher._handler._snapshot_cb = combined_cb

        # Handle Ctrl+C gracefully
        def shutdown(signum, frame):
            self.stdout.write("")
            self.stdout.write(self.style.WARNING("Stopping CDP watcher..."))
            watcher.stop()
            stats = watcher.stats
            self.stdout.write(self.style.SUCCESS(f"Snapshots created: {stats['snapshots_created']}"))
            self.stdout.write(self.style.SUCCESS(f"Bytes processed:   {stats['bytes_processed']}"))
            self.stdout.write(self.style.SUCCESS(f"Chunks stored:     {stats['chunks_stored']}"))
            self.stdout.write(self.style.SUCCESS(f"Chunks deduped:    {stats['chunks_deduped']}"))
            sys.exit(0)

        signal.signal(signal.SIGINT, shutdown)
        signal.signal(signal.SIGTERM, shutdown)

        # Start watching
        watcher.start()

        self.stdout.write(self.style.SUCCESS(
            "✓ CDP watcher running. Modify files in protected directories to see snapshots."
        ))
        self.stdout.write(self.style.WARNING("  Press Ctrl+C to stop.\n"))

        # Block main thread
        signal.pause()
