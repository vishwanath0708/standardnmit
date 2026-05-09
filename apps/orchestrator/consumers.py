"""
VaultShield — WebSocket Consumer for Real-Time Events
======================================================
Django Channels consumer that streams threat events, recovery progress,
and system status to the React frontend via WebSocket.
"""

import json
import logging
import time

from channels.generic.websocket import AsyncWebsocketConsumer

logger = logging.getLogger("apps.orchestrator.consumers")


class ThreatEventConsumer(AsyncWebsocketConsumer):
    """
    WebSocket consumer: /ws/events/
    Streams real-time threat events, recovery progress, and system metrics.
    Clients can subscribe to specific event types via messages.
    """

    async def connect(self):
        """Accept WebSocket connection and join the events broadcast group."""
        self.group_name = "vaultshield_events"
        self.subscriptions = {"threats", "recovery", "system", "pipeline"}

        await self.channel_layer.group_add(self.group_name, self.channel_name)
        await self.accept()

        # Send welcome message
        await self.send(text_data=json.dumps({
            "type": "connected",
            "message": "VaultShield real-time event stream",
            "timestamp": time.time(),
            "subscriptions": list(self.subscriptions),
        }))

        logger.info("WebSocket client connected: %s", self.channel_name)

    async def disconnect(self, close_code):
        """Leave the events group on disconnect."""
        await self.channel_layer.group_discard(self.group_name, self.channel_name)
        logger.info("WebSocket client disconnected: %s (code=%s)", self.channel_name, close_code)

    async def receive(self, text_data=None, bytes_data=None):
        """Handle incoming messages from clients."""
        if not text_data:
            return

        try:
            data = json.loads(text_data)
        except json.JSONDecodeError:
            await self.send(text_data=json.dumps({
                "type": "error",
                "message": "Invalid JSON",
            }))
            return

        msg_type = data.get("type", "")

        if msg_type == "subscribe":
            topics = data.get("topics", [])
            self.subscriptions.update(topics)
            await self.send(text_data=json.dumps({
                "type": "subscribed",
                "topics": list(self.subscriptions),
            }))

        elif msg_type == "unsubscribe":
            topics = data.get("topics", [])
            self.subscriptions -= set(topics)
            await self.send(text_data=json.dumps({
                "type": "unsubscribed",
                "topics": list(self.subscriptions),
            }))

        elif msg_type == "ping":
            await self.send(text_data=json.dumps({
                "type": "pong",
                "timestamp": time.time(),
            }))

        elif msg_type == "get_status":
            await self.send(text_data=json.dumps({
                "type": "status",
                "timestamp": time.time(),
                "connected_since": getattr(self, "_connected_at", time.time()),
                "subscriptions": list(self.subscriptions),
            }))

    # ───────────────────────────────────────────────────────
    # GROUP MESSAGE HANDLERS
    # ───────────────────────────────────────────────────────

    async def threat_event(self, event):
        """Handle threat events broadcast to the group."""
        if "threats" not in self.subscriptions:
            return
        await self.send(text_data=json.dumps({
            "type": "threat",
            "data": event.get("data", {}),
            "timestamp": event.get("timestamp", time.time()),
        }))

    async def recovery_event(self, event):
        """Handle recovery progress events."""
        if "recovery" not in self.subscriptions:
            return
        await self.send(text_data=json.dumps({
            "type": "recovery",
            "data": event.get("data", {}),
            "timestamp": event.get("timestamp", time.time()),
        }))

    async def system_event(self, event):
        """Handle system metric events."""
        if "system" not in self.subscriptions:
            return
        await self.send(text_data=json.dumps({
            "type": "system",
            "data": event.get("data", {}),
            "timestamp": event.get("timestamp", time.time()),
        }))

    async def pipeline_event(self, event):
        """Handle pipeline processing events."""
        if "pipeline" not in self.subscriptions:
            return
        await self.send(text_data=json.dumps({
            "type": "pipeline",
            "data": event.get("data", {}),
            "timestamp": event.get("timestamp", time.time()),
        }))
