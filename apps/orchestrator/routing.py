"""WebSocket URL routing for Django Channels."""

from django.urls import path
from . import consumers

websocket_urlpatterns = [
    path("ws/events/", consumers.ThreatEventConsumer.as_asgi()),
]
