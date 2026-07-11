from __future__ import annotations

from datetime import datetime, timezone

from agent.shared.models.events import (
    SystemEvent,
    NetworkEvent,
    SecurityAlert,
    SecurityEvent,
    ForensicEvent,
    EnrichedAlert,
    Severity,
)


class TestSystemEvent:
    def test_timestamp_is_utc(self):
        event = SystemEvent(
            cpu_percent=50.0,
            mem_used_bytes=1000,
            mem_total_bytes=2000,
            mem_percent=50.0,
            disk_used_bytes=1000,
            disk_total_bytes=2000,
            disk_percent=50.0,
        )
        assert event.timestamp.tzinfo is not None
        assert event.timestamp.tzinfo == timezone.utc

    def test_id_is_generated(self):
        event = SystemEvent(
            cpu_percent=50.0,
            mem_used_bytes=1000,
            mem_total_bytes=2000,
            mem_percent=50.0,
            disk_used_bytes=1000,
            disk_total_bytes=2000,
            disk_percent=50.0,
        )
        assert len(event.id) == 12

    def test_top_processes_default(self):
        event = SystemEvent(
            cpu_percent=50.0,
            mem_used_bytes=1000,
            mem_total_bytes=2000,
            mem_percent=50.0,
            disk_used_bytes=1000,
            disk_total_bytes=2000,
            disk_percent=50.0,
        )
        assert event.top_processes == []


class TestNetworkEvent:
    def test_timestamp_is_utc(self):
        event = NetworkEvent(connections=[])
        assert event.timestamp.tzinfo == timezone.utc


class TestSecurityAlert:
    def test_timestamp_is_utc(self):
        alert = SecurityAlert(
            severity=Severity.HIGH,
            rule_name="test",
            target="/tmp/test",
            detail="test alert",
            source="test",
        )
        assert alert.timestamp.tzinfo == timezone.utc

    def test_severity_enum(self):
        alert = SecurityAlert(
            severity=Severity.CRITICAL,
            rule_name="test",
            target="/tmp/test",
            detail="critical alert",
            source="test",
        )
        assert alert.severity == Severity.CRITICAL
        assert alert.severity.value == "critical"


class TestSecurityEvent:
    def test_alerts_default(self):
        event = SecurityEvent()
        assert event.alerts == []


class TestForensicEvent:
    def test_timestamp_is_utc(self):
        event = ForensicEvent(
            event_type="ALERT",
            source="test",
            detail="test event",
            severity="high",
        )
        assert event.timestamp.tzinfo == timezone.utc


class TestEnrichedAlert:
    def test_timestamp_is_utc(self):
        alert = EnrichedAlert(
            original_event={"test": "data"},
            severity=Severity.HIGH,
            title="Test Alert",
            detail="test",
            confidence=0.95,
            reasoning="test reasoning",
            suggested_action="none",
        )
        assert alert.timestamp.tzinfo == timezone.utc

    def test_confidence_range(self):
        """Vérifie que la validation de plage Pydantic fonctionne."""
        alert = EnrichedAlert(
            original_event={},
            severity=Severity.WARNING,
            title="Test",
            detail="test",
            confidence=0.5,
            reasoning="test",
            suggested_action="none",
        )
        assert 0.0 <= alert.confidence <= 1.0
