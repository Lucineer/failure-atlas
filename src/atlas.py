"""Failure Atlas — Comprehensive failure taxonomy and recovery.

Classification: technical, human, ecosystem.
Detection, isolation, recovery, cascading prevention.
"""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Callable
from enum import Enum, IntEnum
import time
import json


class FailureClass(Enum):
    HARD = "hard"          # Hardware failure — replace
    SOFT = "soft"          # Software failure — restart/rollback
    TRANSIENT = "transient"  # Temporary — retry
    HUMAN_ERROR = "human_error"
    HUMAN_MALICIOUS = "human_malicious"
    ECOSYSTEM_FRAGMENT = "ecosystem_fragment"
    ECOSYSTEM_CENTRALIZE = "ecosystem_centralize"
    ECOSYSTEM_POLICY = "ecosystem_policy"


class Severity(IntEnum):
    INFO = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4
    EMERGENCY = 5


class RecoveryAction(Enum):
    RETRY = "retry"
    RESTART = "restart"
    ROLLBACK = "rollback"
    FAILOVER = "failover"
    ISOLATE = "isolate"
    ESCALATE = "escalate"
    SHUTDOWN = "shutdown"
    MANUAL = "manual"


@dataclass
class FailureMode:
    """Definition of a known failure mode."""
    mode_id: str
    name: str
    failure_class: FailureClass
    severity: Severity
    description: str
    detection: List[str] = field(default_factory=list)  # How to detect
    isolation: List[str] = field(default_factory=list)   # How to contain
    recovery: List[str] = field(default_factory=list)    # How to fix
    prevention: List[str] = field(default_factory=list)  # How to avoid
    recovery_action: RecoveryAction = RecoveryAction.RETRY
    max_retries: int = 3
    retry_delay_s: float = 1.0
    escalation_threshold: int = 3  # Failures before escalation
    domain: str = "general"

    def to_dict(self) -> dict:
        return {
            "id": self.mode_id,
            "name": self.name,
            "class": self.failure_class.value,
            "severity": self.severity.name,
            "desc": self.description,
            "detection": self.detection,
            "isolation": self.isolation,
            "recovery": self.recovery,
            "prevention": self.prevention,
            "action": self.recovery_action.value,
            "retries": self.max_retries,
            "escalation": self.escalation_threshold,
        }


@dataclass
class FailureEvent:
    """A specific failure occurrence."""
    event_id: str = ""
    mode_id: str = ""
    timestamp: float = 0.0
    vessel_id: str = ""
    severity: Severity = Severity.MEDIUM
    details: Dict[str, Any] = field(default_factory=dict)
    recovery_attempted: str = ""
    recovery_result: str = ""  # pending, success, failed
    resolved_at: float = 0.0
    cascaded_from: str = ""

    def __post_init__(self):
        if not self.event_id:
            self.event_id = f"{int(time.time()*1000)}"

    def to_dict(self) -> dict:
        return {
            "event_id": self.event_id,
            "mode_id": self.mode_id,
            "ts": self.timestamp,
            "vessel": self.vessel_id,
            "severity": self.severity.name,
            "details": self.details,
            "recovery": self.recovery_attempted,
            "result": self.recovery_result,
            "resolved": self.resolved_at,
            "cascade": self.cascaded_from,
        }


class FailureAtlas:
    """Registry of known failure modes with detection and recovery."""

    def __init__(self):
        self._modes: Dict[str, FailureMode] = {}
        self._events: List[FailureEvent] = []
        self._counts: Dict[str, int] = {}
        self._circuit_breakers: Dict[str, dict] = {}
        self.load_defaults()

    def load_defaults(self):
        """Load predefined failure modes."""
        defaults = [
            FailureMode("sensor_timeout", "Sensor Timeout", FailureClass.TRANSIENT,
                Severity.LOW, "Sensor stopped reporting data",
                ["Check last reading timestamp", "Ping sensor address"],
                ["Switch to backup sensor", "Use last known value"],
                ["Retry connection", "Reset sensor"],
                ["Health check interval tuning", "Watchdog timer"],
                RecoveryAction.RETRY, 5, 2.0, 10, "general"),

            FailureMode("gpu_oom", "GPU Out of Memory", FailureClass.SOFT,
                Severity.MEDIUM, "Model exceeded GPU memory allocation",
                ["Monitor VRAM usage", "Check nvidia-smi"],
                ["Kill low-priority processes", "Reduce batch size"],
                ["Restart with smaller model", "Clear cache"],
                ["Memory budget enforcement", "Model size pre-check"],
                RecoveryAction.ROLLBACK, 2, 5.0, 3, "general"),

            FailureMode("jetson_thermal", "Jetson Thermal Throttle", FailureClass.SOFT,
                Severity.MEDIUM, "SoC temperature exceeded throttle threshold",
                ["Read /sys/class/thermal", "nvidia-smi temperature"],
                ["Reduce GPU frequency", "Pause non-critical tasks"],
                ["Improve cooling", "Lower ambient temperature"],
                ["Thermal paste maintenance", "Fan curve tuning"],
                RecoveryAction.RETRY, 10, 10.0, 5, "general"),

            FailureMode("network_lost", "Network Connectivity Lost", FailureClass.TRANSIENT,
                Severity.HIGH, "Lost connection to fleet/cloud",
                ["Ping gateway", "Check interface status"],
                ["Switch to offline mode", "Buffer messages"],
                ["Reconnect when signal available", "Queue sync"],
                ["Offline-first architecture", "Local processing"],
                RecoveryAction.FAILOVER, 99, 5.0, 5, "general"),

            FailureMode("actuator_stuck", "Actuator Stuck", FailureClass.HARD,
                Severity.HIGH, "Physical actuator not responding to commands",
                ["Compare commanded vs actual position", "Check current draw"],
                ["Send STOP command", "Disable motor driver"],
                ["Manual intervention required", "Replace actuator"],
                ["Current monitoring", "Position feedback loop"],
                RecoveryAction.SHUTDOWN, 1, 0, 1, "marine"),

            FailureMode("container_crash", "Container Crash Loop", FailureClass.SOFT,
                Severity.MEDIUM, "Application container failing health checks",
                ["Docker health check", "Container logs"],
                ["Restart container", "Rollback to previous image"],
                ["Rebuild from git", "Switch to fallback"],
                ["Health check tuning", "Graceful degradation"],
                RecoveryAction.ROLLBACK, 3, 10.0, 3, "general"),

            FailureMode("git_corruption", "Git Repository Corruption", FailureClass.HARD,
                Severity.CRITICAL, "Agent repository has corrupt objects",
                ["git fsck", "Verify commit SHAs"],
                ["Clone from remote backup", "Use known-good branch"],
                ["Restore from backup", "Re-initialize"],
                ["Regular git fsck", "Multiple remotes"],
                RecoveryAction.ROLLBACK, 1, 0, 1, "general"),

            FailureMode("safety_violation", "Safety Constraint Violation", FailureClass.SOFT,
                Severity.EMERGENCY, "Agent attempted action that violates safety rules",
                ["Constraint checker", "Human override"],
                ["STOP all actuators", "Enter safe mode"],
                ["Human review required", "Policy update"],
                ["Constraint testing", "Formal verification"],
                RecoveryAction.SHUTDOWN, 0, 0, 1, "general"),
        ]
        for mode in defaults:
            self._modes[mode.mode_id] = mode

    def report(self, event: FailureEvent) -> dict:
        """Report a failure event and get recovery instructions."""
        self._events.append(event)
        self._counts[event.mode_id] = self._counts.get(event.mode_id, 0) + 1

        mode = self._modes.get(event.mode_id)
        if not mode:
            return {"action": "unknown", "details": f"No mode registered: {event.mode_id}"}

        count = self._counts[event.mode_id]

        # Circuit breaker check
        cb = self._circuit_breakers.get(event.mode_id, {})
        if cb.get("open"):
            return {"action": "circuit_open", "details": "Circuit breaker is open", "wait_s": cb.get("reset_at", 30) - int(time.time())}

        # Check escalation
        if count >= mode.escalation_threshold:
            return {
                "action": "escalate",
                "severity": mode.severity.name,
                "mode": mode.name,
                "count": count,
                "details": f"Escalating after {count} failures",
            }

        # Check retries
        if count > mode.max_retries:
            return {
                "action": mode.recovery_action.value,
                "severity": mode.severity.name,
                "mode": mode.name,
                "details": f"Max retries ({mode.max_retries}) exceeded, performing {mode.recovery_action.value}",
            }

        return {
            "action": "retry",
            "severity": mode.severity.name,
            "mode": mode.name,
            "attempt": count,
            "max_retries": mode.max_retries,
            "delay_s": mode.retry_delay_s,
            "detection": mode.detection,
            "isolation": mode.isolation,
            "recovery": mode.recovery,
        }

    def get_mode(self, mode_id: str) -> Optional[FailureMode]:
        return self._modes.get(mode_id)

    def list_modes(self, domain: str = None, severity: Severity = None) -> List[FailureMode]:
        modes = list(self._modes.values())
        if domain:
            modes = [m for m in modes if m.domain in (domain, "general")]
        if severity:
            modes = [m for m in modes if m.severity >= severity]
        return sorted(modes, key=lambda m: m.severity, reverse=True)

    def stats(self) -> Dict[str, Any]:
        by_class = {}
        by_severity = {}
        for event in self._events[-1000:]:  # Last 1000 events
            mode = self._modes.get(event.mode_id)
            fc = mode.failure_class.value if mode else "unknown"
            by_class[fc] = by_class.get(fc, 0) + 1
            sv = event.severity.name
            by_severity[sv] = by_severity.get(sv, 0) + 1
        return {
            "total_events": len(self._events),
            "known_modes": len(self._modes),
            "recent_1000": {"by_class": by_class, "by_severity": by_severity},
            "top_failures": sorted(
                self._counts.items(), key=lambda x: x[1], reverse=True
            )[:5],
        }
