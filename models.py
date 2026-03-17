"""Data models for the Unifi Protect Home Security Analyzer."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Optional


class RiskLevel(Enum):
    """Risk assessment level."""
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"


class EventType(Enum):
    """Types of detection events from Unifi Protect."""
    MOTION = "motion"
    PERSON = "person"
    VEHICLE = "vehicle"
    ANIMAL = "animal"
    PACKAGE = "package"
    RING = "ring"
    OTHER = "other"


@dataclass
class CameraSnapshot:
    """Represents a snapshot from a camera."""
    camera_id: str
    camera_name: str
    location: Optional[str]
    image_data: bytes
    timestamp: datetime = field(default_factory=datetime.now)

    @property
    def has_image(self) -> bool:
        """Check if valid image data exists."""
        return len(self.image_data) > 0


@dataclass
class DetectionEvent:
    """Represents a detection event from Unifi Protect."""
    event_id: str
    event_type: EventType
    camera_name: str
    timestamp: datetime
    thumbnail: Optional[bytes] = None
    score: Optional[float] = None

    @classmethod
    def from_protect_event(cls, event) -> "DetectionEvent":
        """Create from a uiprotect Event object."""
        event_type_map = {
            "motion": EventType.MOTION,
            "smartDetectZone": EventType.MOTION,
            "person": EventType.PERSON,
            "vehicle": EventType.VEHICLE,
            "animal": EventType.ANIMAL,
            "package": EventType.PACKAGE,
            "ring": EventType.RING,
        }

        # Determine event type from smart detect types or default to motion
        detected_type = EventType.MOTION
        if hasattr(event, "smart_detect_types") and event.smart_detect_types:
            for smart_type in event.smart_detect_types:
                if smart_type.value in event_type_map:
                    detected_type = event_type_map[smart_type.value]
                    break

        camera_name = "Unknown"
        if hasattr(event, "camera") and event.camera:
            camera_name = event.camera.name

        return cls(
            event_id=event.id,
            event_type=detected_type,
            camera_name=camera_name,
            timestamp=event.start if hasattr(event, "start") else datetime.now(),
            score=event.score if hasattr(event, "score") else None,
        )


@dataclass
class CameraAnalysis:
    """Analysis result for a single camera."""
    camera_name: str
    description: str


@dataclass
class ActivitySummary:
    """Summary of detection activity."""
    person_detections: int = 0
    vehicle_detections: int = 0
    motion_events: int = 0
    animal_detections: int = 0
    package_detections: int = 0
    other_events: int = 0

    @classmethod
    def from_events(cls, events: list[DetectionEvent]) -> "ActivitySummary":
        """Generate summary from list of events."""
        summary = cls()
        for event in events:
            match event.event_type:
                case EventType.PERSON:
                    summary.person_detections += 1
                case EventType.VEHICLE:
                    summary.vehicle_detections += 1
                case EventType.MOTION:
                    summary.motion_events += 1
                case EventType.ANIMAL:
                    summary.animal_detections += 1
                case EventType.PACKAGE:
                    summary.package_detections += 1
                case _:
                    summary.other_events += 1
        return summary


@dataclass
class RiskAssessment:
    """Complete risk assessment result."""
    level: RiskLevel
    summary: str
    camera_analyses: list[CameraAnalysis]
    activity_summary: ActivitySummary
    recommendations: list[str]
    person_detections_analysis: Optional[str] = None
    generated_at: datetime = field(default_factory=datetime.now)

    def format_report(self) -> str:
        """Format the assessment as a readable report."""
        border = "═" * 55

        lines = [
            border,
            "        HOME SECURITY STATUS REPORT",
            border,
            "",
            f"Risk Level: {self.level.value}",
            "",
            "Summary:",
            self.summary,
            "",
            "Camera Analysis:",
        ]

        for analysis in self.camera_analyses:
            lines.append(f"• {analysis.camera_name}: {analysis.description}")

        lines.extend([
            "",
            "Recent Activity (Last Hour):",
            f"• {self.activity_summary.person_detections} person detections",
            f"• {self.activity_summary.vehicle_detections} vehicle detections",
            f"• {self.activity_summary.motion_events} motion events",
        ])

        if self.activity_summary.animal_detections > 0:
            lines.append(f"• {self.activity_summary.animal_detections} animal detections")
        if self.activity_summary.package_detections > 0:
            lines.append(f"• {self.activity_summary.package_detections} package detections")

        if self.person_detections_analysis:
            lines.extend([
                "",
                "Person Detections Analysis:",
                self.person_detections_analysis,
            ])

        if self.recommendations:
            lines.extend(["", "Recommendations:"])
            for rec in self.recommendations:
                lines.append(f"• {rec}")

        lines.extend([
            "",
            f"Report generated: {self.generated_at.strftime('%Y-%m-%d %H:%M:%S')}",
            border,
        ])

        return "\n".join(lines)
