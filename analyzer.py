"""Claude API integration for analyzing camera snapshots and events."""

import base64
import json
import os
import re
from typing import Optional

import anthropic

from models import (
    ActivitySummary,
    CameraAnalysis,
    CameraSnapshot,
    DetectionEvent,
    RiskAssessment,
    RiskLevel,
)


class SecurityAnalyzer:
    """Analyzes home security using Claude's vision capabilities."""

    SYSTEM_PROMPT = """You are a home security analyst AI. Your job is to analyze camera snapshots, person detection thumbnails, and recent detection events to assess the security state of a home.

When analyzing images and events, consider:
- Are there any people visible who shouldn't be there?
- Do the detected persons appear to be residents, expected visitors, or unknown individuals?
- Are doors/windows in expected states (open/closed)?
- Is there any unusual activity or objects?
- Are vehicles present that are expected vs unexpected?
- Any signs of potential security concerns?

Provide your analysis in a structured JSON format with:
- risk_level: "LOW", "MEDIUM", or "HIGH"
- summary: A 2-3 sentence overview of the home's current state
- camera_analyses: Array of {camera_name, description} for each camera
- person_detections_analysis: Brief analysis of the person detection thumbnails (who was detected and any concerns)
- recommendations: Array of actionable security recommendations (empty if none needed)

Be practical and avoid false alarms. Most situations are normal."""

    def __init__(self, api_key: Optional[str] = None, model: str = "claude-sonnet-4-20250514"):
        """Initialize the analyzer.

        Args:
            api_key: Anthropic API key. If not provided, uses ANTHROPIC_API_KEY env var.
            model: Claude model to use (default: claude-sonnet-4-20250514)
        """
        self.api_key = api_key or os.getenv("ANTHROPIC_API_KEY")
        if not self.api_key:
            raise ValueError("ANTHROPIC_API_KEY is required")

        self.model = model
        self.client = anthropic.Anthropic(api_key=self.api_key)

    def _encode_image(self, image_data: bytes) -> str:
        """Encode image bytes to base64."""
        return base64.standard_b64encode(image_data).decode("utf-8")

    def _build_content(
        self,
        snapshots: list[CameraSnapshot],
        events: list[DetectionEvent],
    ) -> list[dict]:
        """Build the content array for the API request.

        Args:
            snapshots: List of camera snapshots with images
            events: List of recent detection events

        Returns:
            List of content blocks for the API
        """
        content = []

        # Add introduction text
        intro = "Please analyze the following home security camera snapshots and recent events.\n\n"
        intro += f"Number of cameras: {len(snapshots)}\n"
        intro += f"Recent events in last hour: {len(events)}\n\n"
        content.append({"type": "text", "text": intro})

        # Add each camera snapshot
        for snapshot in snapshots:
            content.append({
                "type": "text",
                "text": f"--- Camera: {snapshot.camera_name} ---",
            })

            content.append({
                "type": "image",
                "source": {
                    "type": "base64",
                    "media_type": "image/jpeg",
                    "data": self._encode_image(snapshot.image_data),
                },
            })

        # Add person detection thumbnails
        person_events_with_thumbnails = [e for e in events if e.thumbnail]
        if person_events_with_thumbnails:
            content.append({
                "type": "text",
                "text": f"\n--- Person Detection Thumbnails ({len(person_events_with_thumbnails)} detections) ---",
            })

            for event in person_events_with_thumbnails[:15]:  # Limit to 15 thumbnails
                content.append({
                    "type": "text",
                    "text": f"Person detected at {event.timestamp.strftime('%H:%M:%S')} on {event.camera_name}:",
                })
                content.append({
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": "image/jpeg",
                        "data": self._encode_image(event.thumbnail),
                    },
                })

        # Add event summary
        if events:
            activity = ActivitySummary.from_events(events)
            event_text = "\n--- Recent Detection Events (Last Hour) ---\n"
            event_text += f"Person detections: {activity.person_detections}\n"
            event_text += f"Vehicle detections: {activity.vehicle_detections}\n"
            event_text += f"Motion events: {activity.motion_events}\n"
            if activity.animal_detections > 0:
                event_text += f"Animal detections: {activity.animal_detections}\n"
            if activity.package_detections > 0:
                event_text += f"Package detections: {activity.package_detections}\n"

            # Add details of recent events
            event_text += "\nRecent event details:\n"
            for event in events[:10]:  # Limit to 10 most recent
                event_text += f"- {event.timestamp.strftime('%H:%M:%S')}: "
                event_text += f"{event.event_type.value} on {event.camera_name}\n"

            content.append({"type": "text", "text": event_text})
        else:
            content.append({
                "type": "text",
                "text": "\n--- No detection events in the last hour ---\n",
            })

        # Add request for structured output
        content.append({
            "type": "text",
            "text": "\nProvide your security assessment as JSON with the structure: "
            "{risk_level, summary, camera_analyses: [{camera_name, description}], recommendations: []}",
        })

        return content

    def _parse_response(
        self,
        response_text: str,
        snapshots: list[CameraSnapshot],
        events: list[DetectionEvent],
    ) -> RiskAssessment:
        """Parse Claude's response into a RiskAssessment.

        Args:
            response_text: The raw response text from Claude
            snapshots: Original snapshots for camera names
            events: Original events for activity summary

        Returns:
            Parsed RiskAssessment object
        """
        # Try to extract JSON from the response
        json_match = re.search(r"\{[\s\S]*\}", response_text)
        if not json_match:
            # Fallback if no JSON found
            return RiskAssessment(
                level=RiskLevel.MEDIUM,
                summary="Unable to parse security analysis. Manual review recommended.",
                camera_analyses=[
                    CameraAnalysis(s.camera_name, "Analysis unavailable")
                    for s in snapshots
                ],
                activity_summary=ActivitySummary.from_events(events),
                recommendations=["Review camera feeds manually"],
            )

        try:
            data = json.loads(json_match.group())
        except json.JSONDecodeError:
            return RiskAssessment(
                level=RiskLevel.MEDIUM,
                summary="Unable to parse security analysis. Manual review recommended.",
                camera_analyses=[
                    CameraAnalysis(s.camera_name, "Analysis unavailable")
                    for s in snapshots
                ],
                activity_summary=ActivitySummary.from_events(events),
                recommendations=["Review camera feeds manually"],
            )

        # Parse risk level
        risk_str = data.get("risk_level", "MEDIUM").upper()
        try:
            risk_level = RiskLevel(risk_str)
        except ValueError:
            risk_level = RiskLevel.MEDIUM

        # Parse camera analyses
        camera_analyses = []
        for analysis in data.get("camera_analyses", []):
            camera_analyses.append(
                CameraAnalysis(
                    camera_name=analysis.get("camera_name", "Unknown"),
                    description=analysis.get("description", "No description"),
                )
            )

        # Ensure all cameras have an analysis
        analyzed_names = {a.camera_name for a in camera_analyses}
        for snapshot in snapshots:
            if snapshot.camera_name not in analyzed_names:
                camera_analyses.append(
                    CameraAnalysis(snapshot.camera_name, "No specific concerns noted")
                )

        return RiskAssessment(
            level=risk_level,
            summary=data.get("summary", "No summary available"),
            camera_analyses=camera_analyses,
            activity_summary=ActivitySummary.from_events(events),
            recommendations=data.get("recommendations", []),
            person_detections_analysis=data.get("person_detections_analysis"),
        )

    async def analyze(
        self,
        snapshots: list[CameraSnapshot],
        events: list[DetectionEvent],
    ) -> RiskAssessment:
        """Analyze camera snapshots and events to generate a risk assessment.

        Args:
            snapshots: List of camera snapshots with images
            events: List of recent detection events

        Returns:
            RiskAssessment with analysis results
        """
        if not snapshots:
            return RiskAssessment(
                level=RiskLevel.MEDIUM,
                summary="No camera snapshots available for analysis.",
                camera_analyses=[],
                activity_summary=ActivitySummary.from_events(events),
                recommendations=["Check camera connections"],
            )

        content = self._build_content(snapshots, events)

        # Make the API call (synchronous, but we're in async context)
        message = self.client.messages.create(
            model=self.model,
            max_tokens=2500,
            system=self.SYSTEM_PROMPT,
            messages=[{"role": "user", "content": content}],
        )

        response_text = message.content[0].text
        return self._parse_response(response_text, snapshots, events)
