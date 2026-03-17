"""Client for connecting to Unifi Protect NVR."""

import asyncio
import os
from datetime import datetime, timedelta
from typing import Optional

from uiprotect import ProtectApiClient
from uiprotect.data import Camera, Event

from models import CameraSnapshot, DetectionEvent


class ProtectClient:
    """Wrapper for uiprotect library to fetch camera data and events."""

    def __init__(
        self,
        host: str,
        port: int,
        username: str,
        password: str,
        verify_ssl: bool = False,
    ):
        """Initialize the Protect client.

        Args:
            host: IP or hostname of the Unifi Protect NVR
            port: Port number (usually 443)
            username: Local user account username
            password: Local user account password
            verify_ssl: Whether to verify SSL certificates
        """
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.verify_ssl = verify_ssl
        self._client: Optional[ProtectApiClient] = None

    @classmethod
    def from_env(cls) -> "ProtectClient":
        """Create client from environment variables."""
        host = os.getenv("UFP_HOST")
        if not host:
            raise ValueError("UFP_HOST environment variable is required")

        port = int(os.getenv("UFP_PORT", "443"))
        username = os.getenv("UFP_USERNAME")
        password = os.getenv("UFP_PASSWORD")

        if not username or not password:
            raise ValueError("UFP_USERNAME and UFP_PASSWORD are required")

        verify_ssl = os.getenv("UFP_SSL_VERIFY", "false").lower() == "true"

        return cls(
            host=host,
            port=port,
            username=username,
            password=password,
            verify_ssl=verify_ssl,
        )

    async def connect(self) -> None:
        """Establish connection to the Protect NVR."""
        self._client = ProtectApiClient(
            host=self.host,
            port=self.port,
            username=self.username,
            password=self.password,
            verify_ssl=self.verify_ssl,
        )
        await self._client.update()

    async def disconnect(self) -> None:
        """Close the connection to the Protect NVR."""
        if self._client:
            await self._client.close_session()
            self._client = None

    async def __aenter__(self) -> "ProtectClient":
        """Async context manager entry."""
        await self.connect()
        return self

    async def __aexit__(self, exc_type, exc_val, exc_tb) -> None:
        """Async context manager exit."""
        await self.disconnect()

    def _ensure_connected(self) -> ProtectApiClient:
        """Ensure client is connected and return it."""
        if not self._client:
            raise RuntimeError("Not connected to Protect NVR. Call connect() first.")
        return self._client

    def get_cameras(self) -> list[Camera]:
        """Get list of all cameras from the NVR."""
        client = self._ensure_connected()
        return list(client.bootstrap.cameras.values())

    async def get_camera_snapshot(self, camera: Camera) -> CameraSnapshot:
        """Fetch current snapshot from a camera.

        Args:
            camera: The camera to fetch snapshot from

        Returns:
            CameraSnapshot with image data
        """
        client = self._ensure_connected()

        try:
            image_data = await camera.get_snapshot()
            if image_data is None:
                image_data = b""
        except Exception as e:
            print(f"Warning: Failed to get snapshot from {camera.name}: {e}")
            image_data = b""

        return CameraSnapshot(
            camera_id=camera.id,
            camera_name=camera.name,
            location=camera.name,  # Use camera name as location
            image_data=image_data,
        )

    async def get_all_snapshots(self) -> list[CameraSnapshot]:
        """Fetch snapshots from all connected cameras.

        Returns:
            List of CameraSnapshot objects
        """
        cameras = self.get_cameras()

        # Fetch all snapshots concurrently
        tasks = [self.get_camera_snapshot(camera) for camera in cameras]
        snapshots = await asyncio.gather(*tasks, return_exceptions=True)

        # Filter out any failed snapshots
        valid_snapshots = []
        for snapshot in snapshots:
            if isinstance(snapshot, CameraSnapshot) and snapshot.has_image:
                valid_snapshots.append(snapshot)
            elif isinstance(snapshot, Exception):
                print(f"Warning: Snapshot fetch failed: {snapshot}")

        return valid_snapshots

    async def get_recent_events(
        self,
        hours: float = 1.0,
        event_types: Optional[list[str]] = None,
        fetch_thumbnails: bool = False,
    ) -> list[DetectionEvent]:
        """Fetch detection events from the last N hours.

        Args:
            hours: Number of hours to look back (default: 1)
            event_types: Optional list of event types to filter
            fetch_thumbnails: Whether to fetch thumbnail images for events

        Returns:
            List of DetectionEvent objects
        """
        client = self._ensure_connected()

        start_time = datetime.now() - timedelta(hours=hours)
        end_time = datetime.now()

        try:
            events = await client.get_events(
                start=start_time,
                end=end_time,
            )
        except Exception as e:
            print(f"Warning: Failed to fetch events: {e}")
            return []

        detection_events = []
        for event in events:
            try:
                detection_event = DetectionEvent.from_protect_event(event)
                detection_event._raw_event = event  # Store for thumbnail fetch
                detection_events.append(detection_event)
            except Exception as e:
                print(f"Warning: Failed to parse event: {e}")

        # Fetch thumbnails for person detections if requested
        if fetch_thumbnails:
            person_events = [e for e in detection_events if e.event_type.value == "person"]
            await self._fetch_event_thumbnails(person_events)

        return detection_events

    async def _fetch_event_thumbnails(self, events: list[DetectionEvent]) -> None:
        """Fetch thumbnails for a list of events.

        Args:
            events: List of DetectionEvent objects with _raw_event attribute
        """
        async def fetch_one(event: DetectionEvent) -> None:
            try:
                if hasattr(event, "_raw_event") and event._raw_event:
                    thumbnail = await event._raw_event.get_thumbnail()
                    if thumbnail:
                        event.thumbnail = thumbnail
            except Exception as e:
                print(f"Warning: Failed to fetch thumbnail for event {event.event_id}: {e}")

        await asyncio.gather(*[fetch_one(e) for e in events], return_exceptions=True)

    async def get_nvr_info(self) -> dict:
        """Get information about the NVR.

        Returns:
            Dictionary with NVR information
        """
        client = self._ensure_connected()
        nvr = client.bootstrap.nvr

        return {
            "name": nvr.name,
            "version": str(nvr.version),
            "camera_count": len(client.bootstrap.cameras),
        }
