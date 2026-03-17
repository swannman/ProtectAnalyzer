#!/usr/bin/env python3
"""Main entry point for the Unifi Protect Home Security Analyzer."""

import asyncio
import sys

from dotenv import load_dotenv

from analyzer import SecurityAnalyzer
from protect_client import ProtectClient


async def main() -> int:
    """Run the home security analysis.

    Returns:
        Exit code (0 for success, 1 for error)
    """
    # Load environment variables
    load_dotenv()

    print("Connecting to Unifi Protect NVR...")

    try:
        client = ProtectClient.from_env()
    except ValueError as e:
        print(f"Configuration error: {e}")
        return 1

    try:
        async with client:
            # Get NVR info
            nvr_info = await client.get_nvr_info()
            print(f"Connected to {nvr_info['name']} (v{nvr_info['version']})")
            print(f"Found {nvr_info['camera_count']} cameras")
            print()

            # Fetch camera snapshots
            print("Fetching camera snapshots...")
            snapshots = await client.get_all_snapshots()
            print(f"Retrieved {len(snapshots)} snapshots")

            # Fetch recent events with thumbnails for person detections
            print("Fetching recent detection events...")
            events = await client.get_recent_events(hours=1.0, fetch_thumbnails=True)
            print(f"Found {len(events)} events in the last hour")
            person_events_with_thumbnails = [e for e in events if e.thumbnail]
            print(f"Retrieved {len(person_events_with_thumbnails)} person detection thumbnails")
            print()

            # Initialize analyzer
            print("Analyzing with Claude...")
            try:
                analyzer = SecurityAnalyzer()
            except ValueError as e:
                print(f"Analyzer configuration error: {e}")
                return 1

            # Run analysis
            assessment = await analyzer.analyze(snapshots, events)

            # Output report
            print()
            print(assessment.format_report())

    except Exception as e:
        print(f"Error: {e}")
        return 1

    return 0


if __name__ == "__main__":
    exit_code = asyncio.run(main())
    sys.exit(exit_code)
