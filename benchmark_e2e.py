import ctypes
import sqlite3
import tempfile
import threading

from pathlib import Path
from datetime import datetime, timezone
from contextlib import closing

import database
import rules
import collector
import detector
import responder
import firewall

from monitor import Monitor
from benchmark_real import rule_exists


IP = "192.0.2.10"
USERNAME = "sm_labtest"


def main():

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError("Administrator rights required")

    if (
        rule_exists("PersistentStore")
        or rule_exists("ActiveStore")
    ):
        raise RuntimeError("Test rule already exists")

    with tempfile.TemporaryDirectory() as folder:

        path = Path(folder) / "e2e.db"

        for module in (
            database, rules, collector,
            detector, responder
        ):
            module.DB_PATH = path

        rules.init_rules()

        responder.REAL_PROTECTION = True

        applied = threading.Event()
        measurements = {}

        original_block_ip = responder.block_ip

        def timed_block(ip):

            if ip != IP:
                raise RuntimeError(
                    "Address outside the test stand"
                )

            original_block_ip(ip)

            measurements["applied_at"] = (
                datetime.now(timezone.utc)
            )

            applied.set()

        responder.block_ip = timed_block

        monitor = Monitor()

        started = datetime.now(timezone.utc)

        try:

            print("\n" + "=" * 50)
            print("END-TO-END TEST STARTED")
            print("Waiting for Windows logon events")
            print("Monitoring interval:", monitor.interval)
            print("Time limit: 180 seconds")
            print("=" * 50)

            monitor.start()

            if not applied.wait(180):

                raise RuntimeError(
                    "No firewall block detected"
                )

            monitor.stop()
            monitor.thread.join()

            with closing(sqlite3.connect(path)) as conn:

                row = conn.execute("""
                    SELECT i.timestamp,
                           i.rule_code,
                           i.username,
                           b.ip_address
                    FROM incidents AS i
                    JOIN blocks AS b
                        ON b.incident_id = i.id
                    WHERE i.is_simulated = 0
                      AND i.rule_code = 'P1'
                      AND b.is_real = 1
                      AND b.active = 1
                      AND b.ip_address = ?
                      AND LOWER(i.username) = ?
                    ORDER BY b.id DESC
                    LIMIT 1
                """, (IP, USERNAME)).fetchone()

                if row is None:
                    raise RuntimeError(
                        "Expected incident not found"
                    )

                event_time = detector.parse_time(row[0])

                if event_time < started:
                    raise RuntimeError(
                        "Old event detected"
                    )

                event = conn.execute("""
                    SELECT events.record_id
                    FROM events
                    JOIN sources
                        ON events.source_id = sources.id
                    WHERE events.event_id = 4625
                      AND events.timestamp = ?
                      AND events.source_ip = ?
                      AND LOWER(events.username) = ?
                      AND sources.name = 'Local Windows'
                      AND sources.channel = 'Security'
                """, (row[0], IP, USERNAME)).fetchone()

                if event is None or event[0] is None:
                    raise RuntimeError(
                        "Windows event not verified"
                    )

            if not rule_exists("ActiveStore"):
                raise RuntimeError(
                    "Active firewall rule not found"
                )

            elapsed = (
                measurements["applied_at"] - event_time
            ).total_seconds()

            if elapsed < 0:
                raise RuntimeError("Invalid time measurement")

            print("\n" + "=" * 50)
            print("END-TO-END TEST RESULTS")
            print("=" * 50)

            print("Windows Event ID: 4625")
            print("Record ID:", event[0])
            print("Detected rule:", row[1])
            print("Source IP:", row[3])
            print("Event time:", event_time.isoformat())
            print(
                "Block time:",
                measurements["applied_at"].isoformat()
            )

            print(f"Response time: {elapsed:.6f} s")

            print(
                "Requirement <= 5 s:",
                "PASS" if elapsed <= 5 else "FAIL"
            )

            firewall.show_rule(IP)

            input(
                "\nCheck host connection, "
                "then press Enter to remove rule..."
            )

        finally:

            monitor.stop()

            if monitor.thread:
                monitor.thread.join()

            responder.block_ip = original_block_ip

            if rule_exists("PersistentStore"):
                firewall.unblock_ip(IP)

            responder.REAL_PROTECTION = False

            print("Test completed. Cleanup finished.")


if __name__ == "__main__":
    main()
