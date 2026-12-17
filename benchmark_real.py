import ctypes
import sqlite3
import tempfile
import subprocess

from pathlib import Path
from datetime import datetime, timedelta, timezone
from time import perf_counter
from statistics import mean
from contextlib import closing

import database
import rules
import detector
import responder
import firewall


IP = "192.0.2.10"
RULE_NAME = firewall.RULE_PREFIX + IP


def rule_exists(store):

    command = (
        "$ErrorActionPreference = 'Stop'; "
        f"@(Get-NetFirewallRule -PolicyStore {store} | "
        "Where-Object { "
        f"$_.DisplayName -eq '{RULE_NAME}'"
        " }).Count"
    )

    result = subprocess.run(
        ["powershell.exe", "-NoProfile",
         "-Command", command],
        capture_output=True,
        text=True,
        timeout=60,
        check=True
    )

    return int(result.stdout.strip()) > 0


def main():

    if not ctypes.windll.shell32.IsUserAnAdmin():
        raise RuntimeError(
            "Administrator rights required"
        )

    if (
        rule_exists("PersistentStore")
        or rule_exists("ActiveStore")
    ):
        raise RuntimeError(
            "Test rule already exists"
        )

    measurements = []

    for attempt in range(3):

        with tempfile.TemporaryDirectory() as folder:

            path = Path(folder) / "benchmark_real.db"

            database.DB_PATH = path
            rules.DB_PATH = path
            detector.DB_PATH = path
            responder.DB_PATH = path

            responder.REAL_PROTECTION = True

            rules.init_rules()

            now = datetime.now(timezone.utc)

            with closing(sqlite3.connect(path)) as conn:

                cursor = conn.execute("""
                    INSERT INTO sources (name, channel)
                    VALUES ('Local Windows', 'Security')
                """)

                source_id = cursor.lastrowid

                for i in range(5):

                    moment = now - timedelta(
                        seconds=10 - i
                    )

                    conn.execute("""
                        INSERT INTO events (
                            event_id, timestamp,
                            source_ip, username,
                            status, record_id,
                            source_id
                        )
                        VALUES (?, ?, ?, ?, ?, ?, ?)
                    """, (
                        4625,
                        moment.isoformat(),
                        IP,
                        "test_user",
                        "0xc000006a",
                        i + 1,
                        source_id
                    ))

                conn.commit()

            try:

                start = perf_counter()

                detector.detect_attacks()
                responder.process_incidents()

                elapsed = perf_counter() - start

                with closing(
                    sqlite3.connect(path)
                ) as conn:

                    count = conn.execute("""
                        SELECT COUNT(*) FROM blocks
                        WHERE active = 1
                          AND is_real = 1
                          AND ip_address = ?
                    """, (IP,)).fetchone()[0]

                if count != 1:
                    raise RuntimeError(
                        "Block was not created"
                    )

                if not rule_exists("ActiveStore"):
                    raise RuntimeError(
                        "Firewall rule not found"
                    )

                firewall.show_rule(IP)

                measurements.append(elapsed)

                print(
                    f"Trial {attempt + 1}: "
                    f"{elapsed:.6f} s"
                )

            finally:

                if rule_exists("PersistentStore"):
                    firewall.unblock_ip(IP)

            if rule_exists("ActiveStore"):
                raise RuntimeError(
                    "Test rule was not removed"
                )

    print("\n" + "=" * 50)
    print("REAL FIREWALL RESPONSE TEST")
    print("=" * 50)

    print("Trials:", len(measurements))
    print(f"Minimum: {min(measurements):.6f} s")
    print(f"Average: {mean(measurements):.6f} s")
    print(f"Maximum: {max(measurements):.6f} s")

    print(
        "Processing <= 5 s:",
        "PASS" if max(measurements) <= 5
        else "FAIL"
    )

    print("Test rules removed successfully")
    print("=" * 50)


if __name__ == "__main__":
    main()
