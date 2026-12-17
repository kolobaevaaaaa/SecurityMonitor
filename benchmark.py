
import sqlite3
import tempfile
import random

from pathlib import Path
from datetime import datetime, timedelta, timezone
from time import perf_counter
from contextlib import closing
from statistics import mean

import database
import rules
import detector
import responder


BASE_TIME = datetime.now(timezone.utc)
rng = random.Random(42)


def prepare_database(path):

    database.DB_PATH = path
    rules.DB_PATH = path
    detector.DB_PATH = path
    responder.DB_PATH = path

    responder.REAL_PROTECTION = False

    database.init_db()
    rules.init_rules()


def clear_database():

    with closing(sqlite3.connect(database.DB_PATH)) as conn:

        conn.execute("DELETE FROM blocks")
        conn.execute("DELETE FROM incidents")
        conn.execute("DELETE FROM events")

        conn.commit()


def make_event(second, ip, username,
               code=4625, status="0xc000006a"):

    timestamp = (
        BASE_TIME + timedelta(seconds=second)
    ).isoformat()

    return (
        code,
        timestamp,
        ip,
        username,
        status
    )


def insert_events(events):

    with closing(sqlite3.connect(database.DB_PATH)) as conn:

        conn.executemany("""
            INSERT INTO events (
                event_id,
                timestamp,
                source_ip,
                username,
                status
            )
            VALUES (?, ?, ?, ?, ?)
        """, events)

        conn.commit()


def get_detected_rules():

    with closing(sqlite3.connect(database.DB_PATH)) as conn:

        rows = conn.execute("""
            SELECT DISTINCT rule_code
            FROM incidents
        """).fetchall()

        return {row[0] for row in rows}


def attack_scenario(rule):

    events = []
    ip = "192.0.2.10"

    if rule == "P1":

        for i in range(rng.randint(5, 9)):

            events.append(
                make_event(i * 10, ip, "alice")
            )

    elif rule == "P2":

        for i in range(rng.randint(10, 15)):

            events.append(
                make_event(
                    i * 10,
                    ip,
                    f"user_{i}"
                )
            )

    elif rule == "P3":

        for i in range(rng.randint(20, 25)):

            events.append(
                make_event(
                    i * 10,
                    f"198.51.100.{i % 5 + 1}",
                    "alice"
                )
            )

    elif rule == "P4":

        for i in range(5):

            events.append(
                make_event(i * 10, ip, "alice")
            )

        events.append(
            make_event(
                60,
                ip,
                "alice",
                4624,
                "0x0"
            )
        )

    elif rule == "P5":

        for i in range(rng.randint(3, 5)):

            events.append(
                make_event(
                    i * 10,
                    ip,
                    f"unknown_{i}",
                    4625,
                    "0xc0000064"
                )
            )

    return events


def normal_scenario(number):

    events = []

    ip = "192.0.2.20"

    kind = number % 5

    if kind == 0:

        for i in range(10):

            events.append(
                make_event(
                    i * 20,
                    ip,
                    "alice",
                    4624,
                    "0x0"
                )
            )

    elif kind == 1:

        for i in range(rng.randint(1, 4)):

            events.append(
                make_event(i * 20, ip, "alice")
            )

    elif kind == 2:

        for i in range(9):

            events.append(
                make_event(
                    i * 20,
                    ip,
                    f"user_{i}"
                )
            )

        # Nine distinct accounts are below P2,
        # but P1 may still detect these failures.

    elif kind == 3:

        for i in range(10):

            events.append(
                make_event(
                    i * 700,
                    ip,
                    "alice"
                )
            )

    elif kind == 4:

        events.append(
            make_event(
                0,
                ip,
                "unknown",
                4625,
                "0xc0000064"
            )
        )

        events.append(
            make_event(
                10,
                ip,
                "alice",
                4624,
                "0x0"
            )
        )

    return events


def evaluate_accuracy():

    tp = 0
    tn = 0
    fp = 0
    fn = 0

    results = {}

    for rule in ("P1", "P2", "P3", "P4", "P5"):

        detected = 0

        for i in range(20):

            clear_database()

            events = attack_scenario(rule)

            insert_events(events)

            detector.detect_attacks()

            found = get_detected_rules()

            if rule in found:

                tp += 1
                detected += 1

            else:

                fn += 1

        results[rule] = detected

    for i in range(100):

        clear_database()

        insert_events(normal_scenario(i))

        detector.detect_attacks()

        if get_detected_rules():

            fp += 1

        else:

            tn += 1

    tpr = tp / (tp + fn) * 100
    fpr = fp / (fp + tn) * 100

    return tp, tn, fp, fn, tpr, fpr, results


def evaluate_performance():

    results = []

    for size in (1000, 5000, 10000):

        measurements = []

        for repeat in range(3):

            clear_database()

            events = []

            for i in range(size):

                events.append(
                    make_event(
                        i,
                        f"198.51.100.{i % 250 + 1}",
                        f"user_{i % 100}",
                        4624,
                        "0x0"
                    )
                )

            insert_events(events)

            start = perf_counter()

            detector.detect_attacks()

            elapsed = perf_counter() - start

            measurements.append(elapsed)

        average_time = mean(measurements)

        speed = size / average_time

        results.append(
            (size, average_time, speed)
        )

    return results


def evaluate_response():

    measurements = []

    for i in range(10):

        clear_database()

        insert_events(attack_scenario("P1"))

        start = perf_counter()

        detector.detect_attacks()
        responder.process_incidents()

        elapsed = perf_counter() - start

        with closing(
            sqlite3.connect(database.DB_PATH)
        ) as conn:

            count = conn.execute("""
                SELECT COUNT(*)
                FROM blocks
                WHERE active = 1
                  AND is_real = 0
            """).fetchone()[0]

        if count == 0:

            raise RuntimeError(
                "Model block was not created"
            )

        measurements.append(elapsed)

    return (
        min(measurements),
        mean(measurements),
        max(measurements)
    )


def main():

    with tempfile.TemporaryDirectory() as folder:

        path = Path(folder) / "benchmark.db"

        prepare_database(path)

        accuracy = evaluate_accuracy()
        performance = evaluate_performance()
        response = evaluate_response()

        tp, tn, fp, fn, tpr, fpr, rules_result = accuracy

        print("\n" + "=" * 60)
        print("SECURITY MONITOR: BENCHMARK RESULTS")
        print("=" * 60)

        print("\n1. DETECTION ACCURACY")

        for rule, detected in rules_result.items():

            print(f"{rule}: {detected}/20")

        print(f"TP: {tp}")
        print(f"TN: {tn}")
        print(f"FP: {fp}")
        print(f"FN: {fn}")

        print(f"TPR: {tpr:.2f}%")
        print(f"FPR: {fpr:.2f}%")

        print(
            "TPR requirement:",
            "PASS" if tpr >= 95 else "FAIL"
        )

        print(
            "FPR requirement:",
            "PASS" if fpr <= 1 else "FAIL"
        )

        print("\n2. DETECTOR PERFORMANCE")

        for size, elapsed, speed in performance:

            print(f"Events: {size}")
            print(f"Average time: {elapsed:.6f} s")
            print(f"Speed: {speed:.2f} events/s")

            print(
                "Requirement:",
                "PASS" if speed >= 1000 else "FAIL"
            )

            print("-" * 30)

        print("\n3. MODEL RESPONSE TIME")

        minimum, average, maximum = response

        print(f"Minimum: {minimum:.6f} s")
        print(f"Average: {average:.6f} s")
        print(f"Maximum: {maximum:.6f} s")

        print(
            "Model processing <= 5 s:",
            "PASS" if maximum <= 5 else "FAIL"
        )

        print("\n" + "=" * 60)
        print("BENCHMARK COMPLETED")
        print("=" * 60)


if __name__ == "__main__":

    main()
