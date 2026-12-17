
import sqlite3
import json

from datetime import datetime, timezone
from collections import defaultdict, deque
from ipaddress import ip_address
from database import DB_PATH, init_db


def normalize_ip(value):
    try:
        address = ip_address(value)

        if address.version == 6 and address.ipv4_mapped:
            address = address.ipv4_mapped

        return str(address)

    except (ValueError, TypeError):
        return None


def parse_time(value):
    dt = datetime.fromisoformat(
        value.replace("Z", "+00:00")
    )

    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)

    return dt


def detect_attacks():

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    cursor = conn.cursor()

    rules = {
        row["code"]: row
        for row in cursor.execute(
            "SELECT * FROM rules WHERE enabled = 1"
        ).fetchall()
    }

    events = cursor.execute("""
        SELECT events.*,
               sources.name AS source_name,
               sources.channel AS source_channel
        FROM events
        LEFT JOIN sources
        ON events.source_id = sources.id
    """).fetchall()

    prepared = []

    for event in events:
        try:
            moment = parse_time(event["timestamp"])

            is_simulated = int(not (
                event["record_id"] is not None
                and event["source_id"] is not None
                and event["source_name"] == "Local Windows"
                and event["source_channel"] == "Security"
            ))

            prepared.append(
                (moment, event, is_simulated)
            )

        except (ValueError, TypeError, AttributeError):
            continue

    prepared.sort(
        key=lambda item: (item[0], item[1]["id"])
    )

    windows = defaultdict(deque)
    last_alert = {}
    attack_history = []
    detected = 0

    def register(code, key, moment, event,
                 addresses, accounts, description,
                 is_simulated):

        nonlocal detected

        alert_key = (is_simulated, code, key)
        interval = rules[code]["time_window"]

        previous = last_alert.get(alert_key)

        if previous is not None:
            elapsed = (moment - previous).total_seconds()

            if elapsed <= interval:
                return

        last_alert[alert_key] = moment

        ip = normalize_ip(event["source_ip"]) or ""
        username = (event["username"] or "").casefold()

        if code in ("P1", "P2", "P3"):
            attack_history.append((
                moment,
                set(addresses),
                set(accounts),
                is_simulated
            ))

        details = json.dumps({
            "message": description,
            "addresses": sorted(addresses),
            "accounts": sorted(accounts)
        }, ensure_ascii=False)

        cursor.execute("""
            SELECT id FROM incidents
            WHERE rule_code = ?
              AND timestamp = ?
              AND source_ip = ?
              AND username = ?
              AND is_simulated = ?
        """, (
            code,
            event["timestamp"],
            ip,
            username,
            is_simulated
        ))

        if cursor.fetchone():
            return

        cursor.execute("""
            INSERT INTO incidents (
                rule_code, timestamp, source_ip,
                username, severity, description,
                is_simulated
            )
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (
            code,
            event["timestamp"],
            ip,
            username,
            rules[code]["severity"],
            details,
            is_simulated
        ))

        detected += 1

        mode = (
            "ТЕСТОВЫЙ"
            if is_simulated
            else "РЕАЛЬНЫЙ"
        )

        print(mode, code, description)

    def update_window(code, key, moment,
                      value, is_simulated):

        window = windows[
            (is_simulated, code, key)
        ]

        window.append((moment, value))

        seconds = rules[code]["time_window"]

        while window and (
            moment - window[0][0]
        ).total_seconds() > seconds:
            window.popleft()

        return window

    for moment, event, is_simulated in prepared:

        ip = normalize_ip(event["source_ip"])
        username = (event["username"] or "").casefold()

        if event["event_id"] == 4625 and ip:

            # P1: прямой подбор пароля


            if "P1" in rules and username:

                key = (ip, username)

                window = update_window(
                    "P1", key, moment,
                    username, is_simulated
                )

                if len(window) >= rules["P1"]["threshold"]:

                    register(
                        "P1", key, moment, event,
                        {ip},
                        {username},
                        f"Подбор пароля с IP {ip}: {username}",
                        is_simulated
                    )

            # P2: распыление паролей

            if "P2" in rules and username:

                window = update_window(
                    "P2", ip, moment,
                    username, is_simulated
                )

                accounts = {x[1] for x in window}

                if len(accounts) >= rules["P2"]["threshold"]:

                    register(
                        "P2", ip, moment, event,
                        {ip}, accounts,
                        f"Распыление паролей с IP {ip}",
                        is_simulated
                    )

            # P3: распределенный подбор

            if "P3" in rules and username:

                window = update_window(
                    "P3", username, moment,
                    ip, is_simulated
                )

                addresses = {x[1] for x in window}

                if (
                    len(window) >= rules["P3"]["threshold"]
                    and len(addresses) >= 5
                ):

                    register(
                        "P3", username, moment, event,
                        addresses, {username},
                        f"Распределенный подбор: {username}",
                        is_simulated
                    )

            # P5: перебор имен пользователей

            status = (event["status"] or "").lower()

            if "P5" in rules and status == "0xc0000064":

                window = update_window(
                    "P5", ip, moment,
                    username, is_simulated
                )

                if len(window) >= rules["P5"]["threshold"]:

                    register(
                        "P5", ip, moment, event,
                        {ip},
                        {x[1] for x in window if x[1]},
                        f"Перебор имен с IP {ip}",
                        is_simulated
                    )

        # P4: возможная компрометация

        elif event["event_id"] == 4624 and "P4" in rules:

            for (
                attack_time,
                addresses,
                accounts,
                attack_simulated
            ) in attack_history:

                if attack_simulated != is_simulated:
                    continue

                elapsed = (
                    moment - attack_time
                ).total_seconds()

                related = (
                    (ip and ip in addresses)
                    or (username and username in accounts)
                )

                if (
                    0 < elapsed <= rules["P4"]["time_window"]
                    and related
                ):

                    register(
                        "P4", (ip, username),
                        moment, event,
                        {ip} if ip else set(),
                        {username} if username else set(),
                        f"Возможная компрометация: {username}",
                        is_simulated
                    )

                    break

    conn.commit()
    conn.close()

    simulated_count = sum(
        item[2] for item in prepared
    )

    real_count = len(prepared) - simulated_count

    print("\nАнализ завершен.")
    print("Обработано событий:", len(prepared))
    print("Реальных событий:", real_count)
    print("Тестовых событий:", simulated_count)
    print("Новых инцидентов:", detected)


if __name__ == "__main__":
    detect_attacks()
