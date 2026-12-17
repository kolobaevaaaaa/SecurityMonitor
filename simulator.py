
import sqlite3
from datetime import datetime, timedelta, timezone

from database import DB_PATH


def simulate_attacks():
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    now = datetime.now(timezone.utc)
    events = []

    def add_event(event_id, seconds, ip, username,
                  status="0xc000006a"):

        timestamp = (
            now + timedelta(seconds=seconds)
        ).isoformat()

        events.append((
            event_id, timestamp, ip,
            username, status
        ))

    # P1: прямой подбор пароля
    for i in range(5):
        add_event(
            4625, i * 10,
            "192.0.2.10", "admin"
        )

    # P2: распыление паролей
    for i in range(10):
        add_event(
            4625, i * 10,
            "192.0.2.20", f"user{i}"
        )

    # P3: распределенный подбор
    for i in range(20):
        add_event(
            4625, i * 5,
            f"198.51.100.{i % 5 + 1}",
            "target_user"
        )

    # P4: успешный вход после атаки P1
    add_event(
        4624, 60,
        "192.0.2.10", "admin", "0x0"
    )

    # P5: перебор имен пользователей
    for i in range(3):
        add_event(
            4625, i * 10,
            "192.0.2.50",
            f"unknown{i}", "0xc0000064"
        )

    cursor.executemany("""
        INSERT INTO events (
            event_id, timestamp,
            source_ip, username, status
        )
        VALUES (?, ?, ?, ?, ?)
    """, events)

    conn.commit()
    conn.close()

    print("Тестовые события успешно созданы!")
    print("Добавлено событий:", len(events))


if __name__ == "__main__":
    simulate_attacks()
