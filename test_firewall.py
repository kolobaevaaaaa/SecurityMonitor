
import sqlite3
import time

from datetime import datetime, timedelta, timezone

from database import DB_PATH, init_db
from firewall import block_ip, unblock_ip, show_rule
from responder import process_incidents


TEST_IP = "192.0.2.10"
TEST_DURATION = 30


def test_firewall():

    init_db()

    conn = sqlite3.connect(DB_PATH)

    existing = conn.execute("""
        SELECT id FROM blocks
        WHERE ip_address = ?
          AND active = 1
    """, (TEST_IP,)).fetchone()

    if existing:
        conn.close()
        raise RuntimeError(
            "Уже существует активная блокировка"
        )

    block_id = None
    applied = False

    try:

        now = datetime.now(timezone.utc)

        expires = now + timedelta(
            seconds=TEST_DURATION
        )

        block_ip(TEST_IP)
        applied = True

        cursor = conn.execute("""
            INSERT INTO blocks (
                ip_address,
                blocked_at,
                expires_at,
                reason,
                active,
                is_real
            )
            VALUES (?, ?, ?, ?, 1, 1)
        """, (
            TEST_IP,
            now.isoformat(),
            expires.isoformat(),
            "TEST",
        ))

        block_id = cursor.lastrowid

        conn.commit()

        print("\nРеальная блокировка создана.")
        print("IP:", TEST_IP)
        print("Срок: 30 секунд")

        show_rule(TEST_IP)

        print("\nОжидание окончания блокировки...")

        for remaining in range(
            TEST_DURATION, 0, -1
        ):

            print("Осталось секунд:", remaining)
            time.sleep(1)

        process_incidents()

        active = conn.execute("""
            SELECT active FROM blocks
            WHERE id = ?
        """, (block_id,)).fetchone()[0]

        print("\nСтатус блокировки:", active)

        if active == 0:

            applied = False

            print("ИСПЫТАНИЕ ПРОЙДЕНО")

        else:

            print("ИСПЫТАНИЕ НЕ ПРОЙДЕНО")

    finally:

        try:

            if applied:

                unblock_ip(TEST_IP)

                if block_id is not None:

                    conn.execute("""
                        UPDATE blocks
                        SET active = 0
                        WHERE id = ?
                    """, (block_id,))

                    conn.commit()

        finally:

            conn.close()


if __name__ == "__main__":
    test_firewall()
