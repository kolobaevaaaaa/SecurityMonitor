
import sqlite3
import json

from datetime import datetime, timedelta, timezone
from ipaddress import ip_address

from database import DB_PATH, init_db
from firewall import block_ip, unblock_ip, validate_ip


# Режим реальной защиты.
# False — моделирование.
# True — реальная защита в лабораторной ВМ.

REAL_PROTECTION = False


def normalize_ip(value):

    address = ip_address(value)

    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped

    return address


def release_expired(conn, now):

    blocks = conn.execute("""
        SELECT * FROM blocks
        WHERE active = 1
          AND expires_at IS NOT NULL
    """).fetchall()

    count = 0

    for block in blocks:

        expires = datetime.fromisoformat(
            block["expires_at"]
        )

        if expires > now:
            continue

        try:

            if block["is_real"] == 1:
                unblock_ip(block["ip_address"])

            conn.execute("""
                UPDATE blocks
                SET active = 0
                WHERE id = ?
            """, (block["id"],))

            conn.commit()

            count += 1

            print(
                "Срок блокировки истек:",
                block["ip_address"]
            )

        except Exception as error:

            print(
                "Ошибка снятия блокировки:",
                error
            )

    return count


def process_incidents():

    init_db()

    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row

    conn.execute("PRAGMA foreign_keys = ON")

    now = datetime.now(timezone.utc)

    count = 0

    try:

        released = release_expired(conn, now)

        whitelist = set()

        for row in conn.execute(
            "SELECT ip_address FROM whitelist"
        ):

            try:
                whitelist.add(
                    normalize_ip(row[0])
                )

            except ValueError:
                continue

        incidents = conn.execute("""
            SELECT * FROM incidents
            WHERE status = 'new'
            ORDER BY timestamp, id
        """).fetchall()

        for incident in incidents:

            details = json.loads(
                incident["description"]
            )

            is_real = int(
                REAL_PROTECTION
                and incident["is_simulated"] == 0
            )

            moment = datetime.fromisoformat(
                incident["timestamp"].replace(
                    "Z", "+00:00"
                )
            )

            if moment.tzinfo is None:
                moment = moment.replace(
                    tzinfo=timezone.utc
                )

            # Не блокируем адреса по старым инцидентам.

            if is_real and not (
                0 <= (now - moment).total_seconds() <= 300
            ):

                conn.execute("""
                    UPDATE incidents
                    SET status = 'processed'
                    WHERE id = ?
                """, (incident["id"],))

                conn.commit()
                continue

            failed = False

            for value in details["addresses"]:

                try:

                    ip = validate_ip(value)
                    address = normalize_ip(ip)

                except (ValueError, TypeError):
                    continue

                if address in whitelist:

                    print("Белый список:", ip)
                    continue

                # Дополнительное ограничение:
                # реальные блокировки только
                # для явно разрешенных тестовых IP.

                if is_real and ip not in {
                    "192.0.2.10"
                }:

                    print(
                        "Требуется проверка адреса:",
                        ip
                    )

                    failed = True
                    continue

                existing = conn.execute("""
                    SELECT id FROM blocks
                    WHERE ip_address = ?
                      AND active = 1
                      AND is_real = ?
                """, (ip, is_real)).fetchone()

                if existing:

                    print("Уже заблокирован:", ip)
                    continue

                week_ago = now - timedelta(days=7)

                previous = conn.execute("""
                    SELECT COUNT(*) FROM blocks
                    WHERE ip_address = ?
                      AND blocked_at >= ?
                      AND is_real = ?
                """, (
                    ip,
                    week_ago.isoformat(),
                    is_real
                )).fetchone()[0]

                durations = [900, 3600, 86400]

                if previous < 3:

                    seconds = durations[previous]

                    expires = (
                        now + timedelta(seconds=seconds)
                    ).isoformat()

                    duration = f"{seconds // 60} мин."

                else:

                    expires = None
                    duration = "Бессрочно"

                applied = False

                try:

                    if is_real:

                        block_ip(ip)
                        applied = True

                    conn.execute("""
                        INSERT INTO blocks (
                            ip_address,
                            blocked_at,
                            expires_at,
                            reason,
                            incident_id,
                            is_real
                        )
                        VALUES (?, ?, ?, ?, ?, ?)
                    """, (
                        ip,
                        now.isoformat(),
                        expires,
                        incident["rule_code"],
                        incident["id"],
                        is_real
                    ))

                    conn.commit()

                    count += 1

                    mode = (
                        "Реальная блокировка"
                        if is_real
                        else "Модель блокировки"
                    )

                    print(mode, ip, duration)

                except Exception as error:

                    conn.rollback()

                    if applied:

                        try:
                            unblock_ip(ip)

                        except Exception as cleanup_error:

                            print(
                                "Ошибка отката:",
                                cleanup_error
                            )

                    failed = True

                    print(
                        "Ошибка блокировки:",
                        error
                    )

            if not failed:

                conn.execute("""
                    UPDATE incidents
                    SET status = 'processed'
                    WHERE id = ?
                """, (incident["id"],))

                conn.commit()

    finally:

        conn.close()

    print("\nОбработка завершена.")
    print("Новых записей блокировки:", count)
    print("Снято блокировок:", released)

    print(
        "Режим:",
        "Реальная защита"
        if REAL_PROTECTION
        else "Моделирование"
    )


if __name__ == "__main__":
    process_incidents()
