import sqlite3

from math import ceil
from contextlib import closing
from datetime import datetime, timedelta, timezone

from argon2 import PasswordHasher
from argon2.low_level import Type
from argon2.exceptions import VerificationError

from database import DB_PATH, init_db


MAX_ATTEMPTS = 5
LOCK_SECONDS = 900


hasher = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Type.ID
)


def current_time():
    return datetime.now(timezone.utc)


def admin_exists():

    with closing(sqlite3.connect(DB_PATH)) as conn:

        result = conn.execute("""
            SELECT id FROM users
            WHERE role = 'admin'
            LIMIT 1
        """).fetchone()

        return result is not None


def insert_audit(conn, action, details="", user_id=None):

    conn.execute("""
        INSERT INTO audit_log (
            timestamp,
            user_id,
            action,
            details
        )
        VALUES (?, ?, ?, ?)
    """, (
        current_time().isoformat(),
        user_id,
        action,
        details
    ))


def write_audit(action, details="", user_id=None):

    with closing(sqlite3.connect(DB_PATH)) as conn:

        with conn:

            insert_audit(
                conn,
                action,
                details,
                user_id
            )


def create_admin(username, password):

    username = username.strip()

    if not 3 <= len(username) <= 50:

        raise ValueError(
            "Логин должен содержать от 3 до 50 символов"
        )

    if not 12 <= len(password) <= 128:

        raise ValueError(
            "Пароль должен содержать от 12 до 128 символов"
        )

    password_hash = hasher.hash(password)

    with closing(sqlite3.connect(DB_PATH)) as conn:

        with conn:

            conn.execute("BEGIN IMMEDIATE")

            existing = conn.execute("""
                SELECT id FROM users
                WHERE role = 'admin'
            """).fetchone()

            if existing:

                raise ValueError(
                    "Администратор уже существует"
                )

            cursor = conn.execute("""
                INSERT INTO users (
                    username,
                    password_hash,
                    role
                )
                VALUES (?, ?, ?)
            """, (
                username,
                password_hash,
                "admin"
            ))

            user_id = cursor.lastrowid

            insert_audit(
                conn,
                "ADMIN_CREATED",
                "Создана учетная запись администратора",
                user_id
            )

    return user_id


def read_lock_state(user, now):

    attempts = user["failed_attempts"]
    locked_until = user["locked_until"]

    if locked_until is None:

        return attempts, 0

    expires = datetime.fromisoformat(
        locked_until
    )

    remaining = ceil(
        (expires - now).total_seconds()
    )

    if remaining <= 0:

        return 0, 0

    return attempts, remaining


def get_lock_state(username):

    username = username.strip()

    with closing(sqlite3.connect(DB_PATH)) as conn:

        conn.row_factory = sqlite3.Row

        user = conn.execute("""
            SELECT failed_attempts, locked_until
            FROM users
            WHERE username = ?
              AND role = 'admin'
        """, (username,)).fetchone()

        if user is None:

            return 0, 0

        return read_lock_state(
            user,
            current_time()
        )


def authenticate(username, password):

    username = username.strip()

    with closing(sqlite3.connect(DB_PATH)) as conn:

        conn.row_factory = sqlite3.Row

        with conn:

            conn.execute("BEGIN IMMEDIATE")

            user = conn.execute("""
                SELECT * FROM users
                WHERE username = ?
                  AND role = 'admin'
            """, (username,)).fetchone()

            if user is None:

                insert_audit(
                    conn,
                    "LOGIN_FAILED",
                    "Неудачная попытка входа"
                )

                return None

            now = current_time()

            attempts, remaining = read_lock_state(
                user,
                now
            )

            if remaining > 0:

                insert_audit(
                    conn,
                    "LOGIN_FAILED",
                    "Вход отклонен: учетная запись заблокирована",
                    user["id"]
                )

                return None

            try:

                valid = (
                    1 <= len(password) <= 128
                    and hasher.verify(
                        user["password_hash"],
                        password
                    )
                )

            except (VerificationError, ValueError):

                valid = False

            if not valid:

                attempts += 1
                locked_until = None

                if attempts >= MAX_ATTEMPTS:

                    attempts = MAX_ATTEMPTS

                    locked_until = (
                        now + timedelta(
                            seconds=LOCK_SECONDS
                        )
                    ).isoformat()

                conn.execute("""
                    UPDATE users
                    SET failed_attempts = ?,
                        locked_until = ?
                    WHERE id = ?
                """, (
                    attempts,
                    locked_until,
                    user["id"]
                ))

                insert_audit(
                    conn,
                    "LOGIN_FAILED",
                    "Неудачная попытка входа",
                    user["id"]
                )

                if locked_until is not None:

                    insert_audit(
                        conn,
                        "LOGIN_LOCKED",
                        "Учетная запись заблокирована на 15 минут",
                        user["id"]
                    )

                return None

            if hasher.check_needs_rehash(
                user["password_hash"]
            ):

                new_hash = hasher.hash(password)

                conn.execute("""
                    UPDATE users
                    SET password_hash = ?
                    WHERE id = ?
                """, (
                    new_hash,
                    user["id"]
                ))

            conn.execute("""
                UPDATE users
                SET failed_attempts = 0,
                    locked_until = NULL
                WHERE id = ?
            """, (user["id"],))

            insert_audit(
                conn,
                "LOGIN_SUCCESS",
                "Успешная авторизация",
                user["id"]
            )

            return {
                "id": user["id"],
                "username": user["username"],
                "role": user["role"]
            }


if __name__ == "__main__":

    init_db()

    print("\nМодуль авторизации загружен.")

    if admin_exists():

        print("Администратор существует.")

    else:

        print("Администратор еще не создан.")

    print("Алгоритм хеширования: Argon2id")
    print("Объем памяти: 64 МБ")
    print("Количество проходов: 3")
    print("Размер соли: 16 байт")
    print("Размер хеша: 32 байта")

    print("Допустимое число ошибок:", MAX_ATTEMPTS)
    print("Время блокировки:", LOCK_SECONDS, "сек.")
