
import sqlite3
from database import DB_PATH, init_db


def init_rules():
    init_db()

    rules = [
        ("P1", "Прямой подбор пароля",
         5, 300, "Средняя"),

        ("P2", "Распыление паролей",
         10, 600, "Высокая"),

        ("P3", "Распределенный подбор",
         20, 900, "Высокая"),

        ("P4", "Возможная компрометация",
         1, 86400, "Критическая"),

        ("P5", "Перебор имен пользователей",
         3, 300, "Средняя")
    ]

    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()

    cursor.executemany("""
        INSERT OR IGNORE INTO rules
        (code, name, threshold, time_window, severity)
        VALUES (?, ?, ?, ?, ?)
    """, rules)

    conn.commit()

    cursor.execute("""
        SELECT code, name, threshold,
               time_window, severity
        FROM rules
        ORDER BY code
    """)

    for rule in cursor.fetchall():
        print(rule)

    conn.close()

    print("Правила успешно загружены!")


if __name__ == "__main__":
    init_rules()
