
import sqlite3

from contextlib import closing

from database import DB_PATH, init_db
from auth import write_audit


ACTION_NAMES = {
    "ADMIN_CREATED": "Создание администратора",
    "LOGIN_SUCCESS": "Успешный вход",
    "LOGIN_FAILED": "Неудачная попытка входа",
    "LOGIN_LOCKED": "Ограничение входа",
    "APPLICATION_STARTED": "Запуск программы",
    "APPLICATION_CLOSED": "Закрытие программы",
    "MONITOR_STARTED": "Запуск мониторинга",
    "MONITOR_STOPPED": "Остановка мониторинга",
    "RULE_UPDATED": "Изменение правила",
    "WHITELIST_ADDED": "Добавление в белый список",
    "WHITELIST_REMOVED": "Удаление из белого списка",
    "MODE_CHANGED": "Изменение режима защиты",
    "ANALYSIS_STARTED": "Запуск анализа",
    "REPORT_EXPORTED": "Экспорт отчета"
}


def get_audit_log(limit=1000):

    with closing(sqlite3.connect(DB_PATH)) as conn:

        conn.row_factory = sqlite3.Row

        rows = conn.execute("""
            SELECT
                audit_log.id,
                audit_log.timestamp,
                users.username,
                audit_log.action,
                audit_log.details
            FROM audit_log
            LEFT JOIN users
                ON audit_log.user_id = users.id
            ORDER BY audit_log.id DESC
            LIMIT ?
        """, (limit,)).fetchall()

        result = []

        for row in rows:

            result.append((
                row["id"],
                row["timestamp"],
                row["username"] or "Не определен",
                ACTION_NAMES.get(
                    row["action"],
                    row["action"]
                ),
                row["details"] or ""
            ))

        return result


if __name__ == "__main__":

    init_db()

    records = get_audit_log()

    print("\nЖУРНАЛ АУДИТА")
    print("=" * 70)

    for record in records:

        print(
            record[0],
            record[1],
            record[2],
            record[3],
            record[4],
            sep=" | "
        )

    print("=" * 70)
    print("Получено записей:", len(records))
