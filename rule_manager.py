
import sqlite3

from database import DB_PATH, init_db


def get_rules():

    with sqlite3.connect(DB_PATH) as conn:

        return conn.execute("""
            SELECT code, name, threshold,
                   time_window, severity, enabled
            FROM rules
            ORDER BY code
        """).fetchall()


def update_rule(code, threshold,
                time_window, severity, enabled):

    threshold = int(threshold)
    time_window = int(time_window)

    if code not in ("P1", "P2", "P3", "P4", "P5"):

        raise ValueError(
            "Неизвестный код правила"
        )

    if not 1 <= threshold <= 10000:

        raise ValueError(
            "Порог должен быть от 1 до 10000"
        )

    if not 1 <= time_window <= 604800:

        raise ValueError(
            "Временное окно должно быть "
            "от 1 до 604800 секунд"
        )

    if code == "P3" and threshold < 5:

        raise ValueError(
            "Для P3 порог должен быть не менее 5"
        )

    if code == "P4" and threshold != 1:

        raise ValueError(
            "Для P4 порог должен быть равен 1"
        )

    if enabled not in (0, 1):

        raise ValueError(
            "Некорректное состояние правила"
        )

    severity = severity.strip()

    if not severity or len(severity) > 30:

        raise ValueError(
            "Некорректный уровень опасности"
        )

    with sqlite3.connect(DB_PATH) as conn:

        cursor = conn.execute("""
            UPDATE rules
            SET threshold = ?,
                time_window = ?,
                severity = ?,
                enabled = ?
            WHERE code = ?
        """, (
            threshold,
            time_window,
            severity,
            enabled,
            code
        ))

        if cursor.rowcount == 0:

            raise ValueError(
                "Правило не найдено"
            )

    print("Правило обновлено:", code)


if __name__ == "__main__":

    init_db()

    print("\nПравила обнаружения атак:\n")

    for rule in get_rules():

        print(
            "Код:", rule[0],
            "| Название:", rule[1],
            "| Порог:", rule[2],
            "| Окно:", rule[3],
            "| Опасность:", rule[4],
            "| Включено:", rule[5]
        )

    print("\nМодуль успешно загружен.")
