
from database import init_db
from rules import init_rules
from collector import collect_events
from detector import detect_attacks
from responder import process_incidents


def main():
    print("=" * 50)
    print("SECURITY MONITOR")
    print("Подсистема обнаружения атак подбора паролей")
    print("=" * 50)

    try:
        print("\n[1] Инициализация базы данных")
        init_db()
        init_rules()

        print("\n[2] Сбор событий Windows")
        collect_events()

        print("\n[3] Анализ событий")
        detect_attacks()

        print("\n[4] Обработка инцидентов")
        process_incidents()

        print("\n" + "=" * 50)
        print("Цикл мониторинга завершен.")
        print("=" * 50)

    except Exception as error:
        print("Ошибка:", error)


if __name__ == "__main__":
    main()
