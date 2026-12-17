import sqlite3
from pathlib import Path
from contextlib import closing

DB_PATH = Path(__file__).resolve().parent / "security_monitor.db"


def init_db():

    with closing(sqlite3.connect(DB_PATH)) as conn:

        conn.execute("PRAGMA foreign_keys = ON")

        cursor = conn.cursor()

        cursor.executescript("""
            CREATE TABLE IF NOT EXISTS events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id INTEGER NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                username TEXT,
                status TEXT,
                record_id INTEGER,
                source_id INTEGER,
                FOREIGN KEY (source_id) REFERENCES sources(id)
            );

            CREATE TABLE IF NOT EXISTS incidents (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                rule_code TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                source_ip TEXT,
                username TEXT,
                severity TEXT NOT NULL,
                description TEXT,
                status TEXT DEFAULT 'new',
                is_simulated INTEGER NOT NULL DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS blocks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT NOT NULL,
                blocked_at TEXT NOT NULL,
                expires_at TEXT,
                reason TEXT,
                active INTEGER DEFAULT 1,
                incident_id INTEGER,
                is_real INTEGER NOT NULL DEFAULT 0,
                FOREIGN KEY (incident_id)
                    REFERENCES incidents(id)
            );

            CREATE TABLE IF NOT EXISTS whitelist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ip_address TEXT UNIQUE NOT NULL,
                comment TEXT
            );

            CREATE TABLE IF NOT EXISTS rules (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                code TEXT UNIQUE NOT NULL,
                name TEXT NOT NULL,
                threshold INTEGER NOT NULL,
                time_window INTEGER NOT NULL,
                severity TEXT NOT NULL,
                enabled INTEGER DEFAULT 1
            );

            CREATE TABLE IF NOT EXISTS sources (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                name TEXT NOT NULL,
                channel TEXT NOT NULL,
                last_record_id INTEGER DEFAULT 0
            );

            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                role TEXT NOT NULL,
                failed_attempts INTEGER NOT NULL DEFAULT 0,
                locked_until TEXT
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                user_id INTEGER,
                action TEXT NOT NULL,
                details TEXT,
                FOREIGN KEY (user_id) REFERENCES users(id)
            );
        """)

        migrations = [
            (
                "is_simulated",
                "PRAGMA table_info(incidents)",
                "ALTER TABLE incidents ADD COLUMN "
                "is_simulated INTEGER NOT NULL DEFAULT 1"
            ),
            (
                "is_real",
                "PRAGMA table_info(blocks)",
                "ALTER TABLE blocks ADD COLUMN "
                "is_real INTEGER NOT NULL DEFAULT 0"
            ),
            (
                "failed_attempts",
                "PRAGMA table_info(users)",
                "ALTER TABLE users ADD COLUMN "
                "failed_attempts INTEGER NOT NULL DEFAULT 0"
            ),
            (
                "locked_until",
                "PRAGMA table_info(users)",
                "ALTER TABLE users ADD COLUMN locked_until TEXT"
            )
        ]

        conn.execute("BEGIN IMMEDIATE")

        for column, check_sql, alter_sql in migrations:

            columns = [
                row[1]
                for row in cursor.execute(check_sql)
            ]

            if column not in columns:

                cursor.execute(alter_sql)

                print("Добавлено поле:", column)

        conn.commit()

        cursor.executescript("""
            CREATE INDEX IF NOT EXISTS idx_events_timestamp
            ON events(timestamp);

            CREATE INDEX IF NOT EXISTS idx_events_source_ip
            ON events(source_ip);

            CREATE INDEX IF NOT EXISTS idx_incidents_status
            ON incidents(status);

            CREATE INDEX IF NOT EXISTS idx_blocks_ip
            ON blocks(ip_address);

            CREATE INDEX IF NOT EXISTS idx_blocks_active
            ON blocks(active);
        """)

        conn.commit()

    print("База данных успешно инициализирована!")


if __name__ == "__main__":
    init_db()
