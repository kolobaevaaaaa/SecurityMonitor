
import sqlite3

from ipaddress import ip_address
from database import DB_PATH, init_db


def normalize_ip(value):

    address = ip_address(value.strip())

    if address.version == 6 and address.ipv4_mapped:
        address = address.ipv4_mapped

    return str(address)


def get_whitelist():

    with sqlite3.connect(DB_PATH) as conn:

        return conn.execute("""
            SELECT id, ip_address, comment
            FROM whitelist
            ORDER BY id
        """).fetchall()


def add_ip(value, comment=""):

    ip = normalize_ip(value)

    with sqlite3.connect(DB_PATH) as conn:

        existing = conn.execute("""
            SELECT id FROM whitelist
            WHERE ip_address = ?
        """, (ip,)).fetchone()

        if existing:

            raise ValueError(
                "Этот IP уже есть в белом списке"
            )

        conn.execute("""
            INSERT INTO whitelist (
                ip_address, comment
            )
            VALUES (?, ?)
        """, (ip, comment.strip()))

    return ip


def remove_ip(value):

    ip = normalize_ip(value)

    with sqlite3.connect(DB_PATH) as conn:

        cursor = conn.execute("""
            DELETE FROM whitelist
            WHERE ip_address = ?
        """, (ip,))

        return cursor.rowcount > 0


if __name__ == "__main__":

    init_db()

    print("\nБелый список IP-адресов:")

    rows = get_whitelist()

    if not rows:

        print("Белый список пуст.")

    else:

        for row in rows:
            print(row)

    print("\nМодуль успешно загружен.")
