
import sqlite3
import win32evtlog
import defusedxml.ElementTree as ET

from defusedxml.common import DefusedXmlException
from database import DB_PATH, init_db


NS = {
    "e": "http://schemas.microsoft.com/win/2004/08/events/event"
}


def collect_events():
    init_db()

    conn = sqlite3.connect(DB_PATH)
    handle = None
    count = 0
    skipped = 0

    try:
        conn.execute("PRAGMA foreign_keys = ON")
        cursor = conn.cursor()

        cursor.execute("""
            SELECT id FROM sources
            WHERE name = ? AND channel = ?
        """, ("Local Windows", "Security"))

        source = cursor.fetchone()

        if source is None:
            cursor.execute("""
                INSERT INTO sources (name, channel)
                VALUES (?, ?)
            """, ("Local Windows", "Security"))

            source_id = cursor.lastrowid
        else:
            source_id = source[0]

        conn.commit()

        query = "*[System[(EventID=4624 or EventID=4625)]]"

        handle = win32evtlog.EvtQuery(
            "Security",
            win32evtlog.EvtQueryChannelPath |
            win32evtlog.EvtQueryReverseDirection,
            query
        )

        events = win32evtlog.EvtNext(handle, 100)

        for event in events:
            try:
                xml = win32evtlog.EvtRender(
                    event,
                    win32evtlog.EvtRenderEventXml
                )

                try:
                    root = ET.fromstring(
                        xml,
                        forbid_dtd=True,
                        forbid_entities=True,
                        forbid_external=True
                    )

                    event_id = int(
                        root.find("e:System/e:EventID", NS).text
                    )

                    record_id = int(
                        root.find("e:System/e:EventRecordID", NS).text
                    )

                    timestamp = root.find(
                        "e:System/e:TimeCreated", NS
                    ).attrib["SystemTime"]

                    data = {}

                    for item in root.findall(
                        "e:EventData/e:Data", NS
                    ):
                        data[item.attrib.get("Name")] = item.text

                except DefusedXmlException:
                    skipped += 1
                    print(
                        "Предупреждение: потенциально "
                        "опасное XML-событие отклонено."
                    )
                    continue

                except (
                    ET.ParseError,
                    AttributeError,
                    KeyError,
                    ValueError,
                    TypeError
                ):
                    skipped += 1
                    print(
                        "Предупреждение: некорректное "
                        "XML-событие пропущено."
                    )
                    continue

                username = data.get("TargetUserName") or ""
                source_ip = data.get("IpAddress") or ""
                status = (
                    data.get("SubStatus")
                    or data.get("Status")
                    or ""
                )

                cursor.execute("""
                    SELECT id FROM events
                    WHERE record_id = ? AND source_id = ?
                """, (record_id, source_id))

                if cursor.fetchone() is not None:
                    continue

                cursor.execute("""
                    INSERT INTO events (
                        event_id, timestamp, source_ip,
                        username, status, record_id,
                        source_id
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                """, (
                    event_id, timestamp, source_ip,
                    username, status, record_id,
                    source_id
                ))

                count += 1

                print(
                    event_id,
                    timestamp,
                    username,
                    source_ip
                )

            finally:
                event.Close()

        conn.commit()

        print("\nСбор событий завершен.")
        print("Добавлено новых событий:", count)
        print("Пропущено некорректных событий:", skipped)

    finally:
        try:
            if handle is not None:
                handle.Close()
        finally:
            conn.close()


if __name__ == "__main__":
    collect_events()
