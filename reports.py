
import csv
import sqlite3
import os

from pathlib import Path
from contextlib import closing
from datetime import datetime

from html import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4, landscape
from reportlab.lib.styles import ParagraphStyle
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont

from reportlab.platypus import (
    SimpleDocTemplate,
    Paragraph,
    Spacer,
    LongTable,
    TableStyle
)

from database import DB_PATH, init_db


REPORT_NAMES = {
    "events": "События аутентификации",
    "incidents": "Обнаруженные инциденты",
    "blocks": "История блокировок",
    "audit": "Журнал аудита",
    "summary": "Сводная статистика"
}


REPORTS = {

    "events": (
        ["ID", "Код", "Время UTC", "IP",
         "Пользователь", "Статус", "Тип"],
        """
        SELECT id, event_id, timestamp,
               source_ip, username, status,
               CASE
                   WHEN source_id IS NULL
                    AND record_id IS NULL
                   THEN 'Тестовое'
                   ELSE 'Реальное'
               END
        FROM events
        ORDER BY id DESC
        """
    ),

    "incidents": (
        ["ID", "Правило", "Время UTC",
         "IP", "Пользователь",
         "Опасность", "Статус", "Тип"],
        """
        SELECT id, rule_code, timestamp,
               source_ip, username,
               severity,
               CASE
                   WHEN status = 'new'
                   THEN 'Новый'
                   WHEN status = 'processed'
                   THEN 'Обработан'
                   ELSE status
               END,
               CASE
                   WHEN is_simulated = 1
                   THEN 'Тестовый'
                   ELSE 'Реальный'
               END
        FROM incidents
        ORDER BY id DESC
        """
    ),

    "blocks": (
        ["ID", "IP", "Начало UTC",
         "Окончание UTC", "Причина",
         "Статус", "Тип"],
        """
        SELECT id, ip_address,
               blocked_at, expires_at,
               reason,
               CASE
                   WHEN active = 1
                   THEN 'Действует'
                   ELSE 'Завершена'
               END,
               CASE
                   WHEN is_real = 1
                   THEN 'Фактическая'
                   ELSE 'Модель'
               END
        FROM blocks
        ORDER BY id DESC
        """
    ),

    "audit": (
        ["ID", "Время UTC",
         "Пользователь", "Действие",
         "Описание"],
        """
        SELECT audit_log.id,
               audit_log.timestamp,
               COALESCE(
                   users.username,
                   'Не определен'
               ),
               audit_log.action,
               audit_log.details
        FROM audit_log
        LEFT JOIN users
            ON audit_log.user_id = users.id
        ORDER BY audit_log.id DESC
        """
    )
}


def get_report_data(report_type):

    if report_type not in REPORT_NAMES:

        raise ValueError(
            "Неизвестный тип отчета"
        )

    with closing(sqlite3.connect(DB_PATH)) as conn:

        if report_type == "summary":

            conn.execute("BEGIN")

            rows = []

            queries = [
                (
                    "Всего событий",
                    "SELECT COUNT(*) FROM events"
                ),
                (
                    "Успешные входы (4624)",
                    "SELECT COUNT(*) FROM events "
                    "WHERE event_id = 4624"
                ),
                (
                    "Неудачные входы (4625)",
                    "SELECT COUNT(*) FROM events "
                    "WHERE event_id = 4625"
                ),
                (
                    "Всего инцидентов",
                    "SELECT COUNT(*) FROM incidents"
                ),
                (
                    "Тестовые инциденты",
                    "SELECT COUNT(*) FROM incidents "
                    "WHERE is_simulated = 1"
                ),
                (
                    "Реальные инциденты",
                    "SELECT COUNT(*) FROM incidents "
                    "WHERE is_simulated = 0"
                ),
                (
                    "Всего блокировок",
                    "SELECT COUNT(*) FROM blocks"
                ),
                (
                    "Активные реальные блокировки",
                    "SELECT COUNT(*) FROM blocks "
                    "WHERE active = 1 AND is_real = 1"
                ),
                (
                    "Активные моделируемые блокировки",
                    "SELECT COUNT(*) FROM blocks "
                    "WHERE active = 1 AND is_real = 0"
                ),
                (
                    "Адреса белого списка",
                    "SELECT COUNT(*) FROM whitelist"
                ),
                (
                    "Записи журнала аудита",
                    "SELECT COUNT(*) FROM audit_log"
                )
            ]

            for name, query in queries:

                count = conn.execute(
                    query
                ).fetchone()[0]

                rows.append((name, count))

            for code in (
                "P1", "P2", "P3", "P4", "P5"
            ):

                count = conn.execute("""
                    SELECT COUNT(*)
                    FROM incidents
                    WHERE rule_code = ?
                """, (code,)).fetchone()[0]

                rows.append((
                    f"Инциденты по правилу {code}",
                    count
                ))

            return ["Показатель", "Количество"], rows

        headers, query = REPORTS[report_type]

        rows = conn.execute(
            query
        ).fetchall()

        return headers, rows


def safe_csv_value(value):

    if value is None:
        return ""

    if isinstance(value, str):

        if (
            value.lstrip().startswith(
                ("=", "+", "-", "@")
            )
            or value.startswith(
                ("\t", "\r", "\n")
            )
        ):

            return "'" + value

    return value


def export_csv(report_type, filename, username):

    headers, rows = get_report_data(
        report_type
    )

    with open(
        filename,
        "w",
        newline="",
        encoding="utf-8-sig"
    ) as file:

        writer = csv.writer(
            file,
            delimiter=";"
        )

        writer.writerow([
            "Security Monitor"
        ])

        writer.writerow([
            "Отчет",
            REPORT_NAMES[report_type]
        ])

        writer.writerow([
            "Дата формирования",
            datetime.now().astimezone().isoformat()
        ])

        writer.writerow([
            "Администратор",
            safe_csv_value(username)
        ])

        writer.writerow([
            "Количество записей",
            len(rows)
        ])

        writer.writerow([])

        writer.writerow(headers)

        for row in rows:

            writer.writerow([
                safe_csv_value(value)
                for value in row
            ])

    return len(rows)


def register_fonts():

    fonts_dir = (
        Path(os.environ.get(
            "WINDIR", r"C:\Windows"
        )) / "Fonts"
    )

    regular = fonts_dir / "arial.ttf"
    bold = fonts_dir / "arialbd.ttf"

    if not regular.exists() or not bold.exists():

        raise FileNotFoundError(
            "Не найдены шрифты Arial"
        )

    pdfmetrics.registerFont(
        TTFont("ReportArial", str(regular))
    )

    pdfmetrics.registerFont(
        TTFont("ReportArialBold", str(bold))
    )


def pdf_text(value):

    if value is None:
        return "—"

    text = str(value)

    text = "".join(
        char for char in text
        if ord(char) >= 32
        or char in "\n\t\r"
    )

    return escape(text)


def export_pdf(report_type, filename, username):

    register_fonts()

    headers, rows = get_report_data(
        report_type
    )

    page_size = landscape(A4)

    document = SimpleDocTemplate(
        str(filename),
        pagesize=page_size,
        rightMargin=30,
        leftMargin=30,
        topMargin=30,
        bottomMargin=35,
        title=REPORT_NAMES[report_type],
        author="Security Monitor"
    )

    title_style = ParagraphStyle(
        "ReportTitle",
        fontName="ReportArialBold",
        fontSize=20,
        leading=25,
        textColor=colors.HexColor("#205C91")
    )

    normal_style = ParagraphStyle(
        "ReportNormal",
        fontName="ReportArial",
        fontSize=10,
        leading=15
    )

    cell_style = ParagraphStyle(
        "ReportCell",
        fontName="ReportArial",
        fontSize=8,
        leading=11,
        splitLongWords=True
    )

    header_style = ParagraphStyle(
        "ReportHeader",
        fontName="ReportArialBold",
        fontSize=9,
        leading=12,
        textColor=colors.white
    )

    story = []

    story.append(
        Paragraph(
            "SECURITY MONITOR",
            title_style
        )
    )

    story.append(
        Paragraph(
            pdf_text(REPORT_NAMES[report_type]),
            title_style
        )
    )

    story.append(Spacer(1, 15))

    story.append(
        Paragraph(
            "Дата формирования: "
            + datetime.now().astimezone().isoformat(
                timespec="seconds"
            ),
            normal_style
        )
    )

    story.append(
        Paragraph(
            "Администратор: "
            + pdf_text(username),
            normal_style
        )
    )

    story.append(
        Paragraph(
            f"Количество записей: {len(rows)}",
            normal_style
        )
    )

    story.append(
        Paragraph(
            "Отчет лабораторного прототипа. "
            "Статистика может включать "
            "тестовые и реальные данные.",
            normal_style
        )
    )

    story.append(Spacer(1, 15))

    table_data = [[
        Paragraph(
            pdf_text(header),
            header_style
        )
        for header in headers
    ]]

    for row in rows:

        table_data.append([
            Paragraph(
                pdf_text(value),
                cell_style
            )
            for value in row
        ])

    available_width = document.width

    if report_type == "summary":

        weights = [0.75, 0.25]

    elif report_type == "audit":

        weights = [
            0.06, 0.19, 0.14,
            0.20, 0.41
        ]

    else:

        weights = [
            1 / len(headers)
        ] * len(headers)

    table = LongTable(
        table_data,
        colWidths=[
            available_width * weight
            for weight in weights
        ],
        repeatRows=1,
        splitByRow=1,
        splitInRow=1
    )

    table.setStyle(TableStyle([

        (
            "BACKGROUND",
            (0, 0), (-1, 0),
            colors.HexColor("#398DCB")
        ),

        (
            "ROWBACKGROUNDS",
            (0, 1), (-1, -1),
            [
                colors.white,
                colors.HexColor("#EAF6FF")
            ]
        ),

        (
            "GRID",
            (0, 0), (-1, -1),
            0.4,
            colors.HexColor("#B5D5ED")
        ),

        (
            "VALIGN",
            (0, 0), (-1, -1),
            "TOP"
        ),

        (
            "TOPPADDING",
            (0, 0), (-1, -1),
            6
        ),

        (
            "BOTTOMPADDING",
            (0, 0), (-1, -1),
            6
        )

    ]))

    story.append(table)

    def footer(canvas, doc):

        canvas.saveState()

        canvas.setFont(
            "ReportArial", 8
        )

        canvas.setFillColor(
            colors.HexColor("#205C91")
        )

        canvas.drawString(
            30, 18,
            "Security Monitor"
        )

        canvas.drawRightString(
            page_size[0] - 30,
            18,
            f"Страница {doc.page}"
        )

        canvas.restoreState()

    document.build(
        story,
        onFirstPage=footer,
        onLaterPages=footer
    )

    return len(rows)


if __name__ == "__main__":

    init_db()

    output_dir = (
        Path(__file__).resolve().parent
        / "test_reports"
    )

    output_dir.mkdir(exist_ok=True)

    for report_type in REPORT_NAMES:

        csv_path = (
            output_dir
            / f"{report_type}.csv"
        )

        pdf_path = (
            output_dir
            / f"{report_type}.pdf"
        )

        csv_count = export_csv(
            report_type,
            csv_path,
            "Тестовый запуск"
        )

        pdf_count = export_pdf(
            report_type,
            pdf_path,
            "Тестовый запуск"
        )

        print(
            f"{REPORT_NAMES[report_type]}: "
            f"CSV — {csv_count} записей, "
            f"PDF — {pdf_count} записей"
        )

    print("\nВсе отчеты сформированы!")
    print("Папка:", output_dir)
