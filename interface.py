
import tkinter as tk
from tkinter import ttk, messagebox
import sqlite3

from datetime import datetime, timezone
from database import DB_PATH, init_db
from rules import init_rules
from collector import collect_events
from detector import detect_attacks
from monitor import Monitor
from settings_gui import SettingsPanel
from login_gui import show_login
from auth import write_audit
from audit import get_audit_log
from reports_gui import ReportsPanel

import responder


# Цветовая палитра

BG = "#EAF6FF"
WHITE = "#FFFFFF"
LIGHT_BLUE = "#D4EBFC"
BLUE = "#398DCB"
DARK_BLUE = "#205C91"
TEXT = "#173E63"
HOVER = "#75B9E7"


class SecurityMonitor:

    def __init__(self, root):

        self.root = root
        self.monitor = Monitor(interval=1)
        self.closing = False
        self.monitor_error = False
        self.stop_requested = False

        responder.REAL_PROTECTION = False

        init_db()
        init_rules()

        root.title("Security Monitor")
        root.geometry("1100x780")
        root.minsize(800, 700)
        root.configure(bg=BG)

        self.configure_styles()

        header = tk.Frame(root, bg=BLUE)
        header.pack(fill="x")

        tk.Label(
            header,
            text="SECURITY MONITOR",
            font=("Segoe UI", 23, "bold"),
            bg=BLUE,
            fg=WHITE
        ).pack(pady=(12, 0))

        tk.Label(
            header,
            text="Подсистема обнаружения атак подбора паролей",
            font=("Segoe UI", 11),
            bg=BLUE,
            fg=WHITE
        ).pack(pady=(3, 12))

        self.tabs = ttk.Notebook(root)

        self.tabs.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=10
        )

        self.dashboard = ttk.Frame(self.tabs)
        self.events = ttk.Frame(self.tabs)
        self.incidents = ttk.Frame(self.tabs)
        self.blocks = ttk.Frame(self.tabs)
        self.settings = ttk.Frame(self.tabs)
        self.reports = ttk.Frame(self.tabs)

        for frame, name in [
            (self.dashboard, "Главная"),
            (self.events, "События"),
            (self.incidents, "Инциденты"),
            (self.blocks, "Блокировки"),
            (self.settings, "Настройки"),
            (self.reports, "Отчёты")
        ]:

            self.tabs.add(frame, text=name)

        self.create_dashboard()

        self.events_tree = self.create_table(
            self.events,
            ["ID", "Код", "Время", "IP",
             "Пользователь"]
        )

        self.incidents_tree = self.create_table(
            self.incidents,
            ["ID", "Правило", "Время", "IP",
             "Опасность", "Статус", "Тип"]
        )

        self.blocks_tree = self.create_table(
            self.blocks,
            ["ID", "IP", "Начало", "Окончание",
             "Причина", "Статус", "Тип"]
        )

        self.settings_panel = SettingsPanel(
            self.settings,
            self
        )

        self.reports_panel = ReportsPanel(self.reports, self)

        self.audit = ttk.Frame(self.tabs)

        self.tabs.add(
            self.audit,
            text="Журнал аудита"
        )

        self.audit_tree = self.create_table(
            self.audit,
            [
                "ID",
                "Время",
                "Пользователь",
                "Действие",
                "Описание"
            ]
        )

        self.audit_tree.column(
            "ID",
            width=50
        )

        self.audit_tree.column(
            "Время",
            width=160
        )

        self.audit_tree.column(
            "Пользователь",
            width=120
        )

        self.audit_tree.column(
            "Действие",
            width=220
        )

        self.audit_tree.column(
            "Описание",
            width=300
        )
        
        self.refresh()

        root.protocol(
            "WM_DELETE_WINDOW",
            self.close_application
        )

        root.after(
            200,
            self.check_messages
        )

    def configure_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            ".",
            background=BG,
            foreground=TEXT,
            font=("Segoe UI", 10)
        )

        style.configure(
            "TFrame",
            background=BG
        )

        style.configure(
            "TLabel",
            background=BG,
            foreground=TEXT
        )

        style.configure(
            "TNotebook",
            background=BG,
            borderwidth=0
        )

        style.configure(
            "TNotebook.Tab",
            background=LIGHT_BLUE,
            foreground=DARK_BLUE,
            padding=(16, 9),
            font=("Segoe UI", 10)
        )

        style.map(
            "TNotebook.Tab",
            background=[
                ("selected", BLUE),
                ("active", HOVER)
            ],
            foreground=[
                ("selected", WHITE)
            ]
        )

        style.configure(
            "TButton",
            background=BLUE,
            foreground=WHITE,
            padding=(16, 9),
            borderwidth=0,
            font=("Segoe UI", 10, "bold")
        )

        style.map(
            "TButton",
            background=[
                ("disabled", LIGHT_BLUE),
                ("pressed", DARK_BLUE),
                ("active", HOVER)
            ],
            foreground=[
                ("disabled", "#819CB2"),
                ("active", TEXT)
            ]
        )

        style.configure(
            "TRadiobutton",
            background=BG,
            foreground=TEXT
        )

        style.configure(
            "Treeview",
            background=WHITE,
            fieldbackground=WHITE,
            foreground=TEXT,
            rowheight=30,
            borderwidth=0,
            font=("Segoe UI", 10)
        )

        style.configure(
            "Treeview.Heading",
            background=LIGHT_BLUE,
            foreground=DARK_BLUE,
            font=("Segoe UI", 10, "bold"),
            padding=8
        )

        style.map(
            "Treeview",
            background=[
                ("selected", HOVER)
            ],
            foreground=[
                ("selected", TEXT)
            ]
        )

        style.configure(
            "Vertical.TScrollbar",
            background=HOVER,
            troughcolor=BG,
            arrowcolor=DARK_BLUE
        )

        style.configure(
            "Horizontal.TScrollbar",
            background=HOVER,
            troughcolor=BG,
            arrowcolor=DARK_BLUE
        )

    def create_dashboard(self):

        panel = tk.Frame(
            self.dashboard,
            bg=BG
        )

        panel.pack(
            fill="x",
            padx=8,
            pady=10
        )

        self.counters = {}

        items = [
            ("events", "Всего событий", "#205C91"),
            ("incidents", "Инциденты", "#2879B4"),
            ("blocks", "Записи блокировок", "#398DCB"),
            ("rules", "Правила", "#559FD7")
        ]

        for i, (key, name, color) in enumerate(items):

            card = tk.Frame(
                panel,
                bg=WHITE,
                highlightbackground=LIGHT_BLUE,
                highlightthickness=1
            )

            card.grid(
                row=0,
                column=i,
                sticky="nsew",
                padx=5
            )

            panel.columnconfigure(
                i,
                weight=1
            )

            tk.Label(
                card,
                text=name,
                bg=WHITE,
                fg=TEXT,
                font=("Segoe UI", 10)
            ).pack(pady=(10, 4))

            label = tk.Label(
                card,
                text="0",
                bg=WHITE,
                fg=color,
                font=("Segoe UI", 28, "bold")
            )

            label.pack(pady=(0, 10))

            self.counters[key] = label

        self.active_count = tk.StringVar(
            value="Действующие блокировки: 0"
        )

        ttk.Label(
            self.dashboard,
            textvariable=self.active_count
        ).pack(pady=3)

        ttk.Label(
            self.dashboard,
            text="Статистика обнаруженных атак",
            font=("Segoe UI", 15, "bold")
        ).pack(pady=(5, 8))

        self.chart = tk.Canvas(
            self.dashboard,
            height=150,
            bg=WHITE,
            highlightthickness=0
        )

        self.chart.pack(
            fill="both",
            expand=True,
            padx=15
        )

        buttons = ttk.Frame(self.dashboard)
        buttons.pack(pady=8)

        self.analysis_button = ttk.Button(
            buttons,
            text="Запустить анализ",
            command=self.run_analysis
        )

        self.analysis_button.pack(
            side="left",
            padx=8
        )

        ttk.Button(
            buttons,
            text="Обновить данные",
            command=self.manual_refresh
        ).pack(side="left", padx=8)

        self.status = tk.StringVar(
            value="Режим моделирования блокировок"
        )

        ttk.Label(
            self.dashboard,
            textvariable=self.status,
            font=("Segoe UI", 9)
        ).pack(pady=3)

        # Выбор режима защиты

        controls = ttk.Frame(self.dashboard)
        controls.pack(pady=4)

        self.mode = tk.StringVar(
            value="simulation"
        )

        ttk.Label(
            controls,
            text="Режим работы:",
            font=("Segoe UI", 10, "bold")
        ).pack(side="left", padx=8)

        simulation_button = ttk.Radiobutton(
            controls,
            text="Моделирование",
            variable=self.mode,
            value="simulation",
            command=self.change_mode
        )

        simulation_button.pack(
            side="left",
            padx=8
        )

        real_button = ttk.Radiobutton(
            controls,
            text="Лабораторная защита",
            variable=self.mode,
            value="real",
            command=self.change_mode
        )

        real_button.pack(
            side="left",
            padx=8
        )

        self.mode_buttons = [
            simulation_button,
            real_button
        ]

        # Управление мониторингом

        self.monitor_status = tk.StringVar(
            value="Мониторинг остановлен"
        )

        ttk.Label(
            self.dashboard,
            textvariable=self.monitor_status,
            font=("Segoe UI", 11, "bold")
        ).pack(pady=(8, 4))

        monitor_buttons = ttk.Frame(
            self.dashboard
        )

        monitor_buttons.pack(pady=5)

        self.start_button = ttk.Button(
            monitor_buttons,
            text="Запустить мониторинг",
            command=self.start_monitor
        )

        self.start_button.pack(
            side="left",
            padx=8
        )

        self.stop_button = ttk.Button(
            monitor_buttons,
            text="Остановить мониторинг",
            command=self.stop_monitor,
            state="disabled"
        )

        self.stop_button.pack(
            side="left",
            padx=8
        )

        self.last_update = tk.StringVar(
            value="Последнее обновление: —"
        )

        ttk.Label(
            self.dashboard,
            textvariable=self.last_update
        ).pack(pady=3)

        ttk.Label(
            self.dashboard,
            text="Интервал мониторинга: 5 секунд"
        ).pack(pady=(2, 8))

        self.statistics = {}

        self.chart.bind(
            "<Configure>",
            lambda event: self.draw_chart(
                self.statistics
            )
        )

    def create_table(self, parent, columns):

        container = ttk.Frame(parent)

        container.pack(
            fill="both",
            expand=True,
            padx=10,
            pady=10
        )

        tree = ttk.Treeview(
            container,
            columns=columns,
            show="headings"
        )

        vertical = ttk.Scrollbar(
            container,
            orient="vertical",
            command=tree.yview
        )

        horizontal = ttk.Scrollbar(
            container,
            orient="horizontal",
            command=tree.xview
        )

        tree.configure(
            yscrollcommand=vertical.set,
            xscrollcommand=horizontal.set
        )

        for column in columns:

            tree.heading(
                column,
                text=column
            )

            width = 130

            if column == "ID":
                width = 55

            elif column in ("Код", "Правило"):
                width = 80

            elif column in (
                "Время", "Начало", "Окончание"
            ):
                width = 165

            elif column == "Название":
                width = 250

            elif column == "IP":
                width = 140

            tree.column(
                column,
                width=width,
                minwidth=50,
                anchor="center"
            )

        tree.tag_configure(
            "even",
            background=WHITE
        )

        tree.tag_configure(
            "odd",
            background="#F0F8FF"
        )

        tree.grid(
            row=0,
            column=0,
            sticky="nsew"
        )

        vertical.grid(
            row=0,
            column=1,
            sticky="ns"
        )

        horizontal.grid(
            row=1,
            column=0,
            sticky="ew"
        )

        container.rowconfigure(
            0,
            weight=1
        )

        container.columnconfigure(
            0,
            weight=1
        )

        return tree

    def format_date(self, value):

        if value is None:
            return "Бессрочно"

        try:

            dt = datetime.fromisoformat(
                value.replace("Z", "+00:00")
            )

            if dt.tzinfo is None:

                dt = dt.replace(
                    tzinfo=timezone.utc
                )

            return dt.astimezone().strftime(
                "%d.%m.%Y %H:%M:%S"
            )

        except (ValueError, TypeError):

            return value

    def fill_table(self, tree, rows):

        tree.delete(
            *tree.get_children()
        )

        for i, row in enumerate(rows):

            row = list(row)

            for index, column in enumerate(
                tree["columns"]
            ):

                if column in (
                    "Время",
                    "Начало",
                    "Окончание"
                ):

                    row[index] = self.format_date(
                        row[index]
                    )

                elif column == "Статус":

                    statuses = {
                        "new": "Новый",
                        "processed": "Обработан"
                    }

                    row[index] = statuses.get(
                        row[index],
                        row[index]
                    )

            tag = (
                "even"
                if i % 2 == 0
                else "odd"
            )

            tree.insert(
                "",
                "end",
                values=row,
                tags=(tag,)
            )

    def refresh(self):

        conn = sqlite3.connect(
            DB_PATH
        )

        try:

            count_queries = {
                "events": "SELECT COUNT(*) FROM events",
                "incidents": "SELECT COUNT(*) FROM incidents",
                "blocks": "SELECT COUNT(*) FROM blocks",
                "rules": "SELECT COUNT(*) FROM rules"
            }

            for table, label in self.counters.items():

                count = conn.execute(
                    count_queries[table]
                ).fetchone()[0]

                label.config(
                    text=str(count)
                )

            active_real = conn.execute("""
                SELECT COUNT(*) FROM blocks
                WHERE active = 1
                  AND is_real = 1
            """).fetchone()[0]

            active_simulated = conn.execute("""
                SELECT COUNT(*) FROM blocks
                WHERE active = 1
                  AND is_real = 0
            """).fetchone()[0]

            self.active_count.set(
                f"Действующие блокировки: "
                f"реальные — {active_real}, "
                f"моделируемые — {active_simulated}"
            )

            self.fill_table(
                self.events_tree,
                conn.execute("""
                    SELECT id, event_id, timestamp,
                           source_ip, username
                    FROM events
                    ORDER BY id DESC
                """).fetchall()
            )

            self.fill_table(
                self.incidents_tree,
                conn.execute("""
                    SELECT id,
                           rule_code,
                           timestamp,
                           source_ip,
                           severity,
                           status,
                           CASE
                               WHEN is_simulated = 1
                               THEN 'Тестовый'
                               ELSE 'Реальный'
                           END
                    FROM incidents
                    ORDER BY id DESC
                """).fetchall()
            )

            self.fill_table(
                self.blocks_tree,
                conn.execute("""
                    SELECT id,
                           ip_address,
                           blocked_at,
                           expires_at,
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
                """).fetchall()
            )

            self.settings_panel.refresh()

            self.statistics = dict(
                conn.execute("""
                    SELECT rule_code, COUNT(*)
                    FROM incidents
                    GROUP BY rule_code
                """).fetchall()
            )

        finally:

            conn.close()

        self.draw_chart(
            self.statistics
        )
        self.fill_table(
            self.audit_tree,
            get_audit_log()
        )

    def draw_chart(self, statistics):

        self.chart.delete("all")

        width = self.chart.winfo_width()
        height = self.chart.winfo_height()

        if width < 100 or height < 80:
            return

        maximum = max(
            [1] + list(statistics.values())
        )

        colors = [
            "#A9D6F5",
            "#75B9E7",
            "#559FD7",
            "#398DCB",
            "#205C91"
        ]

        bottom = height - 35
        chart_height = height - 65

        step = (width - 60) / 5

        bar_width = min(
            75,
            step * 0.5
        )

        self.chart.create_line(
            20,
            bottom,
            width - 20,
            bottom,
            fill=LIGHT_BLUE
        )

        for i in range(5):

            code = f"P{i + 1}"

            count = statistics.get(
                code,
                0
            )

            center = (
                30 + step * (i + 0.5)
            )

            bar_height = (
                count / maximum * chart_height
            )

            self.chart.create_rectangle(
                center - bar_width / 2,
                bottom - bar_height,
                center + bar_width / 2,
                bottom,
                fill=colors[i],
                outline=""
            )

            self.chart.create_text(
                center,
                bottom - bar_height - 12,
                text=str(count),
                fill=DARK_BLUE,
                font=("Segoe UI", 12, "bold")
            )

            self.chart.create_text(
                center,
                bottom + 17,
                text=code,
                fill=TEXT,
                font=("Segoe UI", 11)
            )

    def log_action(self, action, details):
        try:
            write_audit(action, details, self.current_user["id"])
            self.fill_table(self.audit_tree, get_audit_log())
        except Exception as error:
            messagebox.showwarning("Ошибка аудита", str(error), parent=self.root)

    def change_mode(self):
        previous_mode = responder.REAL_PROTECTION

        if self.monitor.is_running():

            self.mode.set(
                "real"
                if responder.REAL_PROTECTION
                else "simulation"
            )

            return

        if self.mode.get() == "real":

            confirmed = messagebox.askyesno(
                "Лабораторная защита",
                "Разрешить фактическую блокировку "
                "только тестового IP 192.0.2.10?",
                parent=self.root
            )

            if not confirmed:

                self.mode.set(
                    "simulation"
                )

        responder.REAL_PROTECTION = (
            self.mode.get() == "real"
        )

        if responder.REAL_PROTECTION:

            self.status.set(
                "Лабораторная защита: "
                "только 192.0.2.10"
            )

        else:

            self.status.set(
                "Режим моделирования блокировок"
            )

        if previous_mode != responder.REAL_PROTECTION:
            self.log_action("MODE_CHANGED", self.status.get())

    def manual_refresh(self):

        try:

            self.refresh()

            current_time = datetime.now().strftime(
                "%H:%M:%S"
            )

            self.last_update.set(
                "Последнее обновление: "
                + current_time
            )

        except Exception as error:

            messagebox.showerror(
                "Ошибка обновления",
                str(error)
            )

    def start_monitor(self):

        if self.monitor.start():

            self.monitor_error = False

            self.monitor_status.set(
                "Мониторинг активен"
            )

            self.start_button.configure(
                state="disabled"
            )

            self.stop_button.configure(
                state="normal"
            )

            self.analysis_button.configure(
                state="disabled"
            )

            for button in self.mode_buttons:

                button.configure(
                    state="disabled"
                )

            self.log_action("MONITOR_STARTED", "Запущен автоматический мониторинг")

    def stop_monitor(self):

        self.stop_requested = True
        self.monitor.stop()

        self.monitor_status.set(
            "Остановка мониторинга..."
        )

        self.stop_button.configure(
            state="disabled"
        )

    def check_messages(self):

        if self.closing:
            return

        try:

            while not self.monitor.messages.empty():

                kind, value = (
                    self.monitor.messages.get_nowait()
                )

                if kind == "updated":

                    self.refresh()

                    self.last_update.set(
                        "Последнее обновление: "
                        + value
                    )

                elif kind == "error":

                    self.monitor_error = True

                    self.monitor_status.set(
                        "Ошибка мониторинга"
                    )

                    messagebox.showerror(
                        "Ошибка мониторинга",
                        value
                    )

                elif (
                    kind == "status"
                    and not self.monitor_error
                ):

                    self.monitor_status.set(
                        value
                    )

            if not self.monitor.is_running():

                if self.stop_requested:
                    self.stop_requested = False
                    self.log_action("MONITOR_STOPPED", "Мониторинг остановлен по запросу администратора")

                self.start_button.configure(
                    state="normal"
                )

                self.stop_button.configure(
                    state="disabled"
                )

                self.analysis_button.configure(
                    state="normal"
                )

                for button in self.mode_buttons:

                    button.configure(
                        state="normal"
                    )

        except Exception as error:

            self.monitor_status.set(
                "Ошибка обновления интерфейса"
            )

            print(error)

        finally:

            if not self.closing:

                self.root.after(
                    200,
                    self.check_messages
                )

    def run_analysis(self):

        if self.monitor.is_running():

            messagebox.showinfo(
                "Мониторинг",
                "Автоматический мониторинг уже работает."
            )

            return

        try:

            self.monitor_status.set(
                "Выполняется анализ..."
            )

            self.root.update_idletasks()

            self.log_action("ANALYSIS_STARTED", "Запущен ручной анализ")
            collect_events()
            detect_attacks()
            responder.process_incidents()

            self.refresh()

            current_time = datetime.now().strftime(
                "%H:%M:%S"
            )

            self.last_update.set(
                "Последнее обновление: "
                + current_time
            )

            self.monitor_status.set(
                "Ручной цикл завершён"
            )

        except Exception as error:

            self.monitor_status.set(
                "Ошибка анализа"
            )

            messagebox.showerror(
                "Ошибка",
                str(error)
            )

    def close_application(self):

        self.closing = True
        self.stop_requested = self.stop_requested or self.monitor.is_running()

        self.monitor.stop()

        self.wait_for_stop()

    def wait_for_stop(self):

        if self.monitor.is_running():

            self.root.after(
                200,
                self.wait_for_stop
            )

        else:

            try:

                if self.stop_requested:
                    self.stop_requested = False
                    write_audit("MONITOR_STOPPED", "Мониторинг остановлен при закрытии программы", self.current_user["id"])
                write_audit(
                    "APPLICATION_CLOSED",
                    "Завершение работы подсистемы",
                    self.current_user["id"]
                )

            finally:

                self.root.destroy()


if __name__ == "__main__":

    root = tk.Tk()

    user = show_login(root)

    if user is not None:

        app = SecurityMonitor(root)

        app.current_user = user

        root.title(
            "Security Monitor — " + user["username"]
        )

        write_audit(
            "APPLICATION_STARTED",
            "Запуск подсистемы",
            user["id"]
        )

        app.refresh()

        root.deiconify()

        root.mainloop()

    else:

        root.destroy()
