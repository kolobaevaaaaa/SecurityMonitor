
import tkinter as tk

from tkinter import ttk, messagebox, simpledialog

from whitelist import (
    get_whitelist,
    add_ip,
    remove_ip,
    normalize_ip
)

from rule_manager import get_rules, update_rule
from auth import write_audit


class SettingsPanel:

    def __init__(self, parent, app):

        self.parent = parent
        self.app = app

        self.create_widgets()
        self.refresh()

    def create_widgets(self):

        ttk.Label(
            self.parent,
            text="Правила обнаружения атак",
            font=("Segoe UI", 15, "bold")
        ).pack(pady=(12, 8))

        self.rules_tree = ttk.Treeview(
            self.parent,
            columns=(
                "code", "name", "threshold",
                "window", "severity", "enabled"
            ),
            show="headings",
            height=5
        )

        columns = [
            ("code", "Код", 55),
            ("name", "Название", 240),
            ("threshold", "Порог", 70),
            ("window", "Окно, сек.", 100),
            ("severity", "Опасность", 110),
            ("enabled", "Состояние", 110)
        ]

        for key, title, width in columns:

            self.rules_tree.heading(
                key, text=title
            )

            self.rules_tree.column(
                key,
                width=width,
                anchor="center"
            )

        self.rules_tree.pack(
            fill="x",
            padx=12,
            pady=5
        )

        ttk.Button(
            self.parent,
            text="Редактировать правило",
            command=self.edit_rule
        ).pack(pady=8)

        ttk.Separator(
            self.parent,
            orient="horizontal"
        ).pack(
            fill="x",
            padx=12,
            pady=10
        )

        ttk.Label(
            self.parent,
            text="Белый список IP-адресов",
            font=("Segoe UI", 15, "bold")
        ).pack(pady=5)

        self.whitelist_tree = ttk.Treeview(
            self.parent,
            columns=("id", "ip", "comment"),
            show="headings",
            height=5
        )

        for key, title, width in [
            ("id", "ID", 55),
            ("ip", "IP-адрес", 200),
            ("comment", "Комментарий", 400)
        ]:

            self.whitelist_tree.heading(
                key, text=title
            )

            self.whitelist_tree.column(
                key,
                width=width,
                anchor="center"
            )

        self.whitelist_tree.pack(
            fill="both",
            expand=True,
            padx=12,
            pady=5
        )

        buttons = ttk.Frame(self.parent)
        buttons.pack(pady=10)

        ttk.Button(
            buttons,
            text="Добавить IP",
            command=self.add_address
        ).pack(side="left", padx=5)

        ttk.Button(
            buttons,
            text="Удалить IP",
            command=self.delete_address
        ).pack(side="left", padx=5)

        ttk.Button(
            buttons,
            text="Обновить",
            command=self.refresh
        ).pack(side="left", padx=5)

        for tree in (
            self.rules_tree,
            self.whitelist_tree
        ):

            tree.tag_configure(
                "even",
                background="#FFFFFF"
            )

            tree.tag_configure(
                "odd",
                background="#F0F8FF"
            )

    def refresh(self):

        self.rules_tree.delete(
            *self.rules_tree.get_children()
        )

        for i, rule in enumerate(get_rules()):

            row = list(rule)

            row[5] = (
                "Включено"
                if row[5] == 1
                else "Отключено"
            )

            self.rules_tree.insert(
                "",
                "end",
                values=row,
                tags=(
                    "even" if i % 2 == 0 else "odd",
                )
            )

        self.whitelist_tree.delete(
            *self.whitelist_tree.get_children()
        )

        for i, row in enumerate(get_whitelist()):

            self.whitelist_tree.insert(
                "",
                "end",
                values=row,
                tags=(
                    "even" if i % 2 == 0 else "odd",
                )
            )

    def can_edit(self):

        if self.app.monitor.is_running():

            messagebox.showwarning(
                "Настройки",
                "Сначала остановите мониторинг."
            )

            return False

        return True

    def log_action(self, action, details):

        try:

            write_audit(
                action,
                details,
                self.app.current_user["id"]
            )

        except Exception as error:

            messagebox.showwarning(
                "Ошибка аудита",
                "Настройки сохранены, но запись "
                "в журнал аудита не выполнена:\n"
                + str(error),
                parent=self.app.root
            )

        self.app.refresh()

    def add_address(self):

        if not self.can_edit():
            return

        value = simpledialog.askstring(
            "Добавление IP",
            "Введите IP-адрес:",
            parent=self.app.root
        )

        if value is None:
            return

        comment = simpledialog.askstring(
            "Комментарий",
            "Введите комментарий:",
            parent=self.app.root
        )

        if comment is None:
            return

        if not self.can_edit():
            return

        try:

            ip = normalize_ip(value)

            add_ip(ip, comment)

        except Exception as error:

            messagebox.showerror(
                "Ошибка",
                str(error)
            )

            return

        self.log_action(
            "WHITELIST_ADDED",
            f"Добавлен IP: {ip}. "
            f"Комментарий: {comment}"
        )

        messagebox.showinfo(
            "Белый список",
            "IP-адрес успешно добавлен."
        )

    def delete_address(self):

        if not self.can_edit():
            return

        selected = self.whitelist_tree.selection()

        if not selected:

            messagebox.showwarning(
                "Белый список",
                "Выберите IP-адрес."
            )

            return

        values = self.whitelist_tree.item(
            selected[0], "values"
        )

        ip = values[1]

        confirmed = messagebox.askyesno(
            "Удаление",
            f"Удалить IP-адрес {ip}?"
        )

        if not confirmed:
            return

        if not self.can_edit():
            return

        try:

            if not remove_ip(ip):

                messagebox.showwarning(
                    "Белый список",
                    "IP-адрес не найден."
                )

                self.refresh()
                return

        except Exception as error:

            messagebox.showerror(
                "Ошибка",
                str(error)
            )

            return

        self.log_action(
            "WHITELIST_REMOVED",
            f"Удален IP: {ip}"
        )

        messagebox.showinfo(
            "Белый список",
            "IP-адрес удален."
        )

    def edit_rule(self):

        if not self.can_edit():
            return

        selected = self.rules_tree.selection()

        if not selected:

            messagebox.showwarning(
                "Правила",
                "Выберите правило."
            )

            return

        values = self.rules_tree.item(
            selected[0], "values"
        )

        code = values[0]

        dialog = tk.Toplevel(self.app.root)

        dialog.title(
            f"Редактирование {code}"
        )

        dialog.geometry("440x420")
        dialog.resizable(False, False)
        dialog.configure(bg="#EAF6FF")
        dialog.transient(self.app.root)
        dialog.grab_set()

        ttk.Label(
            dialog,
            text=f"Правило {code}",
            font=("Segoe UI", 18, "bold")
        ).pack(pady=(15, 5))

        ttk.Label(
            dialog,
            text=values[1]
        ).pack(pady=5)

        ttk.Label(
            dialog,
            text="Порог срабатывания"
        ).pack(pady=(10, 3))

        threshold = tk.StringVar(
            value=values[2]
        )

        ttk.Entry(
            dialog,
            textvariable=threshold,
            width=30
        ).pack()

        ttk.Label(
            dialog,
            text="Временное окно, секунд"
        ).pack(pady=(10, 3))

        window = tk.StringVar(
            value=values[3]
        )

        ttk.Entry(
            dialog,
            textvariable=window,
            width=30
        ).pack()

        ttk.Label(
            dialog,
            text="Уровень опасности"
        ).pack(pady=(10, 3))

        severity = tk.StringVar(
            value=values[4]
        )

        ttk.Combobox(
            dialog,
            textvariable=severity,
            values=[
                "Низкая",
                "Средняя",
                "Высокая",
                "Критическая"
            ],
            state="readonly",
            width=27
        ).pack()

        enabled = tk.IntVar(
            value=int(
                values[5] == "Включено"
            )
        )

        ttk.Checkbutton(
            dialog,
            text="Правило включено",
            variable=enabled
        ).pack(pady=15)

        def save():

            if not self.can_edit():
                return

            try:

                new_threshold = int(
                    threshold.get()
                )

                new_window = int(
                    window.get()
                )

                new_severity = severity.get()
                new_enabled = enabled.get()

                update_rule(
                    code,
                    new_threshold,
                    new_window,
                    new_severity,
                    new_enabled
                )

            except Exception as error:

                messagebox.showerror(
                    "Ошибка",
                    str(error),
                    parent=dialog
                )

                return

            new_status = (
                "Включено"
                if new_enabled == 1
                else "Отключено"
            )

            details = (
                f"Правило {code}. "
                f"Порог: {values[2]} -> "
                f"{new_threshold}; "
                f"Окно: {values[3]} -> "
                f"{new_window} сек.; "
                f"Опасность: {values[4]} -> "
                f"{new_severity}; "
                f"Состояние: {values[5]} -> "
                f"{new_status}"
            )

            dialog.destroy()

            self.log_action(
                "RULE_UPDATED",
                details
            )

            messagebox.showinfo(
                "Настройки",
                "Правило успешно сохранено."
            )

        buttons = ttk.Frame(dialog)
        buttons.pack(pady=10)

        ttk.Button(
            buttons,
            text="Сохранить",
            command=save
        ).pack(side="left", padx=5)

        ttk.Button(
            buttons,
            text="Отмена",
            command=dialog.destroy
        ).pack(side="left", padx=5)
