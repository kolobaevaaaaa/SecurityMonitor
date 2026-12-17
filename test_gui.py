
import tkinter as tk
from tkinter import ttk, messagebox
from unittest.mock import Mock
import pytest
import secrets

import database
import rules
import auth
import audit
import interface
import login_gui
import settings_gui
import reports_gui
import detector
import responder
import whitelist
import rule_manager
import reports
import collector


@pytest.fixture
def gui(tmp_path, monkeypatch):
    path = tmp_path / "gui.db"

    modules = (
        database, rules, auth, audit,
        interface, detector, responder,
        whitelist, rule_manager,
        reports, collector
    )

    for module in modules:
        monkeypatch.setattr(module, "DB_PATH", path)

    monkeypatch.setattr(responder, "REAL_PROTECTION", False)
    monkeypatch.setattr(responder, "block_ip", Mock())
    monkeypatch.setattr(responder, "unblock_ip", Mock())
    monkeypatch.setattr(interface, "collect_events", Mock())

    for name in (
        "showinfo", "showerror",
        "showwarning", "askyesno"
    ):
        monkeypatch.setattr(
            messagebox, name,
            Mock(return_value=True)
        )

    root = tk.Tk()
    root.withdraw()

    database.init_db()

    try:
        yield root
    finally:
        try:
            for job in root.tk.splitlist(
                root.tk.call("after", "info")
            ):
                root.after_cancel(job)

            root.destroy()

        except tk.TclError:
            pass


@pytest.fixture
def app(gui, monkeypatch):
    obj = interface.SecurityMonitor(gui)

    obj.current_user = {
        "id": auth.create_admin(
            "admin", secrets.token_urlsafe(24)
        ),
        "username": "admin"
    }

    monkeypatch.setattr(obj, "monitor", Mock())

    from queue import Queue

    obj.monitor.messages = Queue()
    obj.monitor.is_running.return_value = False
    obj.monitor.start.return_value = True

    return obj


def test_dashboard(app):
    assert len(app.tabs.tabs()) == 7
    assert app.counters["rules"].cget("text") == "5"

    assert app.format_date(None) == "Бессрочно"
    assert app.format_date("invalid") == "invalid"

    assert app.format_date(
        "2026-01-01T00:00:00"
    ) != "2026-01-01T00:00:00"

    app.root.deiconify()
    app.root.geometry("1100x780")
    app.tabs.select(app.dashboard)
    app.root.update()

    app.chart.configure(width=600, height=200)
    app.root.update()

    assert app.chart.winfo_width() >= 100
    assert app.chart.winfo_height() >= 80

    app.draw_chart({"P1": 2})

    assert len(app.chart.find_all()) > 0

    app.manual_refresh()

    assert "Последнее обновление:" in app.last_update.get()


def test_modes(app):
    app.mode.set("real")

    messagebox.askyesno.return_value = False
    app.change_mode()

    assert not responder.REAL_PROTECTION

    app.mode.set("real")
    messagebox.askyesno.return_value = True

    app.change_mode()

    assert responder.REAL_PROTECTION

    app.monitor.is_running.return_value = True

    app.mode.set("simulation")
    app.change_mode()

    assert app.mode.get() == "real"

    app.monitor.is_running.return_value = False

    app.mode.set("simulation")
    app.change_mode()

    assert not responder.REAL_PROTECTION


def test_monitor_controls(app):
    app.start_monitor()

    assert str(
        app.start_button.cget("state")
    ) == "disabled"

    app.stop_monitor()

    app.monitor.messages.put(
        ("updated", "12:00:00")
    )

    app.monitor.messages.put(
        ("status", "Stopped")
    )

    app.check_messages()

    assert str(
        app.start_button.cget("state")
    ) == "normal"

    assert "12:00:00" in app.last_update.get()

    app.monitor.messages.put(
        ("error", "test error")
    )

    app.check_messages()

    assert app.monitor_error


def test_manual_analysis(app):
    app.run_analysis()

    assert app.monitor_status.get() == "Ручной цикл завершён"

    app.monitor.is_running.return_value = True

    app.run_analysis()

    messagebox.showinfo.assert_called()

    app.monitor.is_running.return_value = False

    interface.collect_events.side_effect = RuntimeError(
        "test"
    )

    app.run_analysis()

    assert app.monitor_status.get() == "Ошибка анализа"


def test_login_registration(gui):
    w = login_gui.LoginWindow(gui)

    w.password.set("")
    w.submit()

    assert "Заполните" in w.status.get()

    password = secrets.token_urlsafe(24)

    w.password.set(password)
    w.confirm_password.set("different")

    w.submit()

    assert "не совпадают" in w.status.get()

    w.show_password.set(True)
    w.toggle_password()

    assert w.password_entry.cget("show") == ""

    w.confirm_password.set(password)
    w.submit()

    assert w.user["username"] == "admin"


def test_login_lock(gui, monkeypatch):

    from datetime import datetime, timedelta, timezone

    clock = [
        datetime(2026, 1, 1, tzinfo=timezone.utc)
    ]

    monkeypatch.setattr(
        auth,
        "current_time",
        lambda: clock[0]
    )

    password = secrets.token_urlsafe(24)

    auth.create_admin("admin", password)

    w = login_gui.LoginWindow(gui)

    for _ in range(5):

        w.password.set("wrong")
        w.submit()

    assert w.attempts == 5

    assert auth.get_lock_state("admin") == (5, 900)

    assert str(
        w.login_button.cget("state")
    ) == "disabled"

    w.cancel()

    # Повторный запуск окна авторизации.

    w = login_gui.LoginWindow(gui)

    assert str(
        w.login_button.cget("state")
    ) == "disabled"

    # Правильный пароль не снимает блокировку.

    assert auth.authenticate(
        "admin", password
    ) is None

    # Проверка за секунду до окончания блокировки.

    clock[0] += timedelta(seconds=899)

    w.update_timer()

    assert w.locked
    assert auth.get_lock_state("admin") == (5, 1)

    # Истечение 15 минут.

    clock[0] += timedelta(seconds=1)

    w.update_timer()

    assert w.attempts == 0
    assert not w.locked

    w.password.set(password)
    w.submit()

    assert w.user is not None


def test_login_cancel(gui):
    w = login_gui.LoginWindow(gui)

    w.cancel()

    assert w.user is None


def test_settings_whitelist(app, monkeypatch):
    p = app.settings_panel

    p.delete_address()

    monkeypatch.setattr(
        settings_gui.simpledialog,
        "askstring",
        Mock(side_effect=[
            "192.0.2.50", "test"
        ])
    )

    p.add_address()

    assert whitelist.get_whitelist()[0][1] == "192.0.2.50"

    p.whitelist_tree.selection_set(
        p.whitelist_tree.get_children()[0]
    )

    p.delete_address()

    assert not whitelist.get_whitelist()

    monkeypatch.setattr(
        settings_gui.simpledialog,
        "askstring",
        Mock(side_effect=[
            "invalid", "test"
        ])
    )

    p.add_address()

    messagebox.showerror.assert_called()

    app.monitor.is_running.return_value = True

    assert not p.can_edit()

    p.add_address()


def test_settings_rule(app):
    p = app.settings_panel

    p.edit_rule()

    p.rules_tree.selection_set(
        p.rules_tree.get_children()[0]
    )

    p.edit_rule()

    dialog = next(
        w for w in app.root.winfo_children()
        if isinstance(w, tk.Toplevel)
    )

    entries = [
        w for w in dialog.winfo_children()
        if isinstance(w, ttk.Entry)
        and not isinstance(w, ttk.Combobox)
    ]

    entries[0].delete(0, "end")
    entries[0].insert(0, "0")

    buttons = [
        b
        for f in dialog.winfo_children()
        for b in f.winfo_children()
        if isinstance(b, ttk.Button)
    ]

    save = next(
        b for b in buttons
        if b.cget("text") == "Сохранить"
    )

    save.invoke()

    messagebox.showerror.assert_called()

    entries[0].delete(0, "end")
    entries[0].insert(0, "6")

    save.invoke()

    assert rule_manager.get_rules()[0][2] == 6


@pytest.mark.parametrize("fmt", ["csv", "pdf"])
def test_export(app, tmp_path, monkeypatch, fmt):
    p = app.reports_panel

    p.file_format.set(fmt)

    path = tmp_path / ("summary." + fmt)

    monkeypatch.setattr(
        reports_gui.filedialog,
        "asksaveasfilename",
        Mock(return_value=str(path))
    )

    p.export()

    assert path.stat().st_size > 0

    assert "16" in p.status.get()


def test_export_errors(app, monkeypatch):
    p = app.reports_panel

    dialog = Mock(return_value="")

    monkeypatch.setattr(
        reports_gui.filedialog,
        "asksaveasfilename",
        dialog
    )

    p.export()

    dialog.return_value = "wrong.csv"

    p.export()

    messagebox.showerror.assert_called()

    dialog.return_value = "test.pdf"

    monkeypatch.setattr(
        reports_gui,
        "export_pdf",
        Mock(side_effect=RuntimeError("test"))
    )

    p.export()

    assert p.status.get() == "Ошибка экспорта"

    assert str(
        p.button.cget("state")
    ) == "normal"
