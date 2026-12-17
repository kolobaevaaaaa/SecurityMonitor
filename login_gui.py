import tkinter as tk

from tkinter import ttk, messagebox

from database import init_db

from auth import (
    admin_exists,
    create_admin,
    authenticate,
    get_lock_state,
    MAX_ATTEMPTS
)


BG = "#EAF6FF"
WHITE = "#FFFFFF"
BLUE = "#398DCB"
TEXT = "#173E63"
DARK_BLUE = "#205C91"
LIGHT_BLUE = "#D4EBFC"


class LoginWindow:

    def __init__(self, root):

        self.root = root
        self.user = None
        self.attempts = 0
        self.locked = False
        self.timer_job = None

        init_db()

        self.registration = not admin_exists()

        self.window = tk.Toplevel(root)

        self.window.title(
            "Security Monitor — Авторизация"
        )

        self.window.geometry("460x540")
        self.window.resizable(False, False)
        self.window.configure(bg=BG)

        self.window.protocol(
            "WM_DELETE_WINDOW",
            self.cancel
        )

        self.center_window()
        self.configure_styles()
        self.create_widgets()

        self.window.grab_set()
        self.window.focus_force()

        if not self.registration:
            self.update_timer()

    def center_window(self):

        width = 460
        height = 540

        x = (
            self.window.winfo_screenwidth()
            - width
        ) // 2

        y = (
            self.window.winfo_screenheight()
            - height
        ) // 2

        self.window.geometry(
            f"{width}x{height}+{x}+{y}"
        )

    def configure_styles(self):

        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Login.TButton",
            background=BLUE,
            foreground=WHITE,
            font=("Segoe UI", 11, "bold"),
            padding=10
        )

        style.map(
            "Login.TButton",
            background=[
                ("disabled", LIGHT_BLUE),
                ("active", DARK_BLUE)
            ]
        )

    def create_widgets(self):

        header = tk.Frame(
            self.window,
            bg=BLUE
        )

        header.pack(fill="x")

        tk.Label(
            header,
            text="SECURITY MONITOR",
            bg=BLUE,
            fg=WHITE,
            font=("Segoe UI", 21, "bold")
        ).pack(pady=(20, 5))

        tk.Label(
            header,
            text="Защита от атак подбора паролей",
            bg=BLUE,
            fg=WHITE,
            font=("Segoe UI", 10)
        ).pack(pady=(0, 20))

        title = (
            "Создание администратора"
            if self.registration
            else "Авторизация администратора"
        )

        tk.Label(
            self.window,
            text=title,
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 15, "bold")
        ).pack(pady=(20, 12))

        form = tk.Frame(
            self.window,
            bg=BG
        )

        form.pack(padx=35, fill="x")

        tk.Label(
            form,
            text="Имя пользователя",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 10)
        ).pack(anchor="w")

        self.username = tk.StringVar(
            value="admin"
        )

        self.username_entry = ttk.Entry(
            form,
            textvariable=self.username,
            font=("Segoe UI", 12)
        )

        self.username_entry.pack(
            fill="x",
            pady=(5, 12),
            ipady=5
        )

        tk.Label(
            form,
            text="Пароль",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 10)
        ).pack(anchor="w")

        self.password = tk.StringVar()

        self.password_entry = ttk.Entry(
            form,
            textvariable=self.password,
            show="*",
            font=("Segoe UI", 12)
        )

        self.password_entry.pack(
            fill="x",
            pady=(5, 8),
            ipady=5
        )

        self.confirm_password = tk.StringVar()

        if self.registration:

            tk.Label(
                form,
                text="Повторите пароль",
                bg=BG,
                fg=TEXT,
                font=("Segoe UI", 10)
            ).pack(anchor="w")

            self.confirm_entry = ttk.Entry(
                form,
                textvariable=self.confirm_password,
                show="*",
                font=("Segoe UI", 12)
            )

            self.confirm_entry.pack(
                fill="x",
                pady=(5, 8),
                ipady=5
            )

        self.show_password = tk.BooleanVar(
            value=False
        )

        tk.Checkbutton(
            form,
            text="Показать пароль",
            variable=self.show_password,
            command=self.toggle_password,
            bg=BG,
            fg=TEXT,
            activebackground=BG,
            font=("Segoe UI", 10)
        ).pack(anchor="w")

        self.status = tk.StringVar(
            value=(
                "Минимум 12 символов"
                if self.registration
                else "Введите учетные данные"
            )
        )

        tk.Label(
            self.window,
            textvariable=self.status,
            bg=BG,
            fg=DARK_BLUE,
            font=("Segoe UI", 9),
            wraplength=390
        ).pack(pady=10)

        button_text = (
            "Создать администратора"
            if self.registration
            else "Войти в систему"
        )

        self.login_button = ttk.Button(
            self.window,
            text=button_text,
            style="Login.TButton",
            command=self.submit
        )

        self.login_button.pack(
            fill="x",
            padx=35,
            pady=5
        )

        tk.Label(
            self.window,
            text="Защита паролей: Argon2id",
            bg=BG,
            fg=DARK_BLUE,
            font=("Segoe UI", 9)
        ).pack(pady=10)

        self.window.bind(
            "<Return>",
            lambda event: self.submit()
        )

        self.password_entry.focus_set()

    def toggle_password(self):

        symbol = (
            ""
            if self.show_password.get()
            else "*"
        )

        self.password_entry.configure(
            show=symbol
        )

        if self.registration:

            self.confirm_entry.configure(
                show=symbol
            )

    def submit(self):

        try:

            if not self.registration:

                self.update_timer()

                if self.locked:
                    return

            username = self.username.get().strip()
            password = self.password.get()

            if not username or not password:

                self.status.set(
                    "Заполните все поля."
                )

                return

            if self.registration:

                if password != self.confirm_password.get():

                    self.status.set(
                        "Пароли не совпадают."
                    )

                    return

                create_admin(
                    username,
                    password
                )

                messagebox.showinfo(
                    "Регистрация",
                    "Администратор успешно создан.",
                    parent=self.window
                )

            self.user = authenticate(
                username,
                password
            )

            if self.user is not None:

                self.password.set("")
                self.confirm_password.set("")

                self.cancel_timer()
                self.window.destroy()

                return

            self.password.set("")

            self.update_timer()

            if not self.locked:

                self.status.set(
                    "Неверный логин или пароль."
                )

        except Exception as error:

            messagebox.showerror(
                "Ошибка",
                str(error),
                parent=self.window
            )

    def cancel_timer(self):

        if self.timer_job is not None:

            self.window.after_cancel(
                self.timer_job
            )

            self.timer_job = None

    def update_timer(self):

        self.cancel_timer()

        if self.registration:
            return

        username = self.username.get().strip()

        self.attempts, remaining = get_lock_state(
            username
        )

        if remaining > 0:

            self.locked = True

            self.login_button.configure(
                state="disabled"
            )

            self.username_entry.configure(
                state="disabled"
            )

            self.password_entry.configure(
                state="disabled"
            )

            minutes, seconds = divmod(
                remaining,
                60
            )

            self.status.set(
                "Вход заблокирован. "
                f"Осталось: {minutes:02d}:{seconds:02d}"
            )

            self.timer_job = self.window.after(
                1000,
                self.update_timer
            )

        else:

            was_locked = self.locked

            self.locked = False

            self.login_button.configure(
                state="normal"
            )

            self.username_entry.configure(
                state="normal"
            )

            self.password_entry.configure(
                state="normal"
            )

            if was_locked:

                self.status.set(
                    "Повторите попытку входа."
                )

                self.password_entry.focus_set()

    def cancel(self):

        self.cancel_timer()

        self.user = None

        self.password.set("")
        self.confirm_password.set("")

        self.window.destroy()


def show_login(root):

    root.withdraw()

    login = LoginWindow(root)

    root.wait_window(login.window)

    return login.user


if __name__ == "__main__":

    root = tk.Tk()

    user = show_login(root)

    if user:

        print("Авторизация успешна.")
        print("Пользователь:", user["username"])
        print("Роль:", user["role"])

    else:

        print("Вход отменен.")

    root.destroy()
