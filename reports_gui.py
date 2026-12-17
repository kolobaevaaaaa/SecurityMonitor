import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pathlib import Path

from reports import REPORT_NAMES, export_csv, export_pdf


class ReportsPanel:
    def __init__(self, parent, app):
        self.app = app
        self.report_type = tk.StringVar(value='summary')
        self.file_format = tk.StringVar(value='pdf')
        self.status = tk.StringVar(value='Выберите параметры отчёта')

        ttk.Label(parent, text='Формирование отчётов',
                  font=('Segoe UI', 18, 'bold')).pack(pady=(25, 8))
        ttk.Label(parent, text='Экспорт результатов работы подсистемы').pack(pady=5)
        panel = ttk.Frame(parent)
        panel.pack(padx=30, pady=15)
        ttk.Label(panel, text='Тип отчёта', font=('Segoe UI', 12, 'bold')).pack(anchor='w', pady=8)
        for key in ('summary', 'events', 'incidents', 'blocks', 'audit'):
            ttk.Radiobutton(panel, text=REPORT_NAMES[key], variable=self.report_type,
                            value=key).pack(anchor='w', pady=4)
        ttk.Separator(panel).pack(fill='x', pady=15)
        ttk.Label(panel, text='Формат файла', font=('Segoe UI', 12, 'bold')).pack(anchor='w')
        formats = ttk.Frame(panel)
        formats.pack(anchor='w', pady=10)
        for fmt in ('csv', 'pdf'):
            ttk.Radiobutton(formats, text=fmt.upper(), variable=self.file_format,
                            value=fmt).pack(side='left', padx=10)
        self.button = ttk.Button(panel, text='Сформировать отчёт', command=self.export)
        self.button.pack(fill='x', pady=12)
        ttk.Label(parent, textvariable=self.status, wraplength=650).pack(pady=8)
        ttk.Label(parent, text='Отчёты могут содержать конфиденциальные данные.').pack(pady=5)

    def export(self):
        kind = self.report_type.get()
        fmt = self.file_format.get()
        filename = filedialog.asksaveasfilename(
            parent=self.app.root, title='Сохранение отчёта',
            initialfile=f'{kind}.{fmt}', defaultextension=f'.{fmt}',
            filetypes=[(fmt.upper(), f'*.{fmt}')])
        if not filename:
            return
        if Path(filename).suffix.lower() != f'.{fmt}':
            messagebox.showerror('Ошибка', 'Расширение файла не соответствует формату.', parent=self.app.root)
            return
        self.button.configure(state='disabled')
        self.status.set('Формирование отчёта...')
        self.app.root.update_idletasks()
        try:
            exporter = export_pdf if fmt == 'pdf' else export_csv
            count = exporter(kind, filename, self.app.current_user['username'])
        except Exception as error:
            self.status.set('Ошибка экспорта')
            messagebox.showerror('Ошибка экспорта', str(error), parent=self.app.root)
        else:
            self.app.log_action('REPORT_EXPORTED',
                                f'{REPORT_NAMES[kind]}; формат: {fmt.upper()}; записей: {count}')
            self.status.set(f'Отчёт сохранён: {count} записей')
            messagebox.showinfo('Экспорт завершён', f'Файл: {filename}\nЗаписей: {count}', parent=self.app.root)
        finally:
            self.button.configure(state='normal')
