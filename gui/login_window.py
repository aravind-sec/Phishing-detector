import tkinter as tk
from tkinter import messagebox
import os
import os, sys

_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(2):
    _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path:
    sys.path.insert(0, _ROOT)

from config.settings import *
from app.auth.db import init_db, login_user, register_user


class LoginWindow:
    def __init__(self, root, on_success):
        self.root = root
        self.on_success = on_success
        init_db()
        self._build()

    def _build(self):
        self.root.title(f"{APP_NAME} — Login")
        self.root.geometry("440x560")
        self.root.configure(bg=THEME_BG)
        self.root.resizable(False, False)

        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() - 440) // 2
        y = (self.root.winfo_screenheight() - 560) // 2
        self.root.geometry(f"440x560+{x}+{y}")

        frame = tk.Frame(self.root, bg=THEME_BG)
        frame.pack(expand=True, fill="both", padx=40, pady=40)

        tk.Label(frame, text="⬡", font=("Courier", 48),
                 bg=THEME_BG, fg=THEME_ACCENT).pack()

        tk.Label(frame, text=APP_NAME.upper(),
                 font=("Courier", 22, "bold"),
                 bg=THEME_BG, fg=THEME_ACCENT).pack()

        tk.Label(frame, text="PHISHING DETECTION SYSTEM",
                 font=("Courier", 9),
                 bg=THEME_BG, fg="#444").pack(pady=(2, 30))

        tk.Label(frame, text="USERNAME",
                 font=("Courier", 9, "bold"),
                 bg=THEME_BG, fg="#555", anchor="w").pack(fill="x")

        self.username_var = tk.StringVar()

        tk.Entry(frame, textvariable=self.username_var,
                 font=("Courier", 12),
                 bg=THEME_CARD, fg=THEME_TEXT,
                 insertbackground=THEME_ACCENT,
                 relief="flat", bd=0,
                 highlightthickness=1,
                 highlightbackground=THEME_BORDER,
                 highlightcolor=THEME_ACCENT).pack(
            fill="x", ipady=10, pady=(4, 16))

        tk.Label(frame, text="PASSWORD",
                 font=("Courier", 9, "bold"),
                 bg=THEME_BG, fg="#555", anchor="w").pack(fill="x")

        self.password_var = tk.StringVar()

        tk.Entry(frame, textvariable=self.password_var,
                 show="•",
                 font=("Courier", 12),
                 bg=THEME_CARD, fg=THEME_TEXT,
                 insertbackground=THEME_ACCENT,
                 relief="flat", bd=0,
                 highlightthickness=1,
                 highlightbackground=THEME_BORDER,
                 highlightcolor=THEME_ACCENT).pack(
            fill="x", ipady=10, pady=(4, 24))

        login_btn = tk.Button(frame,
                              text="LOGIN",
                              font=("Courier", 11, "bold"),
                              bg=THEME_ACCENT,
                              fg="#000",
                              relief="flat",
                              cursor="hand2",
                              command=self._login)

        login_btn.pack(fill="x", ipady=12)

        tk.Label(frame, text="", bg=THEME_BG).pack(pady=8)

        reg_btn = tk.Button(frame,
                            text="Create Account →",
                            font=("Courier", 9),
                            bg=THEME_BG,
                            fg="#555",
                            relief="flat",
                            cursor="hand2",
                            activebackground=THEME_BG,
                            activeforeground=THEME_ACCENT,
                            command=self._open_register)

        reg_btn.pack()

        self.status_label = tk.Label(frame,
                                     text="",
                                     font=("Courier", 9),
                                     bg=THEME_BG,
                                     fg=THEME_DANGER)

        self.status_label.pack(pady=(12, 0))

        self.root.bind("<Return>", lambda e: self._login())

    def _login(self):
        username = self.username_var.get().strip()
        password = self.password_var.get().strip()

        if not username or not password:
            self.status_label.config(text="Fill in all fields.")
            return

        success, result = login_user(username, password)

        if success:
            self.on_success(result)
        else:
            self.status_label.config(text=result)

    def _open_register(self):
        self.root.withdraw()
        reg_win = tk.Toplevel(self.root)
        RegistrationWindow(reg_win, self.root)


class RegistrationWindow:
    def __init__(self, root, login_root):
        self.root = root
        self.login_root = login_root

        self.root.title("Create Account")
        self.root.geometry("440x520")
        self.root.configure(bg=THEME_BG)
        self.root.resizable(False, False)
        
        self.root.protocol("WM_DELETE_WINDOW", self._close)

        self._build()

    def _build(self):
        frame = tk.Frame(self.root, bg=THEME_BG)
        frame.pack(expand=True, fill="both", padx=40, pady=40)

        tk.Label(frame,
                 text="CREATE ACCOUNT",
                 font=("Courier", 16, "bold"),
                 bg=THEME_BG,
                 fg=THEME_ACCENT).pack(pady=(0, 24))

        fields = [
            ("USERNAME", False),
            ("EMAIL", False),
            ("PASSWORD", True),
            ("CONFIRM PASSWORD", True)
        ]

        self.vars = {}

        for label, hidden in fields:

            tk.Label(frame,
                     text=label,
                     font=("Courier", 9, "bold"),
                     bg=THEME_BG,
                     fg="#555",
                     anchor="w").pack(fill="x")

            var = tk.StringVar()
            self.vars[label] = var

            tk.Entry(frame,
                     textvariable=var,
                     show="•" if hidden else "",
                     font=("Courier", 11),
                     bg=THEME_CARD,
                     fg=THEME_TEXT,
                     insertbackground=THEME_ACCENT,
                     relief="flat",
                     bd=0,
                     highlightthickness=1,
                     highlightbackground=THEME_BORDER,
                     highlightcolor=THEME_ACCENT).pack(
                fill="x", ipady=8, pady=(4, 14))

        tk.Button(frame,
                  text="REGISTER",
                  font=("Courier", 11, "bold"),
                  bg=THEME_ACCENT,
                  fg="#000",
                  relief="flat",
                  cursor="hand2",
                  command=self._register).pack(fill="x", ipady=10)

        self.status = tk.Label(frame,
                               text="",
                               font=("Courier", 9),
                               bg=THEME_BG,
                               fg=THEME_DANGER)

        self.status.pack(pady=(12, 0))
        
    def _close(self):
        self.root.destroy()
        self.login_root.deiconify()    
 
    def _register(self):

        username = self.vars["USERNAME"].get().strip()
        email = self.vars["EMAIL"].get().strip()
        password = self.vars["PASSWORD"].get().strip()
        confirm = self.vars["CONFIRM PASSWORD"].get().strip()

        if not all([username, email, password, confirm]):
            self.status.config(text="All fields required.")
            return

        if password != confirm:
            self.status.config(text="Passwords don't match.")
            return

        if len(password) < 6:
            self.status.config(text="Password must be 6+ characters.")
            return

        success, msg = register_user(username, password, email)

        if success:
            messagebox.showinfo("Success", "Account created successfully!")
            self.root.destroy()
            self.login_root.deiconify()
        else:
            self.status.config(fg=THEME_DANGER, text=msg)
