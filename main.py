import os
import sys

# ── Ensure project root is always on sys.path ──────────────────────────────
PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)
# ───────────────────────────────────────────────────────────────────────────

import tkinter as tk
from gui.login_window import LoginWindow
from gui.main_window import PhishGuardApp
from config.settings import APP_NAME, THEME_BG


def main():
    root = tk.Tk()
    root.configure(bg=THEME_BG)

    def on_login_success(user: dict):
        # Destroy login window content, reuse root
        for widget in root.winfo_children():
            widget.destroy()
        app = PhishGuardApp(root, user)

    LoginWindow(root, on_login_success)
    root.mainloop()


if __name__ == "__main__":
    main()
