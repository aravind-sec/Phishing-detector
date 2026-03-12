import tkinter as tk
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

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
