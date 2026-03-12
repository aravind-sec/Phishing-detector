import tkinter as tk
from tkinter import ttk, messagebox
import threading
import webbrowser
import os
import os, sys
_ROOT = os.path.dirname(os.path.abspath(__file__))
for _ in range(2): _ROOT = os.path.dirname(_ROOT)
if _ROOT not in sys.path: sys.path.insert(0, _ROOT)
import datetime

from config.settings import *
from app.analyzer.scanner import scan_url
from app.utils.report_generator import generate_report
from app.utils.email_sender import send_report
from app.auth.db import save_scan, get_scan_history


class PhishGuardApp:
    def __init__(self, root, user: dict):
        self.root = root
        self.user = user
        self.last_result = None
        self.last_report_path = None
        self._build()

    def _build(self):
        self.root.title(f"{APP_NAME} — {self.user['username']}")
        self.root.geometry("900x760")
        self.root.configure(bg=THEME_BG)
        self.root.minsize(800, 600)

        # Center window
        self.root.update_idletasks()
        x = (self.root.winfo_screenwidth() - 900) // 2
        y = (self.root.winfo_screenheight() - 760) // 2
        self.root.geometry(f"900x760+{x}+{y}")

        self._build_topbar()
        self._build_main()

    # ── TOP BAR ─────────────────────────────────────────────────────────────
    def _build_topbar(self):
        bar = tk.Frame(self.root, bg=THEME_CARD, height=50)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        tk.Label(bar, text=f"⬡ {APP_NAME}", font=("Courier", 13, "bold"),
                 bg=THEME_CARD, fg=THEME_ACCENT).pack(side="left", padx=20)

        tk.Label(bar, text=f"● {self.user['username'].upper()}",
                 font=("Courier", 9), bg=THEME_CARD, fg="#444").pack(side="right", padx=8)

        tk.Button(bar, text="LOGOUT", font=("Courier", 8), bg=THEME_CARD,
                  fg="#444", relief="flat", cursor="hand2",
                  activebackground=THEME_CARD, activeforeground=THEME_DANGER,
                  command=self._logout).pack(side="right", padx=(0, 12))

        tk.Button(bar, text="HISTORY", font=("Courier", 8), bg=THEME_CARD,
                  fg="#444", relief="flat", cursor="hand2",
                  activebackground=THEME_CARD, activeforeground=THEME_ACCENT,
                  command=self._show_history).pack(side="right", padx=4)

    # ── MAIN LAYOUT ─────────────────────────────────────────────────────────
    def _build_main(self):
        main = tk.Frame(self.root, bg=THEME_BG)
        main.pack(fill="both", expand=True, padx=24, pady=20)

        # ── Input section ──
        input_card = tk.Frame(main, bg=THEME_CARD, highlightthickness=1,
                              highlightbackground=THEME_BORDER)
        input_card.pack(fill="x", pady=(0, 16))

        inner = tk.Frame(input_card, bg=THEME_CARD)
        inner.pack(fill="x", padx=20, pady=16)

        tk.Label(inner, text="ENTER URL TO SCAN", font=("Courier", 9, "bold"),
                 bg=THEME_CARD, fg="#555").pack(anchor="w")

        url_row = tk.Frame(inner, bg=THEME_CARD)
        url_row.pack(fill="x", pady=(8, 0))

        self.url_var = tk.StringVar()
        self.url_entry = tk.Entry(url_row, textvariable=self.url_var,
                                  font=("Courier", 12), bg="#0a0a0f", fg=THEME_TEXT,
                                  insertbackground=THEME_ACCENT, relief="flat", bd=0,
                                  highlightthickness=1, highlightbackground=THEME_BORDER,
                                  highlightcolor=THEME_ACCENT)
        self.url_entry.pack(side="left", fill="x", expand=True, ipady=10, padx=(0, 12))
        self.url_entry.bind("<Return>", lambda e: self._start_scan())

        self.scan_btn = tk.Button(url_row, text="  SCAN  ", font=("Courier", 11, "bold"),
                                  bg=THEME_ACCENT, fg="#000", relief="flat", cursor="hand2",
                                  activebackground="#00cc6a", command=self._start_scan)
        self.scan_btn.pack(side="right", ipady=10, ipadx=8)

        # API toggle
        toggle_row = tk.Frame(inner, bg=THEME_CARD)
        toggle_row.pack(fill="x", pady=(8, 0))
        self.use_apis_var = tk.BooleanVar(value=True)
        tk.Checkbutton(toggle_row, text="Use external APIs (VirusTotal + OpenPhish)",
                       variable=self.use_apis_var, font=("Courier", 10),
                       bg=THEME_CARD, fg="#bbb", activebackground=THEME_CARD,
                       selectcolor=THEME_BG).pack(side="left")

        # ── Result section ──
        result_frame = tk.Frame(main, bg=THEME_BG)
        result_frame.pack(fill="both", expand=True)
        result_frame.columnconfigure(0, weight=3)
        result_frame.columnconfigure(1, weight=2)
        result_frame.rowconfigure(0, weight=1)

        # Left: verdict + flags
        left = tk.Frame(result_frame, bg=THEME_BG)
        left.grid(row=0, column=0, sticky="nsew", padx=(0, 12))

        self.verdict_frame = tk.Frame(left, bg=THEME_CARD, highlightthickness=1,
                                      highlightbackground=THEME_BORDER)
        self.verdict_frame.pack(fill="x", pady=(0, 12))

        self.verdict_inner = tk.Frame(self.verdict_frame, bg=THEME_CARD)
        self.verdict_inner.pack(fill="x", padx=20, pady=20)

        self.verdict_label = tk.Label(self.verdict_inner, text="AWAITING SCAN",
                                      font=("Courier", 26, "bold"), bg=THEME_CARD, fg="#333")
        self.verdict_label.pack()

        self.confidence_label = tk.Label(self.verdict_inner, text="Enter a URL above to begin",
                                         font=("Courier", 9), bg=THEME_CARD, fg="#444")
        self.confidence_label.pack(pady=(4, 0))

        self.progress = ttk.Progressbar(self.verdict_inner, length=200, mode="indeterminate")

        # Flags list
        flags_card = tk.Frame(left, bg=THEME_CARD, highlightthickness=1,
                              highlightbackground=THEME_BORDER)
        flags_card.pack(fill="both", expand=True)

        tk.Label(flags_card, text="DETECTED FLAGS", font=("Courier", 9, "bold"),
                 bg=THEME_CARD, fg="#555").pack(anchor="w", padx=20, pady=(14, 0))

        flags_list_frame = tk.Frame(flags_card, bg=THEME_CARD)
        flags_list_frame.pack(fill="both", expand=True, padx=12, pady=10)

        scrollbar = tk.Scrollbar(flags_list_frame, bg=THEME_CARD, troughcolor=THEME_BG)
        scrollbar.pack(side="right", fill="y")

        self.flags_listbox = tk.Listbox(flags_list_frame, font=("Courier", 9),
                                         bg=THEME_CARD, fg=THEME_WARNING,
                                         selectbackground=THEME_BORDER,
                                         relief="flat", bd=0, activestyle="none",
                                         yscrollcommand=scrollbar.set)
        self.flags_listbox.pack(fill="both", expand=True)
        scrollbar.config(command=self.flags_listbox.yview)
        self.flags_listbox.insert("end", "  No scan results yet")

        # Right: details + actions
        right = tk.Frame(result_frame, bg=THEME_BG)
        right.grid(row=0, column=1, sticky="nsew")

        # Details card
        details_card = tk.Frame(right, bg=THEME_CARD, highlightthickness=1,
                                highlightbackground=THEME_BORDER)
        details_card.pack(fill="x", pady=(0, 12))

        tk.Label(details_card, text="URL DETAILS", font=("Courier", 10, "bold"),
                 bg=THEME_CARD, fg=THEME_ACCENT).pack(anchor="w", padx=20, pady=(14, 6))

        self.details_frame = tk.Frame(details_card, bg=THEME_CARD)
        self.details_frame.pack(fill="x", padx=20, pady=(0, 14))

        self._add_detail_row("Status", "—")
        self._add_detail_row("Domain", "—")
        self._add_detail_row("Scheme", "—")
        self._add_detail_row("URL Length", "—")
        self._add_detail_row("TLD", "—")
        self._add_detail_row("Entropy", "—")

        # API Status card
        api_card = tk.Frame(right, bg=THEME_CARD, highlightthickness=1,
                            highlightbackground=THEME_BORDER)
        api_card.pack(fill="x", pady=(0, 12))

        tk.Label(api_card, text="API CHECKS", font=("Courier", 10, "bold"),
                 bg=THEME_CARD, fg=THEME_ACCENT).pack(anchor="w", padx=20, pady=(14, 6))

        self.op_label = tk.Label(api_card, text="OpenPhish: Not checked",
                                 font=("Courier", 9), bg=THEME_CARD, fg="#c9d1d9")
        self.op_label.pack(anchor="w", padx=20, pady=(0, 4))

        self.vt_label = tk.Label(api_card, text="VirusTotal: Not checked",
                                 font=("Courier", 9), bg=THEME_CARD, fg="#c9d1d9")
        self.vt_label.pack(anchor="w", padx=20, pady=(0, 4))

        self.gsb_label = tk.Label(api_card, text="Google SB: Disabled",
                                  font=("Courier", 9), bg=THEME_CARD, fg="#8b949e")
        self.gsb_label.pack(anchor="w", padx=20, pady=(0, 14))

        # Actions card
        actions_card = tk.Frame(right, bg=THEME_CARD, highlightthickness=1,
                                highlightbackground=THEME_BORDER)
        actions_card.pack(fill="x")

        tk.Label(actions_card, text="ACTIONS", font=("Courier", 9, "bold"),
                 bg=THEME_CARD, fg="#555").pack(anchor="w", padx=20, pady=(10, 6))

        btn_frame = tk.Frame(actions_card, bg=THEME_CARD)
        btn_frame.pack(fill="x", padx=20, pady=(0, 6))

        self.report_btn = tk.Button(btn_frame, text="Generate Report",
                                    font=("Courier", 9), bg=THEME_BORDER, fg=THEME_TEXT,
                                    relief="flat", cursor="hand2",
                                    command=self._generate_report, state="disabled")
        self.report_btn.pack(side="left", expand=True, fill="x", ipady=8, padx=(0,6))

        self.email_btn = tk.Button(btn_frame, text="Email Report",
                                   font=("Courier", 9), bg=THEME_BORDER, fg=THEME_TEXT,
                                   relief="flat", cursor="hand2",
                                   command=self._email_report, state="disabled")
        self.email_btn.pack(side="right", expand=True, fill="x", ipady=8)

        self.status_bar = tk.Label(self.root, text=f"Ready · {APP_NAME} v{APP_VERSION}",
                                   font=("Courier", 8), bg=THEME_CARD, fg="#444",
                                   anchor="w", padx=20)
        self.status_bar.pack(fill="x", side="bottom")

    def _add_detail_row(self, label, value):
        if not hasattr(self, "detail_rows"):
            self.detail_rows = {}
        row = tk.Frame(self.details_frame, bg=THEME_CARD)
        row.pack(fill="x", pady=2)
        tk.Label(row, text=label, font=("Courier", 9, "bold"), bg=THEME_CARD,
                 fg="#9aa0a6", width=10, anchor="w").pack(side="left")

        val_label = tk.Label(row, text=value, font=("Courier", 9),
                             bg=THEME_CARD, fg="#e6e6e6", anchor="w")
        val_label.pack(side="left", fill="x", expand=True)
        self.detail_rows[label] = val_label

    # ── SCAN ────────────────────────────────────────────────────────────────
    def _start_scan(self):
        url = self.url_var.get().strip()
        if not url:
            self.status_bar.config(text="No URL entered.")
            return

        self.scan_btn.config(state="disabled", text="SCANNING...")
        self.verdict_label.config(text="SCANNING...", fg="#555")
        self.confidence_label.config(text="Analyzing URL — please wait")
        self.flags_listbox.delete(0, "end")
        self.flags_listbox.insert("end", "  Scanning...")
        self.progress.pack(pady=(10, 0))
        self.progress.start(10)
        self.status_bar.config(text=f"Scanning: {url[:60]}...")
        self.report_btn.config(state="disabled")
        self.email_btn.config(state="disabled")

        use_apis = self.use_apis_var.get()
        thread = threading.Thread(target=self._run_scan, args=(url, use_apis), daemon=True)
        thread.start()

    def _run_scan(self, url, use_apis):
        result = scan_url(url, use_apis=use_apis)
        self.root.after(0, lambda: self._display_result(result))

    def _display_result(self, result):
        self.progress.stop()
        self.progress.pack_forget()
        self.scan_btn.config(state="normal", text="  SCAN  ")
        self.last_result = result

        verdict = result.get("verdict", "ERROR")
        confidence = result.get("confidence", 0)
        flags = result.get("flags", [])
        details = result.get("details", {})

        color = {
            "PHISHING": THEME_DANGER,
            "SUSPICIOUS": THEME_WARNING,
            "LIKELY SAFE": THEME_ACCENT
        }.get(verdict, "#888")

        self.verdict_label.config(text=verdict, fg=color)
        self.confidence_label.config(
            text=f"Confidence: {confidence}%  ·  Score: {result.get('combined_score', 0)}/100",
            fg="#888"
        )

        # Update verdict border color
        self.verdict_frame.config(highlightbackground=color)

        # Flags
        self.flags_listbox.delete(0, "end")
        if flags:
            for flag in flags:
                self.flags_listbox.insert("end", f"  ⚠  {flag}")
        else:
            self.flags_listbox.insert("end", "  ✓  No red flags detected")
            self.flags_listbox.config(fg=THEME_ACCENT)

        # Details
        if hasattr(self, "detail_rows"):
            self.detail_rows.get("Status", tk.Label()).config(
                text=verdict, fg=color)
            self.detail_rows.get("Domain", tk.Label()).config(
                text=details.get("domain", "—")[:30])
            self.detail_rows.get("Scheme", tk.Label()).config(
                text=details.get("scheme", "—"))
            self.detail_rows.get("URL Length", tk.Label()).config(
                text=str(details.get("url_length", "—")))
            self.detail_rows.get("TLD", tk.Label()).config(
                text=details.get("tld", "—"))
            self.detail_rows.get("Entropy", tk.Label()).config(
                text=str(details.get("entropy", "—")))

        # API results
        apis = result.get("apis", {})
        vt = apis.get("virustotal", {})
        gsb = apis.get("google_safe_browsing", {})

        # OpenPhish
        op = apis.get("openphish", {})
        if not op.get("available"):
            op_text  = f"OpenPhish: {op.get('reason', 'Unavailable')}"
            op_color = "#444"
        elif op.get("flagged"):
            op_text  = f"OpenPhish: ⚠ {op.get('summary', 'Found in feed')}"
            op_color = THEME_DANGER
        else:
            op_text  = f"OpenPhish: ✓ {op.get('summary', 'Not in feed')}"
            op_color = THEME_ACCENT
        self.op_label.config(text=op_text, fg=op_color)

        # VirusTotal
        if not vt.get("available"):
            vt_text  = f"VirusTotal: {vt.get('reason', 'API key not configured')}"
            vt_color = "#444"
        elif vt.get("error"):
            vt_text  = f"VirusTotal: ✗ {vt.get('error')}"
            vt_color = THEME_WARNING
        elif vt.get("flagged"):
            vt_text  = f"VirusTotal: ⚠ {vt.get('summary', 'Flagged')}"
            vt_color = THEME_DANGER
        else:
            vt_text  = f"VirusTotal: ✓ {vt.get('summary', 'Clean')}"
            vt_color = THEME_ACCENT
        self.vt_label.config(text=vt_text, fg=vt_color)
        self.gsb_label.config(text="Google SB: Disabled", fg="#333")

        # Enable actions
        self.report_btn.config(state="normal")
        self.email_btn.config(state="normal")

        # Save to DB
        save_scan(self.user["id"], result.get("url", ""), verdict, confidence)

        self.status_bar.config(text=f"Scan complete: {verdict} ({confidence}% confidence)")

    # ── REPORT ──────────────────────────────────────────────────────────────
    def _generate_report(self):
        if not self.last_result:
            return
        path = generate_report(self.last_result.get("url",""), self.last_result, self.user["username"])
        self.last_report_path = path
        self.status_bar.config(text=f"Report saved: {path}")
        webbrowser.open(f"file://{os.path.abspath(path)}")

    def _email_report(self):
        if not self.last_result:
            return
        if not self.last_report_path:
            self._generate_report()

        email = self.user.get("email", "")
        if not email:
            messagebox.showerror("Error", "No email found for this account.")
            return

        success, msg = send_report(email, self.last_report_path, self.last_result)
        if success:
            self.status_bar.config(text=msg)
            messagebox.showinfo("Email Sent", msg)
        else:
            self.status_bar.config(text=f"Email failed: {msg}")
            messagebox.showerror("Email Failed", msg)

    # ── HISTORY ─────────────────────────────────────────────────────────────
    def _show_history(self):
        history = get_scan_history(self.user["id"])
        win = tk.Toplevel(self.root)
        win.title("Scan History")
        win.geometry("700x400")
        win.configure(bg=THEME_BG)

        tk.Label(win, text="SCAN HISTORY", font=("Courier", 13, "bold"),
                 bg=THEME_BG, fg=THEME_ACCENT).pack(pady=(20, 12))

        cols = ("URL", "Verdict", "Confidence", "Scanned At")
        tree = ttk.Treeview(win, columns=cols, show="headings", height=15)

        style = ttk.Style()
        style.theme_use("clam")
        style.configure("Treeview", background=THEME_CARD, foreground=THEME_TEXT,
                        fieldbackground=THEME_CARD, font=("Courier", 9))
        style.configure("Treeview.Heading", background=THEME_BORDER,
                        foreground=THEME_ACCENT, font=("Courier", 9, "bold"))

        for col in cols:
            tree.heading(col, text=col)
            tree.column(col, width={"URL": 280, "Verdict": 100,
                                    "Confidence": 90, "Scanned At": 160}.get(col, 100))

        for row in history:
            url, result, conf, scanned_at = row
            tree.insert("", "end", values=(url[:40] + "..." if len(url) > 40 else url,
                                           result, f"{conf}%", scanned_at))

        tree.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        if not history:
            tk.Label(win, text="No scans yet.", font=("Courier", 10),
                     bg=THEME_BG, fg="#444").pack()

    # ── LOGOUT ──────────────────────────────────────────────────────────────
    def _logout(self):
        self.root.destroy()

        from gui.login_window import LoginWindow
        from gui.main_window import PhishGuardApp

        root = tk.Tk()

        def on_login_success(user):
            root.destroy()
            app_root = tk.Tk()
            PhishGuardApp(app_root, user)
            app_root.mainloop()

        LoginWindow(root, on_login_success)
        root.mainloop()
