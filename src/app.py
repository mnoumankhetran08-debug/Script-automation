"""
Main application: Pakistan IP Security Scanner.
Orchestrates UI, scanning logic, and VirusTotal client.
"""
import os
import time
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed

import pandas as pd
from tkinter import (
    Frame, Label, LabelFrame, Entry, Button, Spinbox, Text, Scrollbar, Canvas,
    StringVar, filedialog, messagebox, Tk, WORD, Y, LEFT, RIGHT,
)

from .config import load_api_keys, THEME
from .core.virustotal import VirusTotalClient
from .core.file_reader import read_and_filter_pakistan_ips
from .ui.widgets import (
    add_button_hover,
    draw_animated_progress_bar,
    format_elapsed,
    TIMER_COLORS,
)


class IPScannerApp:
    """Pakistan IP Security Scanner - VirusTotal with rate limiting."""

    def __init__(self, root):
        self.root = root
        self.root.title("Pakistan IP Security Scanner | Excel/CSV → CSV")
        self.root.geometry("920x760")
        self.root.minsize(800, 600)

        t = THEME
        self.bg_color = t["bg_color"]
        self.fg_color = t["fg_color"]
        self.accent_color = t["accent_color"]
        self.secondary_bg = t["secondary_bg"]
        self.text_color = t["text_color"]
        self.root.configure(bg=self.bg_color)

        api_keys = load_api_keys()
        if not api_keys:
            messagebox.showerror(
                "Config Error",
                "No API keys found. Create config.json with your VirusTotal API keys.\n"
                "See config.example.json for format."
            )
            root.destroy()
            return
        self.vt_client = VirusTotalClient(api_keys)
        self.scan_results = []
        self.stop_scan_flag = False
        self.pakistan_ips_original = []

        self._bar_target = 0.0
        self._bar_current = 0.0
        self._pulse_phase = 0.0
        self._scan_start_time = None
        self._timer_running = False

        self._build_ui()
        self._start_bar_animation()

    # ─── Progress bar animation ───────────────────────────────────────────────
    def _start_bar_animation(self):
        self._pulse_phase += 0.08
        diff = self._bar_target - self._bar_current
        if abs(diff) > 0.15:
            self._bar_current += diff * 0.18
        else:
            self._bar_current = self._bar_target
        draw_animated_progress_bar(
            self.pb_canvas, self._bar_current, self._pulse_phase,
            self.bg_color, self.secondary_bg, self.fg_color
        )
        self.root.after(40, self._start_bar_animation)

    # ─── Timer ────────────────────────────────────────────────────────────────
    def _start_timer(self):
        self._scan_start_time = time.time()
        self._timer_running = True
        self._timer_color_idx = 0
        self._timer_blink_on = True
        self._tick_timer()
        self._animate_timer()

    def _stop_timer(self):
        self._timer_running = False
        try:
            self.timer_label.config(fg="#00ff9d")
        except Exception:
            pass

    def _tick_timer(self):
        if not self._timer_running:
            return
        elapsed = int(time.time() - self._scan_start_time)
        try:
            self.timer_label.config(text=f"⏱  {format_elapsed(elapsed)}")
        except Exception:
            return
        self.root.after(1000, self._tick_timer)

    def _animate_timer(self):
        if not self._timer_running:
            return
        try:
            self._timer_color_idx = (self._timer_color_idx + 1) % len(TIMER_COLORS)
            self.timer_label.config(fg=TIMER_COLORS[self._timer_color_idx])
            cur = self.timer_label.cget("text")
            if not self._timer_blink_on:
                cur = cur.replace(":", " ")
            self._timer_blink_on = not self._timer_blink_on
            self.timer_label.config(text=cur)
        except Exception:
            return
        self.root.after(500, self._animate_timer)

    # ─── UI ───────────────────────────────────────────────────────────────────
    def _build_ui(self):
        t = self

        title_frame = Frame(t.root, bg=t.bg_color)
        title_frame.pack(pady=15)
        Label(title_frame, text="🇵🇰 PAKISTAN IP SECURITY SCANNER",
              font=("Courier New", 18, "bold"), fg=t.fg_color, bg=t.bg_color).pack()
        Label(title_frame, text="Excel & CSV Input  →  CSV Output  |  Pakistan IPs Only",
              font=("Courier New", 10, "bold"), fg="#ffff00", bg=t.bg_color).pack()

        file_frame = LabelFrame(t.root, text="  INPUT (Excel .xlsx .xls | CSV)  ", padx=10, pady=10,
                                fg=t.fg_color, bg=t.secondary_bg, font=("Courier New", 10, "bold"))
        file_frame.pack(fill="x", padx=20, pady=10)
        t.file_path_var = StringVar()
        Entry(file_frame, textvariable=t.file_path_var, width=60, bg="#2a2f3f", fg=t.text_color,
              insertbackground=t.fg_color, font=("Consolas", 9)).pack(side=LEFT, padx=5)
        browse_btn = Button(file_frame, text="📁 BROWSE", command=t.browse_file,
                            bg="#2a2f3f", fg=t.fg_color, font=("Courier New", 9, "bold"),
                            relief="raised", bd=2, padx=10, cursor="hand2")
        browse_btn.pack(side=LEFT, padx=5)
        add_button_hover(browse_btn, "#2a2f3f", t.fg_color, normal_fg=t.fg_color, hover_fg=t.bg_color)
        Label(file_frame, text="(Excel .xlsx, .xls  |  CSV .csv)", fg="#888888", bg=t.secondary_bg,
              font=("Consolas", 8)).pack(side=LEFT, padx=5)

        options_frame = LabelFrame(t.root, text="  SCAN  ", padx=10, pady=10,
                                   fg=t.fg_color, bg=t.secondary_bg, font=("Courier New", 10, "bold"))
        options_frame.pack(fill="x", padx=20, pady=10)
        Label(options_frame, text="🔴 FILTER: ONLY PAKISTAN IPs WILL BE SCANNED",
              fg="#ffaa00", bg=t.secondary_bg, font=("Courier New", 10, "bold")
              ).grid(row=0, column=0, columnspan=3, pady=5)
        n = len(t.vt_client.api_keys)
        Label(options_frame, text=f"🔑 VT Free: {n} APIs | 4 req/min each | 1 IP → 1 API",
              fg=t.fg_color, bg=t.secondary_bg, font=("Courier New", 10, "bold")
              ).grid(row=1, column=0, columnspan=3, pady=5)

        progress_frame = LabelFrame(t.root, text="  LIVE SCAN OUTPUT  ", padx=10, pady=10,
                                    fg=t.fg_color, bg=t.secondary_bg, font=("Courier New", 10, "bold"))
        progress_frame.pack(fill="both", expand=True, padx=20, pady=10)
        pb_wrap = Frame(progress_frame, bg=t.secondary_bg)
        pb_wrap.pack(fill="x", pady=(5, 0))
        t.pb_canvas = Canvas(pb_wrap, height=24, bg=t.secondary_bg,
                                                   highlightthickness=1, highlightbackground="#2a2f3f")
        t.pb_canvas.pack(fill="x", pady=(0, 2))
        bar_row = Frame(pb_wrap, bg=t.secondary_bg)
        bar_row.pack(fill="x")
        t.pct_label = Label(bar_row, text="0.0%  |  0 / 0", fg=t.fg_color, bg=t.secondary_bg,
                            font=("Courier New", 8, "bold"))
        t.pct_label.pack(side=LEFT)
        t.timer_label = Label(bar_row, text="⏱  00:00:00", fg="#ffff00", bg=t.secondary_bg,
                              font=("Courier New", 9, "bold"))
        t.timer_label.pack(side=RIGHT)
        status_frame = Frame(progress_frame, bg=t.bg_color, bd=2, relief="sunken")
        status_frame.pack(fill="both", expand=True, pady=5)
        t.status_text = Text(status_frame, height=12, width=100, bg="#0a0e1a", fg=t.fg_color,
                             font=("Consolas", 9), insertbackground=t.fg_color, wrap=WORD)
        t.status_text.pack(side=LEFT, fill="both", expand=True)
        scrollbar = Scrollbar(status_frame, command=t.status_text.yview, bg=t.secondary_bg)
        scrollbar.pack(side=RIGHT, fill=Y)
        t.status_text.config(yscrollcommand=scrollbar.set)
        stats_frame = Frame(progress_frame, bg=t.secondary_bg)
        stats_frame.pack(fill="x", pady=5)
        t.total_pakistan_label = Label(stats_frame, text="🇵🇰 Pakistan IPs: 0", fg="#ffff00",
                                       bg=t.secondary_bg, font=("Courier New", 10, "bold"))
        t.total_pakistan_label.pack(side=LEFT, padx=15)
        t.clean_label = Label(stats_frame, text="✅ Clean: 0", fg=t.fg_color, bg=t.secondary_bg,
                              font=("Courier New", 10))
        t.clean_label.pack(side=LEFT, padx=15)
        t.malicious_label = Label(stats_frame, text="🔥 Malicious: 0", fg=t.accent_color,
                                  bg=t.secondary_bg, font=("Courier New", 10))
        t.malicious_label.pack(side=LEFT, padx=15)
        t.error_label = Label(stats_frame, text="⚠️ Errors: 0", fg="#ffaa00",
                              bg=t.secondary_bg, font=("Courier New", 10))
        t.error_label.pack(side=LEFT, padx=15)
        t.skipped_label = Label(stats_frame, text="⏭️ Skipped (Non-Pakistan): 0",
                                fg="#888888", bg=t.secondary_bg, font=("Courier New", 9))
        t.skipped_label.pack(side=RIGHT, padx=15)

        btn_frame = Frame(t.root, bg=t.bg_color)
        btn_frame.pack(pady=15)
        for lbl, cmd, bg, hover_bg in [
            ("▶ START SCAN", t.start_scan, "#00aa00", "#00ff55"),
            ("⏹ STOP SCAN", t.stop_scan, "#aa5500", "#ff8800"),
            ("💾 SAVE AS CSV", t.save_results, "#0066aa", "#00aaff"),
            ("🗑 CLEAR", t.clear_all, "#555555", "#aaaaaa"),
            ("✕ EXIT", t.root.quit, "#aa0000", "#ff2244"),
        ]:
            state = "disabled" if "STOP" in lbl or "SAVE" in lbl else "normal"
            btn = Button(btn_frame, text=lbl, command=cmd, bg=bg, fg="white",
                        font=("Courier New", 11, "bold"), relief="raised", bd=3, padx=20, pady=5,
                        state=state, cursor="hand2")
            btn.pack(side=LEFT, padx=5)
            add_button_hover(btn, bg, hover_bg, normal_fg="white", hover_fg=t.bg_color if "EXIT" not in lbl else "white")
            if "STOP" in lbl:
                t.stop_btn = btn
            elif "SAVE" in lbl:
                t.save_btn = btn
            elif "CLEAR" in lbl:
                t.clear_btn = btn
            elif "START" in lbl:
                t.scan_btn = btn

        Label(t.root,
              text="Input: Excel (.xlsx, .xls) | CSV  —  Output: CSV  —  Only Pakistan IPs Scanned",
              fg="#888888", bg=t.bg_color, font=("Courier New", 9, "bold")).pack(side="bottom", pady=5)

        n = len(t.vt_client.api_keys)
        t.log_status(">>> Input: Excel / CSV  |  Output: CSV")
        t.log_status(">>> ONLY Pakistan IPs will be scanned")
        t.log_status(">>> 📋 Original order will be maintained")
        t.log_status(f">>> ⚙️ VT Free: {n} APIs | 4 req/min each | 1 IP → 1 API")
        t.log_status(">>> Ready to scan...")

    # ─── Actions ──────────────────────────────────────────────────────────────
    def log_status(self, msg):
        self.status_text.insert("end", f"{msg}\n")
        self.status_text.see("end")
        self.root.update()

    def update_stats(self, pakistan_total=0, clean=0, malicious=0, errors=0, skipped=0):
        self.total_pakistan_label.config(text=f"🇵🇰 Pakistan IPs: {pakistan_total}")
        self.clean_label.config(text=f"✅ Clean: {clean}")
        self.malicious_label.config(text=f"🔥 Malicious: {malicious}")
        self.error_label.config(text=f"⚠️ Errors: {errors}")
        self.skipped_label.config(text=f"⏭️ Skipped (Non-Pakistan): {skipped}")
        self.root.update()

    def browse_file(self):
        fn = filedialog.askopenfilename(
            title="Select Input File (Excel or CSV)",
            filetypes=[
                ("Excel & CSV", "*.xlsx *.xls *.csv"),
                ("Excel files", "*.xlsx *.xls"),
                ("CSV files", "*.csv"),
                ("All files", "*.*"),
            ],
        )
        if fn:
            ext = os.path.splitext(fn)[1].lower()
            if ext not in (".xlsx", ".xls", ".csv"):
                messagebox.showerror("Invalid File", "Please select Excel (.xlsx, .xls) or CSV (.csv) file.")
                return
            self.file_path_var.set(fn)
            self.log_status(f">>> Selected: {os.path.basename(fn)}")

    def clear_all(self):
        self.file_path_var.set("")
        self.status_text.delete("1.0", "end")
        self._bar_target = self._bar_current = 0.0
        self.pct_label.config(text="0.0%  |  0 / 0")
        self.timer_label.config(text="⏱  00:00:00")
        self.scan_results = []
        self.pakistan_ips_original = []
        self.update_stats(0, 0, 0, 0, 0)
        self.save_btn.config(state="disabled")
        self.log_status(">>> Cleared. Ready for new scan...")

    def stop_scan(self):
        self.stop_scan_flag = True
        self.log_status(">>> ⚠️ Stopping scan...")

    def start_scan(self):
        fp = self.file_path_var.get().strip()
        if not fp:
            messagebox.showerror("Error", "Please select an input file (Excel or CSV)")
            return
        ext = os.path.splitext(fp)[1].lower()
        if ext not in (".xlsx", ".xls", ".csv"):
            messagebox.showerror("Invalid Input", "Input must be Excel (.xlsx, .xls) or CSV (.csv)")
            return
        self.stop_scan_flag = False
        self.scan_results = []
        self.pakistan_ips_original = []
        self._bar_target = self._bar_current = 0.0
        self.pct_label.config(text="0.0%  |  0 / 0")
        self.scan_btn.config(state="disabled")
        self.stop_btn.config(state="normal")
        self.save_btn.config(state="disabled")
        self.clear_btn.config(state="disabled")
        self.status_text.delete("1.0", "end")
        self._start_timer()
        self.log_status("=" * 70)
        self.log_status(">>> Input: Excel/CSV  |  Output: CSV")
        self.log_status(">>> STARTING SCAN - ONLY PAKISTAN IPs")
        self.log_status("=" * 70)
        threading.Thread(target=self._process_file, daemon=True).start()

    def _process_file(self):
        try:
            self.log_status(">>> Reading file and filtering Pakistan IPs...")
            all_rows, pakistan_rows = read_and_filter_pakistan_ips(self.file_path_var.get())
            total_all = len(all_rows)
            total_pakistan = len(pakistan_rows)
            skipped = total_all - total_pakistan
            self.log_status(f">>> Total IPs in file: {total_all}")
            self.log_status(f">>> ✅ Pakistan IPs found: {total_pakistan}")
            self.log_status(f">>> ⏭️ Skipping {skipped} non-Pakistan IPs")
            if total_pakistan == 0:
                self.log_status(">>> ❌ No Pakistan IPs found!")
                messagebox.showwarning("No Pakistan IPs", "No Pakistan IPs found in the file!")
                return

            self.pakistan_ips_original = pakistan_rows
            scan_data = [(idx, ip) for idx, ip in pakistan_rows]
            self.update_stats(pakistan_total=total_pakistan, clean=0, malicious=0, errors=0, skipped=skipped)
            max_workers = min(len(self.vt_client.api_keys), total_pakistan)
            self.log_status(f">>> Scanning {total_pakistan} Pakistan IPs with {max_workers} threads...")
            threshold = 3

            def scan_worker(ip_data):
                if self.stop_scan_flag:
                    return None
                idx, ip = ip_data
                api_index = idx % len(self.vt_client.api_keys)
                result = self.vt_client.scan_ip(ip, api_index, threshold)
                return {"index": idx, "ip": ip, "result": result}

            results_dict = {}
            completed = malicious = clean = suspicious = errors = 0

            with ThreadPoolExecutor(max_workers=max_workers) as ex:
                futures = [ex.submit(scan_worker, d) for d in scan_data]
                for future in as_completed(futures):
                    if self.stop_scan_flag:
                        break
                    res = future.result()
                    if res:
                        results_dict[res["index"]] = res
                        if "MALICIOUS" in res["result"]:
                            malicious += 1
                        elif "SUSPICIOUS" in res["result"]:
                            suspicious += 1
                        elif res["result"] == "CLEAN":
                            clean += 1
                        else:
                            errors += 1
                        completed += 1
                        pct = (completed / total_pakistan) * 100
                        self._bar_target = pct
                        self.pct_label.config(text=f"{pct:.1f}%  |  {completed} / {total_pakistan}")
                        self.update_stats(pakistan_total=total_pakistan, clean=clean + suspicious,
                                          malicious=malicious, errors=errors, skipped=skipped)
                        self.log_status(f"[{completed}/{total_pakistan}] {res['ip']} → {res['result']}")
                        time.sleep(3)
                    self.root.update()

            if not self.stop_scan_flag:
                self.scan_results = []
                for idx, ip in pakistan_rows:
                    self.scan_results.append(
                        results_dict[idx] if idx in results_dict else {"index": idx, "ip": ip, "result": "NOT SCANNED"}
                    )
                self._bar_target = 100.0
                self.log_status("=" * 70)
                self.log_status(">>> ✅ SCAN COMPLETE - PAKISTAN IPs ONLY")
                self.log_status(f">>> Total Pakistan IPs: {total_pakistan}")
                self.log_status(f">>> 🔥 Malicious (≥3): {malicious}")
                self.log_status(f">>> ⚠️ Suspicious: {suspicious}")
                self.log_status(f">>> ✅ Clean: {clean}")
                self.log_status(f">>> ⚠️ Errors: {errors}")
                self.log_status(f">>> ⏭️ Skipped (Non-Pakistan): {skipped}")
                self.log_status("=" * 70)
                self.save_btn.config(state="normal")
                messagebox.showinfo("Scan Complete",
                    f"✅ PAKISTAN IPs Scan Complete!\n\n🇵🇰 Pakistan IPs: {total_pakistan}\n"
                    f"🔥 Malicious: {malicious}\n⚠️ Suspicious: {suspicious}\n✅ Clean: {clean}\n"
                    f"⚠️ Errors: {errors}\n\n⏭️ Skipped: {skipped}")
        except Exception as e:
            self.log_status(f">>> ❌ ERROR: {str(e)}")
            messagebox.showerror("Error", str(e))
        finally:
            self._stop_timer()
            self.scan_btn.config(state="normal")
            self.stop_btn.config(state="disabled")
            self.clear_btn.config(state="normal")
            self.stop_scan_flag = False

    def save_results(self):
        if not self.scan_results:
            messagebox.showwarning("No Data", "No scan results to save!")
            return
        fn = filedialog.asksaveasfilename(
            title="Save Results as CSV",
            defaultextension=".csv",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
            initialfile="pakistan_ips_scan_results.csv",
        )
        if not fn:
            return
        try:
            sorted_res = sorted(self.scan_results, key=lambda x: x["index"])
            df = pd.DataFrame([{"IP Address": r["ip"], "Scan Result": r["result"]} for r in sorted_res])
            if not fn.lower().endswith(".csv"):
                fn += ".csv"
            df.to_csv(fn, index=False, encoding="utf-8")
            self.log_status(f">>> 💾 Results saved: {fn}")
            mal = len([r for r in sorted_res if "MALICIOUS" in r["result"]])
            sus = len([r for r in sorted_res if "SUSPICIOUS" in r["result"]])
            cln = len([r for r in sorted_res if r["result"] == "CLEAN"])
            messagebox.showinfo("Save Complete",
                f"✅ Saved!\n\n🇵🇰 Pakistan IPs: {len(sorted_res)}\n🔥 Malicious: {mal}\n"
                f"⚠️ Suspicious: {sus}\n✅ Clean: {cln}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save: {str(e)}")


def main():
    root = Tk()
    app = IPScannerApp(root)
    root.mainloop()


if __name__ == "__main__":
    main()
