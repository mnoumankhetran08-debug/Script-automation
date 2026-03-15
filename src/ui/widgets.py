"""
Reusable UI widgets: progress bar, timer, button hover.
"""
import math
import time as _time_module


# Timer colors (cycling)
TIMER_COLORS = ["#ffff00", "#00e5ff", "#00ff9d", "#ff9900", "#ff4488"]


def add_button_hover(btn, normal_bg, hover_bg, normal_fg="white", hover_fg="black"):
    """Add hover glow effect to a button."""
    btn.bind("<Enter>", lambda e: btn.config(bg=hover_bg, fg=hover_fg))
    btn.bind("<Leave>", lambda e: btn.config(bg=normal_bg, fg=normal_fg))


def lerp_color(c1, c2, t):
    """Linear interpolation between two RGB tuples."""
    t = max(0.0, min(1.0, t))
    return tuple(int(c1[i] + (c2[i] - c1[i]) * t) for i in range(3))


def draw_animated_progress_bar(
    canvas, pct: float, pulse_phase: float, bg_color: str, secondary_bg: str, fg_color: str
):
    """Draw the animated progress bar on canvas."""
    canvas.update_idletasks()
    W = max(canvas.winfo_width(), 750)
    H = 24
    canvas.delete("all")

    canvas.create_rectangle(0, 0, W, H, fill=secondary_bg, outline="#2a2f3f")
    if pct <= 0:
        return

    filled = max(1, int(W * pct / 100))
    pulse = abs(math.sin(pulse_phase)) * 0.5 + 0.5

    for i in range(6, 0, -1):
        g_val = int(60 + 80 * pulse * (6 - i) / 6)
        shade = f"#00{g_val:02x}55"
        canvas.create_rectangle(0, i, min(filled + i * 2, W), H - i, fill=shade, outline="")

    segs = max(1, filled)
    sw = filled / segs
    for i in range(segs):
        t = i / segs
        if t < 0.6:
            r2, g2, b2 = lerp_color((0, 180, 80), (0, 255, 157), t / 0.6)
        else:
            r2, g2, b2 = lerp_color((0, 255, 157), (0, 220, 255), (t - 0.6) / 0.4)
        x0, x1 = int(i * sw), int((i + 1) * sw) + 1
        canvas.create_rectangle(x0, 4, x1, H - 4, fill=f"#{r2:02x}{g2:02x}{b2:02x}", outline="")

    ep = int(180 + 75 * pulse)
    canvas.create_rectangle(max(0, filled - 4), 2, filled, H - 2, fill=f"#00ff{ep:02x}", outline="")
    for x in range(0, filled, 20):
        canvas.create_line(x, 4, x, H - 4, fill=bg_color, width=1, stipple="gray50")

    txt_col = bg_color if pct > 45 else fg_color
    canvas.create_text(W // 2, H // 2, text=f"{pct:.1f}%", fill=txt_col, font=("Courier New", 9, "bold"))


def format_elapsed(seconds: float) -> str:
    """Format seconds as HH:MM:SS."""
    s = int(seconds)
    h, m = s // 3600, (s % 3600) // 60
    s = s % 60
    return f"{h:02d}:{m:02d}:{s:02d}"
