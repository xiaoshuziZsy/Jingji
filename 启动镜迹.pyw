"""Double-click launcher with a visible startup error dialog."""
import traceback
import ctypes
import sys
from pathlib import Path

try:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from desktop import App, tk
    window = tk.Tk()
    def report(kind, value, tb):
        ctypes.windll.user32.MessageBoxW(0, "".join(traceback.format_exception(kind, value, tb)), "镜迹 - 操作异常", 16)
    window.report_callback_exception = report
    App(window)
    window.mainloop()
except Exception:
    ctypes.windll.user32.MessageBoxW(0, traceback.format_exc(), "镜迹 - 启动失败", 16)
