"""Exercise the actual Tk event loop without opening user files."""
import time
from unittest.mock import patch
from desktop import App, tk, tempfile, Path, filedialog, messagebox


def smoke():
    root = tk.Tk()
    root.withdraw()
    app = App(root)
    errors = []
    root.report_callback_exception = lambda *args: errors.append(str(args[1]))

    def run(action, target=None):
        with patch.object(filedialog, "askopenfilename", return_value=str(target)):
            next(b for b in app.buttons if b.cget("text") == action).invoke()
            deadline = time.monotonic() + 60
            while app.busy and not errors and time.monotonic() < deadline:
                root.update()
                time.sleep(.02)
            root.update()
            assert not errors and not app.busy, errors
            print(action, app.status.get())

    with tempfile.TemporaryDirectory() as temp, patch.object(messagebox, "showerror", side_effect=lambda *a: errors.append(a)), patch.object(messagebox, "showwarning", side_effect=lambda *a: errors.append(a)):
        app.base.set(temp)
        run("生成样本")
        original = (app.last / "original.png").read_bytes()
        run("登记证据")
        baseline = app.last / "baseline.json"
        run("核验内容", baseline)
        assert app.status.get() == "内容一致"
        app.mode.current(2)
        run("开始恢复")
        assert not app.matches
        app.mode.current(0)
        run("开始恢复")
        assert len(app.matches) == 1 and app.photo.width() > 0
        assert (app.last / "candidate_0001.png").read_bytes() == original
        run("复核清单", app.last / "manifest.json")
        run("完整测试")
        assert len(app.stats.get_children()) == 3
    root.destroy()


if __name__ == "__main__":
    smoke()
