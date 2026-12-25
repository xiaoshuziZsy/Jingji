"""Windows desktop interface for Jingji."""
import csv
import json
import os
import queue
import random
import struct
import subprocess
import sys
import tempfile
import threading
import traceback
import zlib
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from tkinter.scrolledtext import ScrolledText

import forensics as core
from gap_carver import SIGNATURE, IEND, chunk

HERE = Path(__file__).resolve().parent
MODES = {"双向搜索": "both", "仅正序": "forward", "仅连续": "contiguous"}


def sample(folder):
    rng = random.Random(2026)
    rows = b"".join(b"\0" + rng.randbytes(64) for _ in range(32))
    png = (SIGNATURE + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 32, 8, 0, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(rows, 0)) + IEND)
    raw = folder / "reversed.raw"
    raw.write_bytes(png[1024:].ljust(2048, b"\0") + png[:1024])
    (folder / "original.png").write_bytes(png)
    return raw


def tests(folder):
    exe = Path(sys.executable).with_name("python.exe") if os.name == "nt" else sys.executable
    log = folder / "run.log"
    with log.open("wb") as stream:
        result = subprocess.run([str(exe), "-X", "utf8", str(HERE / "check.py")],
                                cwd=folder, stdout=stream, stderr=subprocess.STDOUT,
                                env=dict(os.environ, PYTHONUTF8="1"),
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if result.returncode:
        raise RuntimeError(f"测试未通过，请查看 {log}\n" + log.read_text(encoding="utf8", errors="replace")[-500:])
    with (folder / "timings.csv").open(newline="") as f:
        return list(csv.reader(f))[1:]


def execute(action, source, base, target, params):
    if action in ("生成样本", "登记证据", "开始恢复", "完整测试"):
        base.mkdir(parents=True, exist_ok=True)
        folder = Path(tempfile.mkdtemp(prefix="case-", dir=base))
    if action == "生成样本":
        return "样本已选中，可直接开始恢复", sample(folder), folder
    if action == "完整测试":
        return "18 组雕刻测试及命令行检查均通过", tests(folder), folder
    if action == "登记证据":
        info, _ = core.read_evidence(source)
        core.write_json(folder / "baseline.json", {"schema": 1, "evidence": info})
        return "登记完成", info, folder
    if action == "核验内容":
        info, _ = core.read_evidence(source)
        baseline = json.loads(target.read_text(encoding="utf8"))
        if baseline["schema"] != 1:
            raise ValueError("基线版本不受支持")
        same = all(info[k] == baseline["evidence"][k] for k in ("size", "sha256"))
        return "内容一致" if same else "内容不一致，请检查证据副本", info, target.parent
    if action == "复核清单":
        core.audit(source, target)
        return "复核通过，已检查清单所列文件", target, target
    block, span, gap, mode = params
    if block <= 0 or not 0 < span <= core.MAX_IMAGE or gap < 0:
        raise ValueError("块大小和片段上限须为正整数，片段上限不超过 16 MiB，间隙不能为负。")
    out = folder / "recovered"
    core.recover(source, out, block, span, gap, mode)
    manifest = json.loads((out / "manifest.json").read_text(encoding="utf8"))
    return f"已验证 {manifest['attempts']} 个候选，恢复 {len(manifest['matches'])} 个文件", manifest, out


class App:
    def __init__(self, root):
        self.root = root
        root.title("镜迹  |  数字取证与文件恢复")
        root.geometry("1000x710")
        root.minsize(860, 620)
        self.q = queue.Queue()
        self.busy = False
        self.last = None
        self.matches = []
        self.source = tk.StringVar()
        self.base = tk.StringVar(value=str(Path.home() / "JingjiResults"))
        self.status = tk.StringVar(value="初次使用可点击“生成样本”，再点击“开始恢复”。")
        self.detail = tk.StringVar()
        style = ttk.Style()
        style.theme_use("clam")
        style.configure(".", font=("Microsoft YaHei UI", 10), background="#f4f6f8", foreground="#19344b")
        style.configure("TButton", padding=(10, 6))
        style.configure("Go.TButton", background="#116c64", foreground="white")
        style.map("Go.TButton", background=[("active", "#09564e")])
        style.configure("Treeview", rowheight=29, background="white", fieldbackground="white")
        main = ttk.Frame(root, padding=18)
        main.pack(fill="both", expand=True)
        top = ttk.Frame(main)
        top.pack(fill="x")
        ttk.Label(top, text="镜迹   数字取证与文件恢复", font=("Microsoft YaHei UI", 16, "bold")).pack(side="left")
        self.buttons = []
        for title in ("完整测试", "生成样本"):
            self.button(top, title).pack(side="right", padx=4)
        for label, var, isfile in [("证据文件", self.source, True), ("输出位置", self.base, False)]:
            row = ttk.Frame(main)
            row.pack(fill="x", pady=(12, 0))
            ttk.Label(row, text=label, width=10).pack(side="left")
            ttk.Entry(row, textvariable=var, state="readonly").pack(side="left", fill="x", expand=True, padx=6)
            btn = ttk.Button(row, text="选择文件" if isfile else "选择目录",
                             command=lambda v=var, f=isfile: self.pick(v, f))
            btn.pack(side="left")
            self.buttons.append(btn)
        opts = ttk.LabelFrame(main, text=" PNG 恢复参数（字节） ", padding=10)
        opts.pack(fill="x", pady=12)
        self.mode = ttk.Combobox(opts, values=list(MODES), width=10, state="readonly")
        self.mode.current(0)
        self.mode.pack(side="left")
        self.nums = []
        for text, default in [("块大小", 512), ("单片段上限", 4096), ("间隙上限", 2048)]:
            ttk.Label(opts, text=text).pack(side="left", padx=(16, 5))
            v = tk.StringVar(value=str(default))
            self.nums.append(v)
            ttk.Entry(opts, textvariable=v, width=8).pack(side="left")
        self.button(opts, "开始恢复", "Go.TButton").pack(side="right")
        row = ttk.Frame(main)
        row.pack(fill="x")
        for name in ["登记证据", "核验内容", "复核清单"]:
            self.button(row, name).pack(side="left", padx=(0, 8))
        ttk.Button(row, text="打开结果目录", command=self.open_folder).pack(side="right")
        ttk.Label(main, textvariable=self.status, font=("Microsoft YaHei UI", 10, "bold")).pack(anchor="w", pady=(12, 4))
        self.progress = ttk.Progressbar(main, mode="indeterminate")
        self.progress.pack(fill="x", pady=(0, 10))
        self.tabs = ttk.Notebook(main)
        self.tabs.pack(fill="both", expand=True)
        results, bench, logs = [ttk.Frame(self.tabs, padding=8) for _ in range(3)]
        for page, title in zip([results, bench, logs], ["恢复结果", "性能测试", "操作记录"]):
            self.tabs.add(page, text=title)
        self.preview = ttk.Label(results, text="选择结果查看图片", anchor="center", width=25)
        self.preview.pack(side="right", fill="y")
        self.tree = self.table(results, [("文件名", 155), ("字节数", 70), ("来源区间（逻辑顺序）", 300)])
        self.tree.bind("<<TreeviewSelect>>", self.show)
        self.stats = self.table(bench, [("镜像大小 (MiB)", 150), ("耗时中位数 (ms)", 170), ("吞吐量 (MiB/s)", 170)])
        self.log = ScrolledText(logs, height=6, wrap="word", font=("Microsoft YaHei UI", 10), state="disabled")
        self.log.pack(fill="both", expand=True)
        ttk.Entry(main, textvariable=self.detail, state="readonly").pack(fill="x", pady=(10, 0))
        root.protocol("WM_DELETE_WINDOW", self.close)

    def button(self, parent, title, style="TButton"):
        b = ttk.Button(parent, text=title, style=style, command=lambda: self.run(title))
        self.buttons.append(b)
        return b

    def table(self, frame, cols):
        tree = ttk.Treeview(frame, columns=[x for x, _ in cols], show="headings", height=5)
        for name, width in cols:
            tree.heading(name, text=name)
            tree.column(name, width=width, minwidth=45)
        bar = ttk.Scrollbar(frame, command=tree.yview)
        tree.configure(yscrollcommand=bar.set)
        bar.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)
        return tree

    def clear(self):
        self.tree.delete(*self.tree.get_children())
        self.preview.configure(image="", text="选择结果查看图片")
        self.detail.set("")
        self.matches = []
        self.last = None

    def pick(self, var, isfile):
        path = filedialog.askopenfilename(title="选择证据副本") if isfile else filedialog.askdirectory()
        if path:
            var.set(path)
            if isfile:
                self.clear()
                self.status.set("证据已选中，可登记、核验或恢复。")
                self.tabs.select(0)

    def run(self, action):
        if self.busy:
            return
        src = Path(self.source.get())
        if action not in ("生成样本", "完整测试") and not src.is_file():
            messagebox.showwarning("请选择文件", "请先选择证据文件，或生成样本。")
            return
        target = None
        if action in ("核验内容", "复核清单"):
            name = "baseline.json" if action == "核验内容" else "manifest.json"
            path = filedialog.askopenfilename(title="请选择 " + name, filetypes=[(name, name), ("JSON", "*.json")])
            if not path:
                return
            target = Path(path)
            if action == "复核清单":
                if target.name != name:
                    messagebox.showwarning("文件名错误", "请选择恢复目录里的 manifest.json")
                    return
                target = target.parent
        params = None
        if action == "开始恢复":
            try:
                params = (*[int(v.get()) for v in self.nums], MODES[self.mode.get()])
            except ValueError:
                messagebox.showwarning("参数错误", "请输入整数。")
                return
            self.clear()
        base = Path(self.base.get())
        self.busy = True
        for b in self.buttons:
            b.state(["disabled"])
        self.progress.start()
        self.status.set(action + "中，请稍候…")

        def worker():
            try:
                self.q.put(execute(action, src, base, target, params))
            except Exception as exc:
                self.q.put((str(exc), traceback.format_exc(), None))
        threading.Thread(target=worker, daemon=True).start()
        self.root.after(80, self.finish, action)

    def finish(self, action):
        try:
            msg, data, folder = self.q.get_nowait()
        except queue.Empty:
            self.root.after(80, self.finish, action)
            return
        self.progress.stop()
        self.busy = False
        for b in self.buttons:
            b.state(["!disabled"])
        self.log.configure(state="normal")
        self.log.insert("end", f"{action}  {msg}\n{folder or data}\n\n")
        self.log.see("end")
        self.log.configure(state="disabled")
        if not folder:
            self.tabs.select(2)
            self.status.set("操作失败，详见操作记录")
            messagebox.showerror(action, msg)
            return
        self.status.set(msg)
        if action == "生成样本":
            self.clear()
            self.source.set(str(data))
            self.tabs.select(0)
        elif action == "完整测试":
            self.stats.delete(*self.stats.get_children())
            for row in data:
                self.stats.insert("", "end", values=row[:3])
            self.tabs.select(1)
        elif action == "开始恢复":
            self.matches = data["matches"]
            self.recovered = folder
            for i, item in enumerate(self.matches):
                ranges = " + ".join(f"[{a}, {b})" for a, b in item["ranges_logical_order"])
                self.tree.insert("", "end", iid=str(i), values=(item["file"], item["size"], ranges))
            self.tabs.select(0)
            if self.matches:
                self.tree.selection_set("0")
            else:
                self.preview.configure(text="未发现符合条件的图片")
        elif isinstance(data, dict):
            self.detail.set("证据 SHA-256   " + data["sha256"])
            self.tabs.select(2)
        else:
            self.tabs.select(2)
        self.last = folder

    def show(self, event=None):
        selected = self.tree.selection()
        if not selected:
            return
        item = self.matches[int(selected[0])]
        self.detail.set("图片 SHA-256   " + item["sha256"])
        try:
            path = self.recovered / item["file"]
            with path.open("rb") as f:
                w, h = struct.unpack(">II", f.read(24)[16:])
            if max(w, h) > 4096 or w*h > 4000000:
                raise ValueError
            img = tk.PhotoImage(file=str(path))
            scale = max(w, h)
            self.photo = img.subsample((scale+169)//170) if scale > 170 else img.zoom(max(1, 170//scale))
            self.preview.configure(image=self.photo, text="")
        except (OSError, tk.TclError, ValueError, struct.error):
            self.preview.configure(image="", text="无法预览或尺寸过大")

    def open_folder(self):
        folder = self.last or Path(self.base.get())
        if folder.is_dir():
            os.startfile(str(folder))
        else:
            messagebox.showinfo("结果目录", "完成一次操作后即可打开。")

    def close(self):
        if self.busy:
            messagebox.showinfo("任务运行中", "请等待当前操作完成。")
        else:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
