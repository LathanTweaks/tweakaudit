"""Native desktop interface; all scans use the same read-only analysis as the CLI."""

from __future__ import annotations

import queue
import sys
import threading
import tkinter as tk
from functools import partial
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

from . import __version__, regfile
from .output import protect_inputs
from .report import highest, json_report, sarif_report, text_report
from .scan import FileReport, discover, read_text, scan_file
from .undo import UndoError, WindowsRegistry, build_undo, undo_comments

FILE_TYPES = [
    ("Windows tweak files", "*.reg *.ps1 *.psm1 *.bat *.cmd"),
    ("All files", "*"),
]


def scan_paths(paths: list[Path]) -> list[FileReport]:
    """Shared, testable scan flow independent of the display."""
    missing = [path for path in paths if not path.exists()]
    if missing:
        raise ValueError(f"No such file or folder: {missing[0]}")
    files = discover(paths)
    if not files:
        raise ValueError("No .reg, .ps1, .psm1, .bat or .cmd files found.")
    return [scan_file(path) for path in files]


def summary(reports: list[FileReport]) -> str:
    failed = sum(report.error is not None for report in reports)
    top = highest(reports)
    return (
        f"{len(reports) - failed} checked   |   {failed} failed   |   "
        f"Highest recognized risk: {top.upper() if top else 'None found (not a safety guarantee)'}"
    )


def export_report(output: Path, reports: list[FileReport], kind: str) -> None:
    protect_inputs(output, [Path(report.path) for report in reports])
    if kind == "text":
        content = text_report(reports, "info")
    elif kind == "json":
        content = json_report(reports)
    elif kind == "sarif":
        content = sarif_report(reports)
    else:
        raise ValueError("Unknown report format")
    output.write_text(content, encoding="utf-8")


class Desktop:
    def __init__(self, root: tk.Tk) -> None:
        self.root = root
        self.paths: list[Path] = []
        self.reports: list[FileReport] = []
        self.results: queue.Queue[tuple[int, list[FileReport] | Exception]] = queue.Queue()
        self.revision = 0
        self.busy = False
        root.title(f"TweakAudit {__version__}")
        root.geometry("980x720")
        root.minsize(760, 560)
        style = ttk.Style(root)
        style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"))
        style.configure("Section.TLabel", font=("Segoe UI", 11, "bold"))
        style.configure("Primary.TButton", padding=(13, 7))
        outer = ttk.Frame(root, padding=20)
        outer.pack(fill="both", expand=True)
        ttk.Label(outer, text="TweakAudit", style="Title.TLabel").pack(anchor="w")
        ttk.Label(outer, text="Inspect Windows tweak scripts before running them. Nothing is executed.").pack(
            anchor="w", pady=(0, 14)
        )
        ttk.Label(outer, text="1   Choose files or folders", style="Section.TLabel").pack(anchor="w")
        pick = ttk.Frame(outer)
        pick.pack(fill="x", pady=6)
        self.listbox = tk.Listbox(pick, height=4, selectmode="extended")
        scrollbar = ttk.Scrollbar(pick, command=self.listbox.yview)
        self.listbox.configure(yscrollcommand=scrollbar.set)
        self.listbox.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")
        actions = ttk.Frame(outer)
        actions.pack(fill="x", pady=(0, 14))
        self.buttons = [
            ttk.Button(actions, text="Add files…", command=self.add_files),
            ttk.Button(actions, text="Add folder…", command=self.add_folder),
            ttk.Button(actions, text="Remove selected", command=self.remove_selected),
            ttk.Button(actions, text="Clear", command=self.clear),
        ]
        for button in self.buttons:
            button.pack(side="left", padx=(0, 6))
        self.scan_button = ttk.Button(actions, text="Scan", style="Primary.TButton", command=self.scan)
        self.scan_button.pack(side="right")
        ttk.Label(outer, text="2   Review findings", style="Section.TLabel").pack(anchor="w")
        self.status = tk.StringVar(value="Choose a file or folder, then Scan.")
        self.status_label = ttk.Label(outer, textvariable=self.status, wraplength=900)
        self.status_label.pack(anchor="w", pady=5)
        self.include_info = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            outer, text="Include informational findings", variable=self.include_info, command=self.refresh
        ).pack(anchor="w")
        panel = ttk.Frame(outer)
        panel.pack(fill="both", expand=True, pady=(3, 9))
        self.report = tk.Text(panel, wrap="word", state="disabled", padx=10, pady=10, font=("Consolas", 10))
        report_scroll = ttk.Scrollbar(panel, command=self.report.yview)
        self.report.configure(yscrollcommand=report_scroll.set)
        self.report.pack(side="left", fill="both", expand=True)
        report_scroll.pack(side="right", fill="y")
        self.report.tag_configure("critical", foreground="#A61B1B")
        self.report.tag_configure("high", foreground="#A04412")
        footer = ttk.Frame(outer)
        footer.pack(fill="x")
        self.export_buttons: list[ttk.Button] = []
        for label, kind, extension in (
            ("Save text", "text", ".txt"),
            ("Save JSON", "json", ".json"),
            ("Save SARIF", "sarif", ".sarif"),
        ):
            button = ttk.Button(
                footer,
                text=label,
                command=partial(self.save, kind, extension),
                state="disabled",
            )
            button.pack(side="left", padx=(0, 6))
            self.export_buttons.append(button)
        self.undo_button = ttk.Button(footer, text="Make registry backup…", command=self.undo)
        self.undo_button.pack(side="left", padx=(8, 0))
        ttk.Label(footer, text="No findings ≠ a safe script.").pack(side="right")
        self.update_controls()

    def update_controls(self) -> None:
        for button in self.buttons:
            button.configure(state="disabled" if self.busy else "normal")
        self.scan_button.configure(state="normal" if self.paths and not self.busy else "disabled")
        for button in self.export_buttons:
            button.configure(state="normal" if self.reports and not self.busy else "disabled")
        self.undo_button.configure(
            state="normal" if sys.platform == "win32" and self.reports and not self.busy else "disabled"
        )

    def invalidate(self) -> None:
        self.revision += 1
        self.reports = []
        self.refresh()
        self.status.set("Inputs changed. Scan again before saving results.")
        self.update_controls()

    def add(self, paths: list[str]) -> None:
        changed = False
        for path in map(Path, paths):
            if path not in self.paths:
                self.paths.append(path)
                self.listbox.insert("end", str(path))
                changed = True
        if changed:
            self.invalidate()

    def add_files(self) -> None:
        self.add(
            list(
                filedialog.askopenfilenames(
                    parent=self.root, title="Choose tweak scripts", filetypes=FILE_TYPES
                )
            )
        )

    def add_folder(self) -> None:
        folder = filedialog.askdirectory(parent=self.root, title="Choose a folder to inspect")
        if folder:
            self.add([folder])

    def remove_selected(self) -> None:
        selected = self.listbox.curselection()  # type: ignore[no-untyped-call]
        for index in reversed(selected):
            del self.paths[index]
            self.listbox.delete(index)
        if selected:
            self.invalidate()

    def clear(self) -> None:
        if self.paths:
            self.paths.clear()
            self.listbox.delete(0, "end")
            self.invalidate()

    def scan(self) -> None:
        if self.busy or not self.paths:
            return
        selected = self.paths.copy()
        revision = self.revision
        self.busy = True
        self.reports = []
        self.refresh()
        self.status.set("Reading scripts without executing them…")
        self.update_controls()

        def work() -> None:
            try:
                self.results.put((revision, scan_paths(selected)))
            except Exception as exc:
                self.results.put((revision, exc))

        threading.Thread(target=work, daemon=True).start()
        self.root.after(70, self.poll)

    def poll(self) -> None:
        try:
            revision, result = self.results.get_nowait()
        except queue.Empty:
            self.root.after(70, self.poll)
            return
        self.busy = False
        if revision != self.revision:
            self.status.set("Inputs changed during scanning. Scan again before saving results.")
            self.update_controls()
            return
        if isinstance(result, Exception):
            self.status.set(f"Scan could not finish: {result}")
        else:
            self.reports = result
            self.status.set(summary(result))
            self.refresh()
        self.update_controls()

    def refresh(self) -> None:
        self.report.configure(state="normal")
        self.report.delete("1.0", "end")
        if self.reports:
            for line in text_report(self.reports, "info" if self.include_info.get() else "low").splitlines():
                tag = (
                    "critical"
                    if line.strip().startswith("CRITICAL")
                    else "high"
                    if line.strip().startswith("HIGH")
                    else ""
                )
                self.report.insert("end", line + "\n", tag)
        self.report.configure(state="disabled")

    def undo(self) -> None:
        if self.busy or not self.reports or sys.platform != "win32":
            return
        source = filedialog.askopenfilename(
            parent=self.root, title="Choose a registry tweak", filetypes=[("Registry file", "*.reg")]
        )
        if not source:
            return
        output = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save undo file (does not change registry)",
            initialfile=f"{Path(source).stem}.undo.reg",
            defaultextension=".reg",
        )
        if not output:
            return
        try:
            source_path, output_path = Path(source), Path(output)
            protect_inputs(output_path, [source_path])
            if output_path.exists():
                raise ValueError("Choose a new filename to avoid replacing a previous backup.")
            parsed = regfile.parse(read_text(source_path))
            ops = build_undo(parsed.ops, WindowsRegistry())
            with output_path.open("xb") as file:
                file.write(regfile.dump_bytes(ops, undo_comments(source_path.name)))
        except (OSError, ValueError, regfile.RegFileError, UndoError) as exc:
            messagebox.showerror("Could not make undo file", str(exc), parent=self.root)
        else:
            self.status.set(f"Undo file saved: {output}. Registry was not changed.")

    def save(self, kind: str, extension: str) -> None:
        if self.busy or not self.reports:
            return
        output = filedialog.asksaveasfilename(
            parent=self.root,
            title="Save report",
            defaultextension=extension,
            initialfile=f"tweakaudit{extension}",
        )
        if output:
            try:
                protect_inputs(Path(output), discover(self.paths))
                export_report(Path(output), self.reports, kind)
            except (OSError, ValueError) as exc:
                messagebox.showerror("Could not save report", str(exc), parent=self.root)
            else:
                self.status.set(f"Report saved: {output}")


def main() -> int:
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        print(f"TweakAudit desktop could not open: {exc}. Use the tweakaudit CLI instead.", file=sys.stderr)
        return 2
    Desktop(root)
    root.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
