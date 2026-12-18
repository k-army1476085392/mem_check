"""
시스템 모니터 - CPU / 메모리 사용량 실시간 확인 + 메모리 자동 회수
필요 패키지: psutil  (pip install psutil)
실행: python system_monitor.py

[메모리 회수 방식]
1) 작업 집합 정리: 각 프로그램이 당장 쓰지 않는 메모리를 RAM에서 내려놓게 함 (EmptyWorkingSet)
   - 관리자 권한이 없으면 내 계정으로 실행된 프로그램만 정리됩니다.
2) 대기 메모리(캐시) 비우기: Windows가 캐시로 잡아둔 대기 목록을 비움 (관리자 권한 필요)
3) 강제 회수: 사용률이 기준(기본 90%)을 5초 이상 넘으면 주기와 상관없이 즉시 회수
   (회수 후 쿨다운 동안은 반복하지 않음)
"""
import json
import os
import sys
import threading
import time
import tkinter as tk
from tkinter import ttk
from collections import deque

try:
    import psutil
except ImportError:
    print("psutil 패키지가 필요합니다. 다음 명령으로 설치하세요:\n  pip install psutil")
    sys.exit(1)

UPDATE_MS = 1000          # 화면 갱신 주기 (밀리초)
HISTORY = 60              # 그래프에 표시할 기록 개수 (초)
# 실행 파일(.exe)로 실행할 때는 exe가 있는 폴더, 스크립트로 실행할 때는 .py가 있는 폴더
IS_FROZEN = getattr(sys, "frozen", False)
APP_DIR = os.path.dirname(sys.executable if IS_FROZEN else os.path.abspath(__file__))
SETTINGS_FILE = os.path.join(APP_DIR, "monitor_settings.json")

BG = "#1e1f24"
PANEL = "#2a2c33"
TEXT = "#e8e8ea"
SUBTEXT = "#9a9ca5"
GRID = "#3a3c44"
CPU_COLOR = "#4f9cf9"
MEM_COLOR = "#3ecf8e"
WARN_COLOR = "#f5a623"
DANGER_COLOR = "#ef5350"
FONT = "Malgun Gothic"

IS_WIN = sys.platform == "win32"


# ──────────────────────────── Windows 메모리 회수 ────────────────────────────
if IS_WIN:
    import ctypes
    from ctypes import wintypes

    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    psapi = ctypes.WinDLL("psapi", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
    ntdll = ctypes.WinDLL("ntdll")
    shell32 = ctypes.WinDLL("shell32")

    kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    kernel32.OpenProcess.restype = wintypes.HANDLE
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.EmptyWorkingSet.argtypes = [wintypes.HANDLE]
    psapi.EmptyWorkingSet.restype = wintypes.BOOL

    class LUID(ctypes.Structure):
        _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

    class LUID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

    class TOKEN_PRIVILEGES(ctypes.Structure):
        _fields_ = [("PrivilegeCount", wintypes.DWORD),
                    ("Privileges", LUID_AND_ATTRIBUTES * 1)]

    advapi32.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD,
                                          ctypes.POINTER(wintypes.HANDLE)]
    advapi32.LookupPrivilegeValueW.argtypes = [wintypes.LPCWSTR, wintypes.LPCWSTR,
                                               ctypes.POINTER(LUID)]
    advapi32.AdjustTokenPrivileges.argtypes = [wintypes.HANDLE, wintypes.BOOL,
                                               ctypes.POINTER(TOKEN_PRIVILEGES),
                                               wintypes.DWORD, ctypes.c_void_p, ctypes.c_void_p]
    ntdll.NtSetSystemInformation.argtypes = [ctypes.c_int, ctypes.c_void_p, ctypes.c_ulong]
    ntdll.NtSetSystemInformation.restype = ctypes.c_long

    PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    PROCESS_SET_QUOTA = 0x0100
    SystemMemoryListInformation = 80
    MemoryPurgeStandbyList = 4


def is_admin():
    if not IS_WIN:
        return False
    try:
        return bool(shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_privilege(name):
    """현재 프로세스 토큰에서 특정 권한을 활성화 (관리자일 때만 성공)"""
    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(kernel32.GetCurrentProcess(), 0x0020 | 0x0008,
                                     ctypes.byref(token)):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(None, name, ctypes.byref(luid)):
            return False
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = 0x00000002  # SE_PRIVILEGE_ENABLED
        ctypes.set_last_error(0)
        if not advapi32.AdjustTokenPrivileges(token, False, ctypes.byref(tp), 0, None, None):
            return False
        return ctypes.get_last_error() == 0  # 1300 = 권한 없음
    finally:
        kernel32.CloseHandle(token)


def trim_working_sets():
    """모든 프로세스의 작업 집합을 비움. (정리된 수, 실패한 수) 반환"""
    ok = fail = 0
    access = PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SET_QUOTA
    for pid in psutil.pids():
        if pid in (0, 4):
            continue
        h = kernel32.OpenProcess(access, False, pid)
        if not h:
            fail += 1
            continue
        try:
            if psapi.EmptyWorkingSet(h):
                ok += 1
            else:
                fail += 1
        finally:
            kernel32.CloseHandle(h)
    return ok, fail


def purge_standby_list():
    """대기 목록(캐시) 비우기. 성공 여부 반환 (관리자 권한 필요)"""
    if not enable_privilege("SeProfileSingleProcessPrivilege"):
        return False
    cmd = ctypes.c_int(MemoryPurgeStandbyList)
    status = ntdll.NtSetSystemInformation(SystemMemoryListInformation,
                                          ctypes.byref(cmd), ctypes.sizeof(cmd))
    return status == 0


def reclaim_memory(purge_standby):
    """메모리 회수 실행 후 결과 문자열 반환"""
    if not IS_WIN:
        return "메모리 회수는 Windows에서만 지원됩니다."
    before = psutil.virtual_memory()
    if is_admin():
        enable_privilege("SeDebugPrivilege")  # 다른 계정/서비스 프로세스도 열 수 있게
    ok, fail = trim_working_sets()
    standby_msg = ""
    if purge_standby:
        if purge_standby_list():
            standby_msg = " · 대기 메모리 비움"
        else:
            standby_msg = " · 대기 메모리 비우기 실패(관리자 권한 필요)"
    time.sleep(1.0)
    after = psutil.virtual_memory()
    freed = before.used - after.used
    freed_txt = f"{fmt_bytes(freed)} 확보" if freed > 0 else "확보량 거의 없음"
    return (f"{time.strftime('%H:%M:%S')}  {freed_txt}  "
            f"({before.percent:.0f}% → {after.percent:.0f}%, 프로그램 {ok}개 정리{standby_msg})")


# ──────────────────────────── 공통 유틸 ────────────────────────────
def fmt_bytes(n):
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024:
            return f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} PB"


def level_color(pct, base):
    if pct >= 90:
        return DANGER_COLOR
    if pct >= 70:
        return WARN_COLOR
    return base


def load_settings():
    default = {"auto": False, "interval_min": 10, "use_threshold": True,
               "threshold": 70, "purge_standby": False, "topmost": False,
               "force": True, "force_threshold": 90, "force_cooldown_min": 3}
    try:
        with open(SETTINGS_FILE, encoding="utf-8") as f:
            default.update(json.load(f))
    except Exception:
        pass
    return default


# ──────────────────────────── UI 구성 요소 ────────────────────────────
class Graph(tk.Canvas):
    """최근 HISTORY초 동안의 사용률(0~100%)을 선 그래프로 표시"""

    def __init__(self, master, color, **kw):
        super().__init__(master, bg=PANEL, highlightthickness=0, height=70, **kw)
        self.color = color
        self.data = deque([0.0] * HISTORY, maxlen=HISTORY)
        self.bind("<Configure>", lambda e: self.redraw())

    def push(self, value):
        self.data.append(value)
        self.redraw()

    def redraw(self):
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if w < 10 or h < 10:
            return
        pad = 4
        for pct in (25, 50, 75):
            y = h - pad - (h - 2 * pad) * pct / 100
            self.create_line(0, y, w, y, fill=GRID, dash=(2, 4))
        step = w / (HISTORY - 1)
        pts = []
        for i, v in enumerate(self.data):
            pts.append(i * step)
            pts.append(h - pad - (h - 2 * pad) * v / 100)
        self.create_polygon(0, h, *pts, w, h, fill=self.color, stipple="gray25", outline="")
        self.create_line(*pts, fill=self.color, width=2, smooth=True)


class Card(tk.Frame):
    def __init__(self, master, title, color):
        super().__init__(master, bg=PANEL, padx=14, pady=10)
        self.color = color
        top = tk.Frame(self, bg=PANEL)
        top.pack(fill="x")
        tk.Label(top, text=title, bg=PANEL, fg=SUBTEXT, font=(FONT, 11)).pack(side="left")
        self.value = tk.Label(top, text="--%", bg=PANEL, fg=color,
                              font=("Segoe UI", 20, "bold"))
        self.value.pack(side="right")
        self.detail = tk.Label(self, text="", bg=PANEL, fg=TEXT,
                               font=(FONT, 9), anchor="w", justify="left")
        self.detail.pack(fill="x", pady=(0, 6))
        self.graph = Graph(self, color)
        self.graph.pack(fill="both", expand=True)

    def update_value(self, pct, detail):
        self.value.config(text=f"{pct:.0f}%", fg=level_color(pct, self.color))
        self.detail.config(text=detail)
        self.graph.push(pct)


def dark_check(master, text, var, command=None):
    return tk.Checkbutton(master, text=text, variable=var, command=command,
                          bg=PANEL, fg=TEXT, selectcolor=BG, activebackground=PANEL,
                          activeforeground=TEXT, font=(FONT, 9), anchor="w",
                          highlightthickness=0)


def dark_spin(master, var, frm, to, command=None):
    return tk.Spinbox(master, from_=frm, to=to, textvariable=var, width=5,
                      command=command, bg=BG, fg=TEXT, buttonbackground=GRID,
                      insertbackground=TEXT, relief="flat", font=(FONT, 9),
                      justify="center")


# ──────────────────────────── 메인 앱 ────────────────────────────
class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("시스템 모니터" + (" (관리자)" if is_admin() else ""))
        self.geometry("560x720")
        self.minsize(460, 300)
        self.configure(bg=BG)

        s = load_settings()
        self.topmost = tk.BooleanVar(value=s["topmost"])
        self.auto = tk.BooleanVar(value=s["auto"])
        self.interval = tk.IntVar(value=s["interval_min"])
        self.use_threshold = tk.BooleanVar(value=s["use_threshold"])
        self.threshold = tk.IntVar(value=s["threshold"])
        self.purge_standby = tk.BooleanVar(value=s["purge_standby"])
        self.force = tk.BooleanVar(value=s["force"])
        self.force_threshold = tk.IntVar(value=s["force_threshold"])
        self.force_cooldown = tk.IntVar(value=s["force_cooldown_min"])
        self.attributes("-topmost", self.topmost.get())

        self.over_since = None       # 강제 회수 기준을 처음 넘은 시각
        self.last_force = 0.0        # 마지막 강제 회수 시각

        self.next_reclaim = time.time() + self.get_interval_sec()
        self.reclaiming = False
        self.reclaim_result = None   # 백그라운드 스레드가 채움

        # 헤더
        header = tk.Frame(self, bg=BG, padx=14, pady=10)
        header.pack(fill="x")
        tk.Label(header, text="시스템 모니터", bg=BG, fg=TEXT,
                 font=(FONT, 15, "bold")).pack(side="left")
        tk.Checkbutton(header, text="항상 위", variable=self.topmost,
                       command=self.on_topmost, bg=BG, fg=SUBTEXT, selectcolor=PANEL,
                       activebackground=BG, activeforeground=TEXT,
                       font=(FONT, 9), highlightthickness=0).pack(side="right")

        body = self.build_scroll_area()

        self.cpu_card = Card(body, "CPU 사용률", CPU_COLOR)
        self.cpu_card.pack(fill="x", pady=(0, 10))
        self.mem_card = Card(body, "메모리 사용률", MEM_COLOR)
        self.mem_card.pack(fill="x", pady=(0, 10))

        self.build_reclaim_panel(body)
        self.build_process_panel(body)

        # 첫 cpu_percent 호출은 0을 반환하므로 미리 한 번 호출해 둠
        psutil.cpu_percent(interval=None)
        psutil.cpu_percent(interval=None, percpu=True)
        for p in psutil.process_iter():
            try:
                p.cpu_percent(None)
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                pass

        self.tick_count = 0
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.after(UPDATE_MS, self.tick)

    # ── 스크롤 영역 ──
    def build_scroll_area(self):
        """세로 스크롤이 되는 영역을 만들고, 내용을 담을 프레임을 반환"""
        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Dark.Vertical.TScrollbar", background=GRID, troughcolor=BG,
                        bordercolor=BG, arrowcolor=SUBTEXT, lightcolor=GRID,
                        darkcolor=GRID, gripcount=0)
        style.map("Dark.Vertical.TScrollbar", background=[("active", SUBTEXT)])

        container = tk.Frame(self, bg=BG)
        container.pack(fill="both", expand=True)
        self.scroll_canvas = tk.Canvas(container, bg=BG, highlightthickness=0)
        self.vsb = ttk.Scrollbar(container, orient="vertical",
                                 command=self.scroll_canvas.yview,
                                 style="Dark.Vertical.TScrollbar")
        self.scroll_canvas.configure(yscrollcommand=self.vsb.set)
        self.scroll_canvas.pack(side="left", fill="both", expand=True)
        self.vsb_visible = False

        body = tk.Frame(self.scroll_canvas, bg=BG, padx=14)
        self.body_window = self.scroll_canvas.create_window((0, 0), window=body, anchor="nw")
        self.body = body

        body.bind("<Configure>", lambda e: self.update_scroll())
        self.scroll_canvas.bind("<Configure>", self.on_canvas_resize)

        # 마우스 휠 (Windows/macOS: MouseWheel, Linux: Button-4/5)
        self.bind_all("<MouseWheel>", self.on_mousewheel)
        self.bind_all("<Button-4>", lambda e: self.scroll_by(-1))
        self.bind_all("<Button-5>", lambda e: self.scroll_by(1))
        return body

    def on_canvas_resize(self, event):
        self.scroll_canvas.itemconfigure(self.body_window, width=event.width)
        self.update_scroll()

    def content_overflows(self):
        return self.body.winfo_reqheight() > self.scroll_canvas.winfo_height()

    def update_scroll(self):
        """내용 높이에 맞춰 스크롤 범위를 갱신하고, 다 보이면 스크롤바를 숨김"""
        self.scroll_canvas.configure(scrollregion=(0, 0, 0, self.body.winfo_reqheight()))
        need = self.content_overflows()
        if need and not self.vsb_visible:
            self.vsb.pack(side="right", fill="y", before=self.scroll_canvas)
            self.vsb_visible = True
        elif not need and self.vsb_visible:
            self.vsb.pack_forget()
            self.vsb_visible = False
            self.scroll_canvas.yview_moveto(0)

    def scroll_by(self, units):
        if self.content_overflows():
            self.scroll_canvas.yview_scroll(units, "units")

    def on_mousewheel(self, event):
        if event.delta:
            self.scroll_by(-1 * (event.delta // 120 or (1 if event.delta > 0 else -1)) * 3)

    # ── 메모리 회수 패널 ──
    def build_reclaim_panel(self, parent):
        f = tk.Frame(parent, bg=PANEL, padx=14, pady=10)
        f.pack(fill="x", pady=(0, 10))

        top = tk.Frame(f, bg=PANEL)
        top.pack(fill="x")
        tk.Label(top, text="메모리 자동 회수", bg=PANEL, fg=SUBTEXT,
                 font=(FONT, 11)).pack(side="left")
        self.now_btn = tk.Button(top, text="지금 회수", command=self.reclaim_now,
                                 bg=MEM_COLOR, fg="#10291d", activebackground="#5fe0a6",
                                 relief="flat", font=(FONT, 9, "bold"), padx=10)
        self.now_btn.pack(side="right")

        row1 = tk.Frame(f, bg=PANEL)
        row1.pack(fill="x", pady=(6, 0))
        dark_check(row1, "자동 회수 켜기", self.auto, self.on_setting_change).pack(side="left")
        tk.Label(row1, text="분마다", bg=PANEL, fg=TEXT, font=(FONT, 9), highlightthickness=0).pack(side="right")
        dark_spin(row1, self.interval, 1, 240, self.on_interval_change).pack(side="right", padx=4)
        tk.Label(row1, text="회수 주기", bg=PANEL, fg=SUBTEXT, font=(FONT, 9), highlightthickness=0).pack(side="right")

        row2 = tk.Frame(f, bg=PANEL)
        row2.pack(fill="x")
        dark_check(row2, "메모리 사용률이 다음 값 이상일 때만 회수", self.use_threshold,
                   self.on_setting_change).pack(side="left")
        tk.Label(row2, text="%", bg=PANEL, fg=TEXT, font=(FONT, 9), highlightthickness=0).pack(side="right")
        dark_spin(row2, self.threshold, 10, 99, self.on_setting_change).pack(side="right", padx=4)

        row3 = tk.Frame(f, bg=PANEL)
        row3.pack(fill="x")
        dark_check(row3, "대기 메모리(캐시)도 비우기 (관리자 권한 필요)", self.purge_standby,
                   self.on_setting_change).pack(side="left")

        # 강제 회수 설정
        tk.Frame(f, bg=GRID, height=1).pack(fill="x", pady=(8, 6))
        row_f1 = tk.Frame(f, bg=PANEL)
        row_f1.pack(fill="x")
        dark_check(row_f1, "사용률이 다음 값을 넘으면 즉시 강제 회수", self.force,
                   self.on_setting_change).pack(side="left")
        tk.Label(row_f1, text="%", bg=PANEL, fg=TEXT, font=(FONT, 9)).pack(side="right")
        dark_spin(row_f1, self.force_threshold, 50, 99,
                  self.on_setting_change).pack(side="right", padx=4)

        row_f2 = tk.Frame(f, bg=PANEL)
        row_f2.pack(fill="x")
        tk.Label(row_f2, text="    강제 회수 후 다시 하기까지 대기", bg=PANEL, fg=SUBTEXT,
                 font=(FONT, 9)).pack(side="left")
        tk.Label(row_f2, text="분", bg=PANEL, fg=TEXT, font=(FONT, 9)).pack(side="right")
        dark_spin(row_f2, self.force_cooldown, 1, 60,
                  self.on_setting_change).pack(side="right", padx=4)

        self.force_lbl = tk.Label(f, text="", bg=PANEL, fg=SUBTEXT,
                                  font=(FONT, 9), anchor="w")
        self.force_lbl.pack(fill="x", pady=(2, 0))

        if IS_WIN and not is_admin():
            row4 = tk.Frame(f, bg=PANEL)
            row4.pack(fill="x", pady=(4, 0))
            tk.Label(row4, text="※ 지금은 일반 권한이라 내 프로그램만 회수됩니다.",
                     bg=PANEL, fg=WARN_COLOR, font=(FONT, 8)).pack(side="left")
            tk.Button(row4, text="관리자 권한으로 다시 실행", command=self.relaunch_as_admin,
                      bg=GRID, fg=TEXT, activebackground=SUBTEXT, relief="flat",
                      font=(FONT, 8), padx=6).pack(side="right")

        self.countdown_lbl = tk.Label(f, text="", bg=PANEL, fg=SUBTEXT,
                                      font=(FONT, 9), anchor="w")
        self.countdown_lbl.pack(fill="x", pady=(6, 0))
        self.result_lbl = tk.Label(f, text="최근 회수: 아직 없음", bg=PANEL, fg=TEXT,
                                   font=(FONT, 9), anchor="w", justify="left",
                                   wraplength=470)
        self.result_lbl.pack(fill="x")

        # Spinbox에 직접 입력한 경우에도 반영
        self.interval.trace_add("write", lambda *a: self.on_interval_change())
        self.threshold.trace_add("write", lambda *a: self.on_setting_change())
        self.force_threshold.trace_add("write", lambda *a: self.on_setting_change())
        self.force_cooldown.trace_add("write", lambda *a: self.on_setting_change())

    # ── 프로세스 패널 ──
    def build_process_panel(self, parent):
        proc_frame = tk.Frame(parent, bg=PANEL, padx=14, pady=10)
        proc_frame.pack(fill="x", pady=(0, 14))
        tk.Label(proc_frame, text="메모리 사용 상위 프로세스", bg=PANEL, fg=SUBTEXT,
                 font=(FONT, 11)).pack(anchor="w")

        style = ttk.Style(self)
        style.theme_use("clam")
        style.configure("Treeview", background=PANEL, fieldbackground=PANEL,
                        foreground=TEXT, rowheight=22, borderwidth=0, font=(FONT, 9))
        style.configure("Treeview.Heading", background=GRID, foreground=TEXT,
                        font=(FONT, 9, "bold"), borderwidth=0)
        style.map("Treeview", background=[("selected", GRID)])

        self.tree = ttk.Treeview(proc_frame, columns=("name", "mem", "cpu"),
                                 show="headings", height=5)
        self.tree.heading("name", text="프로세스")
        self.tree.heading("mem", text="메모리")
        self.tree.heading("cpu", text="CPU")
        self.tree.column("name", width=220, anchor="w")
        self.tree.column("mem", width=100, anchor="e")
        self.tree.column("cpu", width=70, anchor="e")
        self.tree.pack(fill="x", pady=(6, 0))

    # ── 설정 처리 ──
    def safe_int(self, var, default):
        try:
            return int(var.get())
        except (tk.TclError, ValueError):
            return default

    def get_interval_sec(self):
        return max(1, min(240, self.safe_int(self.interval, 10))) * 60

    def on_interval_change(self):
        self.next_reclaim = time.time() + self.get_interval_sec()
        self.save_settings()

    def on_setting_change(self):
        if self.auto.get() and self.next_reclaim < time.time():
            self.next_reclaim = time.time() + self.get_interval_sec()
        self.save_settings()

    def on_topmost(self):
        self.attributes("-topmost", self.topmost.get())
        self.save_settings()

    def save_settings(self):
        data = {"auto": self.auto.get(),
                "interval_min": self.safe_int(self.interval, 10),
                "use_threshold": self.use_threshold.get(),
                "threshold": self.safe_int(self.threshold, 70),
                "purge_standby": self.purge_standby.get(),
                "topmost": self.topmost.get(),
                "force": self.force.get(),
                "force_threshold": self.safe_int(self.force_threshold, 90),
                "force_cooldown_min": self.safe_int(self.force_cooldown, 3)}
        try:
            with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def relaunch_as_admin(self):
        if IS_FROZEN:   # exe 자신을 관리자 권한으로 다시 실행
            params = None
        else:           # python 으로 스크립트를 다시 실행
            params = f'"{os.path.abspath(__file__)}"'
        r = shell32.ShellExecuteW(None, "runas", sys.executable, params, APP_DIR, 1)
        if r > 32:   # 성공 시 현재 창 닫기
            self.on_close()

    def on_close(self):
        self.save_settings()
        self.destroy()

    # ── 회수 실행 ──
    def reclaim_now(self, tag=""):
        if self.reclaiming:
            return False
        self.reclaiming = True
        self.now_btn.config(state="disabled", text="회수 중...")
        purge = self.purge_standby.get()

        def worker():
            try:
                self.reclaim_result = tag + reclaim_memory(purge)
            except Exception as e:
                self.reclaim_result = f"{tag}회수 중 오류: {e}"

        threading.Thread(target=worker, daemon=True).start()
        return True

    def check_force_reclaim(self, mem_pct):
        """사용률이 강제 회수 기준을 5초 이상 넘으면 즉시 회수 (쿨다운 적용)"""
        if not self.force.get():
            self.over_since = None
            self.force_lbl.config(text="강제 회수 꺼짐", fg=SUBTEXT)
            return

        limit = self.safe_int(self.force_threshold, 90)
        cooldown = max(1, self.safe_int(self.force_cooldown, 3)) * 60
        now = time.time()
        cool_left = self.last_force + cooldown - now

        if mem_pct < limit:
            self.over_since = None
            if cool_left > 0:
                m, s = divmod(int(cool_left), 60)
                self.force_lbl.config(text=f"강제 회수 대기 중 · 다시 가능까지 {m:02d}:{s:02d}",
                                      fg=SUBTEXT)
            else:
                self.force_lbl.config(text=f"감시 중 · 사용률 {limit}% 이상이면 즉시 회수",
                                      fg=SUBTEXT)
            return

        # 기준 초과 상태
        if self.over_since is None:
            self.over_since = now
        held = now - self.over_since

        if cool_left > 0:
            m, s = divmod(int(cool_left), 60)
            self.force_lbl.config(
                text=f"⚠ 사용률 {mem_pct:.0f}% (기준 {limit}%) · 대기 시간 {m:02d}:{s:02d} 후 재시도",
                fg=WARN_COLOR)
        elif held < 5:   # 순간적으로 튀는 경우는 무시
            self.force_lbl.config(text=f"⚠ 사용률 {mem_pct:.0f}% · 기준 초과 확인 중...",
                                  fg=WARN_COLOR)
        elif self.reclaim_now(tag="[강제] "):
            self.last_force = now
            self.over_since = None
            # 방금 회수했으니 주기 회수 타이머도 처음부터 다시
            self.next_reclaim = now + self.get_interval_sec()
            self.force_lbl.config(text=f"⚠ 사용률 {mem_pct:.0f}% → 강제 회수 실행",
                                  fg=DANGER_COLOR)

    def update_reclaim_state(self, mem_pct):
        # 백그라운드 회수 결과 반영
        if self.reclaim_result is not None:
            self.result_lbl.config(text="최근 회수: " + self.reclaim_result)
            self.reclaim_result = None
            self.reclaiming = False
            self.now_btn.config(state="normal", text="지금 회수")

        self.check_force_reclaim(mem_pct)

        if not self.auto.get():
            self.countdown_lbl.config(text="자동 회수 꺼짐")
            return

        remain = self.next_reclaim - time.time()
        if remain <= 0:
            self.next_reclaim = time.time() + self.get_interval_sec()
            threshold = self.safe_int(self.threshold, 70)
            if self.use_threshold.get() and mem_pct < threshold:
                self.result_lbl.config(
                    text=f"최근 확인: {time.strftime('%H:%M:%S')}  사용률 {mem_pct:.0f}% "
                         f"(기준 {threshold}% 미만이라 건너뜀)")
            else:
                self.reclaim_now()
            remain = self.get_interval_sec()

        m, sec = divmod(int(remain), 60)
        self.countdown_lbl.config(text=f"다음 자동 회수까지 {m:02d}:{sec:02d}")

    # ── 주기적 갱신 ──
    def tick(self):
        cpu = psutil.cpu_percent(interval=None)
        per_core = psutil.cpu_percent(interval=None, percpu=True)
        freq = psutil.cpu_freq()
        freq_txt = f"{freq.current / 1000:.2f} GHz  ·  " if freq and freq.current else ""
        cores_txt = f"코어 {psutil.cpu_count(logical=False)}개 / 스레드 {psutil.cpu_count()}개"
        busiest = max(per_core) if per_core else 0
        self.cpu_card.update_value(
            cpu, f"{freq_txt}{cores_txt}  ·  가장 바쁜 코어 {busiest:.0f}%")

        vm = psutil.virtual_memory()
        sw = psutil.swap_memory()
        self.mem_card.update_value(
            vm.percent,
            f"사용 {fmt_bytes(vm.used)} / 전체 {fmt_bytes(vm.total)}  ·  "
            f"여유 {fmt_bytes(vm.available)}\n"
            f"가상 메모리(페이지 파일) {fmt_bytes(sw.used)} / {fmt_bytes(sw.total)}")

        self.update_reclaim_state(vm.percent)

        if self.tick_count % 3 == 0:
            self.refresh_processes()
        self.tick_count += 1
        self.after(UPDATE_MS, self.tick)

    def refresh_processes(self):
        ncpu = psutil.cpu_count() or 1
        procs = []
        for p in psutil.process_iter(["name", "memory_info"]):
            try:
                mem = p.info["memory_info"].rss if p.info["memory_info"] else 0
                procs.append((p.info["name"] or "?", mem, p.cpu_percent(None) / ncpu))
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                continue
        procs.sort(key=lambda x: x[1], reverse=True)
        self.tree.delete(*self.tree.get_children())
        for name, mem, cpu in procs[:5]:
            self.tree.insert("", "end", values=(name, fmt_bytes(mem), f"{cpu:.1f}%"))


if __name__ == "__main__":
    App().mainloop()
