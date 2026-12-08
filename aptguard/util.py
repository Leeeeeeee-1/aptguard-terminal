# -*- coding: utf-8 -*-
"""APTGuard 通用工具函数: 命令执行、编码处理、XML解析、特征判断等"""
import difflib
import hashlib
import ipaddress
import json
import math
import os
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import xml.etree.ElementTree as ET

IS_WINDOWS = platform.system() == "Windows"

if IS_WINDOWS:
    import ctypes

CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0

# 常见可疑目录特征(小写, 含分隔符)
SUSPICIOUS_DIR_TOKENS = (
    "\\temp\\", "\\tmp\\", "\\appdata\\local\\temp\\", "\\appdata\\roaming\\",
    "\\appdata\\local\\", "\\programdata\\", "\\users\\public\\",
    "\\downloads\\", "\\perflogs\\", "\\windows\\tasks\\", "\\windows\\tracing\\",
)
# 进程伪装常见目标
CRITICAL_SYSTEM_NAMES = [
    "svchost.exe", "csrss.exe", "lsass.exe", "services.exe", "smss.exe",
    "winlogon.exe", "wininit.exe", "taskhost.exe", "taskhostw.exe",
    "taskmgr.exe", "explorer.exe", "rundll32.exe", "dllhost.exe",
    "conhost.exe", "dwm.exe", "spoolsv.exe", "lsaiso.exe", "sihost.exe",
]


def is_admin():
    """当前进程是否具有管理员权限"""
    if not IS_WINDOWS:
        return os.geteuid() == 0
    try:
        return int(ctypes.windll.shell32.IsUserAnAdmin()) == 1
    except Exception:
        return False


def _hidden_window_kwargs():
    """Windows 下隐藏子进程窗口, 避免采集时弹黑框"""
    if not IS_WINDOWS:
        return {}
    try:
        si = subprocess.STARTUPINFO()
        si.dwFlags |= subprocess.STARTF_USESHOWWINDOW
        si.wShowWindow = 0  # SW_HIDE
        return {"startupinfo": si, "creationflags": CREATE_NO_WINDOW}
    except Exception:
        return {}


def decode_smart(data):
    """智能解码命令输出/Windows文本: 支持BOM(UTF-8/UTF-16)与中文Windows GBK。"""
    if isinstance(data, str):
        return data
    if not data:
        return ""
    # BOM优先, 避免UTF-8错误地把UTF-16 NUL字节当正常字符
    if data.startswith(b"\xef\xbb\xbf"):
        return data.decode("utf-8-sig", "replace")
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        return data.decode("utf-16", "replace")
    # 无BOM UTF-16启发式: 前128字节含大量NUL
    head = data[:128]
    if head and head.count(b"\x00") >= max(4, len(head) // 4):
        # 根据NUL落在偶数/奇数字节判断大小端(ASCII字符在UTF-16中必有一个00字节)
        even_zero = sum(1 for i in range(0, len(head), 2) if head[i] == 0)
        odd_zero = sum(1 for i in range(1, len(head), 2) if head[i] == 0)
        order = ("utf-16-be", "utf-16-le") if even_zero > odd_zero else ("utf-16-le", "utf-16-be")
        for enc in order:
            try:
                text = data.decode(enc)
                bad = (text.count("\x00") + text.count("\ufffd")) / max(1, len(text))
                if bad < 0.1:
                    return text
            except UnicodeDecodeError:
                pass
    for enc in ("utf-8", "gbk", "cp437"):
        try:
            return data.decode(enc)
        except (UnicodeDecodeError, LookupError):
            pass
    return data.decode("utf-8", "replace")


def read_text_smart(path):
    """按BOM/GBK/UTF-8智能读取文本文件(如Windows hosts)。"""
    with open(path, "rb") as fh:
        return decode_smart(fh.read())


def run_cmd(cmd, timeout=30):
    """执行外部命令, 返回 (returncode, stdout文本)。cmd 为参数列表。"""
    args = list(cmd) if not isinstance(cmd, (list, tuple)) else cmd
    try:
        proc = subprocess.Popen(
            args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            stdin=subprocess.DEVNULL, **_hidden_window_kwargs())
    except FileNotFoundError:
        return -1, ""
    except Exception:
        return -3, ""
    try:
        out, err = proc.communicate(timeout=timeout)
        text = decode_smart(out)
        if proc.returncode != 0 and err:
            text += "\n[stderr] " + decode_smart(err)  # 失败时保留诊断信息
        return proc.returncode, text
    except subprocess.TimeoutExpired:
        try:
            proc.kill()
            out, err = proc.communicate(timeout=3)
        except Exception:
            out, err = b"", b""
        text = decode_smart(out or b"")
        if err:
            text += "\n[stderr] " + decode_smart(err)
        return -2, text


def run_ps(script, timeout=40):
    """执行 PowerShell 命令(所有 Windows 自带, Win7 为 PS2.0)"""
    return run_cmd(["powershell", "-NoProfile", "-NonInteractive",
                    "-ExecutionPolicy", "Bypass", "-Command", script], timeout)


# ---------------------------------------------------------------- 时间/格式
def now_ts():
    return time.time()


def fmt_ts(ts):
    try:
        return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(float(ts)))
    except Exception:
        return ""


def fmt_iso(iso):
    """wevtutil 的 ISO 时间转短格式"""
    if not iso:
        return ""
    try:
        t = iso.split(".")[0]
        return t.replace("T", " ")
    except Exception:
        return iso


def human_bytes(n):
    try:
        n = float(n)
    except Exception:
        return str(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return ("%.0f%s" if unit == "B" else "%.1f%s") % (n, unit)
        n /= 1024.0
    return "%dB" % n


# ---------------------------------------------------------------- 特征判断
def entropy(text):
    """字符串香农熵(0~8, 越高越随机)"""
    if not text:
        return 0.0
    freq = {}
    for ch in text:
        freq[ch] = freq.get(ch, 0) + 1
    total = float(len(text))
    e = 0.0
    for c in freq.values():
        p = c / total
        e -= p * math.log(p, 2)
    return round(e, 3)


def is_private_ip(ip):
    try:
        return ipaddress.ip_address(str(ip)).is_private
    except Exception:
        return False


def is_multicast_or_broadcast(ip):
    try:
        a = ipaddress.ip_address(str(ip))
        return a.is_multicast or a.is_reserved
    except Exception:
        return False


def domain_suffix_match(domain, suffixes):
    """域名精确或后缀匹配(忽略大小写)"""
    d = (domain or "").lower().rstrip(".")
    for s in suffixes or []:
        s = str(s).lower().rstrip(".")
        if d == s or d.endswith("." + s):
            return s
    return None


def looks_mimic(name):
    """检测进程名是否伪装系统关键进程(数字替换或高相似), 返回被模仿名或空"""
    if not name:
        return ""
    n = os.path.basename(str(name)).lower().strip()
    if n in CRITICAL_SYSTEM_NAMES:
        return ""
    # 0/o 1/l/i 5/s 常见替换混淆, 如 svch0st.exe
    normalized = (n.replace("0", "o").replace("1", "l")
                  .replace("5", "s").replace("4", "a"))
    for target in CRITICAL_SYSTEM_NAMES:
        tn = target.replace("0", "o").replace("1", "l").replace("5", "s")
        if normalized == tn:
            return target
    best, best_ratio = "", 0.0
    for target in CRITICAL_SYSTEM_NAMES:
        r = difflib.SequenceMatcher(None, n, target).ratio()
        if r > best_ratio:
            best, best_ratio = target, r
    if best_ratio >= 0.82:
        return best
    return ""


def looks_masquerade(name, path):
    """精确系统进程名但位于非常规目录 → 判定为伪装( attacker 把恶意exe直接命名svchost.exe)。
    返回被模仿名或空。合法系统进程必须在 System32/SysWOW64 下。"""
    n = str(name or "").lower().strip().replace("\\", "/").rsplit("/", 1)[-1]
    if n not in CRITICAL_SYSTEM_NAMES:
        return ""
    p = str(path or "").lower().replace("/", "\\")
    if not p:
        return ""  # 无路径信息时不误判
    # 合法系统目录: 不放行整个 C:\Windows，根目录下的同名 exe 常是伪装载荷。
    for prefix in ("c:\\windows\\system32\\", "c:\\windows\\syswow64\\",
                   "%systemroot%\\system32\\"):
        if p.startswith(prefix):
            return ""
    return n  # 精确系统名却在Temp/AppData/下载目录 → 伪装


def parse_command_path(data):
    """从启动项数据中提取第一个可执行文件路径"""
    if not data:
        return ""
    data = str(data)
    m = re.search(r'[A-Za-z]:\\[^"<>|?*\n]*?\.([eE][xX][eE]|[sS][cC][rR]|[dD][lL][lL]|[bB][aA][tT]|[cC][mM][dD]|[pP][sS]1|[vV][bB][sS]|[jJ][sS]|[hH][tT][aA])', data)
    if m:
        return m.group(0)
    m = re.search(r'"([^"]+)"', data)
    return m.group(1) if m else ""


def path_is_suspicious(path):
    """路径是否位于常见落盘目录"""
    if not path:
        return False
    p = str(path).lower().replace("/", "\\")
    return any(tok in p for tok in SUSPICIOUS_DIR_TOKENS)


def short_hash(text, n=10):
    return hashlib.md5(str(text).encode("utf-8", "replace")).hexdigest()[:n]


# ---------------------------------------------------------------- JSON
def load_json(path, default=None):
    """读取JSON: 兼容UTF-8 BOM与Win7记事本ANSI(GBK), 不再静默吞掉配置。
    解析成功后若原文件非UTF-8, 备份为 .bak 并回写UTF-8。"""
    try:
        with open(path, "r", encoding="utf-8-sig") as fh:
            return json.load(fh)
    except FileNotFoundError:
        return default
    except UnicodeDecodeError:
        try:
            with open(path, "r", encoding="gbk") as fh:
                data = json.load(fh)
            try:
                shutil.copy2(path, str(path) + ".bak")
                atomic_write_text(path, json.dumps(data, ensure_ascii=False, indent=2))
            except Exception:
                pass
            print("[!] %s 为ANSI/GBK编码, 已读取并备份后回写UTF-8" % path, file=sys.stderr)
            return data
        except Exception as e:
            print("[!] %s 解析失败: %s (使用默认值)" % (path, e), file=sys.stderr)
            return default
    except Exception as e:
        print("[!] %s 解析失败: %s (使用默认值)" % (path, e), file=sys.stderr)
        return default


def atomic_write_text(path, text, encoding="utf-8"):
    """同目录安全临时文件 + os.replace, 避免固定.tmp被预占/符号链接攻击,
    同时保证审计/清单写入崩溃时不会留下半截JSON。"""
    path = str(path)
    folder = os.path.dirname(path) or "."
    fd, tmp = tempfile.mkstemp(prefix=".aptguard-", suffix=".tmp", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding=encoding) as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    finally:
        try:
            if os.path.exists(tmp):
                os.unlink(tmp)
        except Exception:
            pass


def save_json(path, obj):
    try:
        atomic_write_text(path, json.dumps(obj, ensure_ascii=False, indent=2))
        return True
    except Exception:
        return False


def safe_jsonable(obj):
    """把 set/Counter/bytes 等转为可 JSON 序列化结构"""
    if isinstance(obj, dict):
        return {str(k): safe_jsonable(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [safe_jsonable(v) for v in obj]
    if isinstance(obj, (set, frozenset)):
        return sorted(str(v) for v in obj)
    if isinstance(obj, bytes):
        return obj.decode("utf-8", "replace")
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return 0
    return obj


# ---------------------------------------------------------------- Windows 事件XML
def split_xml_events(text):
    """wevtutil /f:xml 输出为多段 <Event>, 逐段解析"""
    if not text:
        return
    for chunk in text.split("</Event>"):
        i = chunk.find("<Event")
        if i < 0:
            continue
        xml = chunk[i:].rstrip() + "</Event>"
        try:
            yield ET.fromstring(xml)
        except ET.ParseError:
            continue


def evt_field(el, name):
    """取 EventData 中指定 Name 字段文本"""
    try:
        node = el.find(".//{*}EventData/{*}Data[@Name='%s']" % name)
        if node is not None and node.text:
            return node.text.strip()
    except Exception:
        pass
    return ""


def evt_time(el):
    try:
        tc = el.find("{*}System/{*}TimeCreated")
        if tc is not None:
            return fmt_iso(tc.get("SystemTime", ""))
    except Exception:
        pass
    return ""


def evt_id(el):
    try:
        e = el.find("{*}System/{*}EventID")
        if e is not None and e.text:
            return int(e.text.strip())
    except Exception:
        pass
    return 0


class Cache(object):
    """简单线程安全TTL缓存"""

    def __init__(self):
        self._data = {}
        self._lock = threading.Lock()

    def get(self, key):
        with self._lock:
            item = self._data.get(key)
            if item and item[0] > time.time():
                return item[1]
        return None

    def set(self, key, value, ttl=5.0):
        with self._lock:
            self._data[key] = (time.time() + ttl, value)

    def clear(self):
        with self._lock:
            self._data.clear()
