"""Shared primitives. No background service, no shell, no logging of subscriptions."""
from __future__ import annotations
import ctypes
import hashlib
import ipaddress
import json
import os
import re
import secrets
import subprocess
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path

import yaml

APP = "RouteFold"
CN = "澄路"
VERSION = "1.2.0"
VERGE_ID = "io.github.clash-verge-rev.clash-verge-rev"
LIMIT = 12 * 1024 * 1024
HIDDEN = getattr(subprocess, "CREATE_NO_WINDOW", 0)
ROOT = Path(__file__).resolve().parent


class Problem(Exception):
    """Only fixed, user-safe error messages should reach the interface."""


def require(ok, reason):
    if not ok:
        raise Problem(reason)


def display_error(exc):
    if isinstance(exc, Problem):
        return str(exc)
    if isinstance(exc, PermissionError):
        return "没有读写权限。确认使用安装 Clash Verge 的同一 Windows 账户。"
    if isinstance(exc, FileNotFoundError):
        return "找不到所需文件。请重新扫描 Clash Verge。"
    if isinstance(exc, (TimeoutError, subprocess.TimeoutExpired)):
        return "等待超时。请检查程序状态后再试。"
    if isinstance(exc, OSError):
        return "本机操作未完成。请检查文件占用、磁盘和网络连接。"
    return "处理未完成（" + type(exc).__name__ + "）。请重新扫描或恢复上一份配置。"


def named_processes(*names):
    """A single Toolhelp snapshot avoids a slow executable lookup for every PID."""
    import psutil
    from ctypes import wintypes as w
    wanted={n.casefold() for n in names}
    if os.name!="nt":
        return [p for p in psutil.process_iter(["name"]) if (p.info["name"] or "").casefold() in wanted]

    class Entry(ctypes.Structure):
        _fields_=[("size",w.DWORD),("usage",w.DWORD),("pid",w.DWORD),
                  ("heap",ctypes.c_size_t),("module",w.DWORD),("threads",w.DWORD),
                  ("ppid",w.DWORD),("priority",w.LONG),("flags",w.DWORD),
                  ("exe",w.WCHAR*260)]

    kernel=ctypes.WinDLL("kernel32",use_last_error=True)
    snapshot=kernel.CreateToolhelp32Snapshot
    snapshot.argtypes=[w.DWORD,w.DWORD];snapshot.restype=w.HANDLE
    first,following=kernel.Process32FirstW,kernel.Process32NextW
    for fn in (first,following):
        fn.argtypes=[w.HANDLE,ctypes.POINTER(Entry)];fn.restype=w.BOOL
    kernel.CloseHandle.argtypes=[w.HANDLE]
    handle=snapshot(2,0)
    require(handle and handle!=ctypes.c_void_p(-1).value,"无法获取系统进程快照，请重试。")
    result=[]
    try:
        entry=Entry();entry.size=ctypes.sizeof(Entry)
        require(first(handle,ctypes.byref(entry)),"无法核对已运行的 Clash。")
        while True:
            if entry.exe.casefold() in wanted:
                try:result.append(psutil.Process(entry.pid))
                except psutil.NoSuchProcess:pass
            if not following(handle,ctypes.byref(entry)):
                require(ctypes.get_last_error()==18,"系统进程快照不完整，请重新检查。")
                break
    finally:kernel.CloseHandle(handle)
    return result


def now():
    return time.strftime("%Y-%m-%d %H:%M:%S")


def digest(data):
    return hashlib.sha256(data).hexdigest()


def dump_json(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode()


class SafeDoc(yaml.SafeLoader):
    def __init__(self, stream):
        super().__init__(stream)
        self.depth = self.entries = self.aliases = 0

    def compose_node(self, parent, index):
        self.depth += 1
        self.entries += 1
        self.aliases += int(self.check_event(yaml.events.AliasEvent))
        require(self.depth <= 56 and self.entries <= 260000 and self.aliases <= 3500,
                "YAML 文件结构过于复杂，已停止读取。")
        try:
            return super().compose_node(parent, index)
        finally:
            self.depth -= 1


def check_tree(x, trail=None, budget=None):
    if budget is None:
        budget, trail = [480000, 3 * LIMIT], set()
    budget[0] -= 1
    if isinstance(x, str):
        budget[1] -= len(x)
    require(min(budget) >= 0, "展开后的配置过大，请精简订阅。")
    if not isinstance(x, (dict, list)):
        require(type(x) in (str, bool, int, float, type(None)), "配置包含无法处理的数据类型。")
        return
    key = id(x)
    require(key not in trail, "配置中存在循环引用。")
    trail.add(key)
    if isinstance(x, dict):
        for k, v in x.items():
            require(isinstance(k, (str, int)), "配置内存在无法处理的字段名称。")
            check_tree(k, trail, budget)
            check_tree(v, trail, budget)
    else:
        for v in x:
            check_tree(v, trail, budget)
    trail.remove(key)


# Keep subscription strings such as 'on', 'yes' and expiry dates as text.
SafeDoc.yaml_implicit_resolvers = {
    k: [(t, pat) for t, pat in v if t not in ("tag:yaml.org,2002:timestamp", "tag:yaml.org,2002:bool")]
    for k, v in yaml.SafeLoader.yaml_implicit_resolvers.items()}
SafeDoc.add_implicit_resolver("tag:yaml.org,2002:bool", re.compile("^(?:true|True|TRUE|false|False|FALSE)$"), list("TtFf"))


def load_yaml(raw: bytes):
    require(len(raw) <= LIMIT, "配置超过 12 MiB，请使用精简的 Clash 订阅。")
    try:
        data = yaml.load(raw.decode("utf-8-sig"), Loader=SafeDoc)
        check_tree(data)
        require(data is None or isinstance(data, dict), "应使用含 proxies 的 Clash YAML 配置。")
        return data or {}
    except (yaml.YAMLError, UnicodeError, RecursionError, ValueError, TypeError) as exc:
        raise Problem("无法解析 YAML，请检查格式及 UTF-8 编码。") from exc


class CleanDump(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def dump_yaml(obj):
    check_tree(obj)
    return yaml.dump(obj, Dumper=CleanDump, allow_unicode=True, sort_keys=False,
                     default_flow_style=False, width=5000).encode()


def read_bytes(file):
    with file.open("rb") as h:
        raw = h.read(LIMIT + 1)
    require(len(raw) <= LIMIT, "配置过大，请使用精简的 Clash 订阅。")
    return raw


def read_doc(file):
    return load_yaml(read_bytes(file)) if file.is_file() else {}


def safe_child(folder, leaf):
    require(isinstance(leaf, str) and re.fullmatch(r"[A-Za-z0-9_\- .\u4e00-\u9fff]{1,180}\.(?:ya?ml|js)", leaf, re.I)
            and not leaf.startswith((".", " ")), "配置引用了不支持的文件名。")
    require(not folder.is_symlink() and not getattr(folder, "is_junction", lambda: False)(),
            "请使用实际配置目录，暂不向目录链接写入。")
    f = folder / leaf
    require(not f.is_symlink() and f.resolve().parent == folder.resolve(), "配置文件必须位于指定目录。")
    return f


def atomic(file, data):
    file.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=file.parent, prefix=".routefold-", delete=False) as h:
        tmp = Path(h.name)
        try:
            h.write(data)
            h.flush()
            os.fsync(h.fileno())
        except BaseException:
            h.close()
            tmp.unlink(missing_ok=True)
            raise
    try:
        os.replace(tmp, file)
    finally:
        tmp.unlink(missing_ok=True)


def sealed(buf: bytes, decrypt=False) -> bytes:
    """Windows Data Protection API, bound to this account, UI forbidden."""
    from ctypes import wintypes as w

    class Blob(ctypes.Structure):
        _fields_ = [("size", w.DWORD), ("ptr", ctypes.c_void_p)]

    require(os.name == "nt", "加密保管仅可在 Windows 使用。")
    mem = ctypes.create_string_buffer(buf)
    inp = Blob(len(buf), ctypes.addressof(mem))
    out = Blob()
    fun = ctypes.windll.crypt32.CryptUnprotectData if decrypt else ctypes.windll.crypt32.CryptProtectData
    require(fun(ctypes.byref(inp), None, None, None, None, 1, ctypes.byref(out)),
            "Windows 账户无法打开或保存加密资料。请确认仍为原用户。")
    try:
        return ctypes.string_at(out.ptr, out.size)
    finally:
        ctypes.windll.kernel32.LocalFree(ctypes.c_void_p(out.ptr))


def persist(file, obj):
    atomic(file, sealed(dump_json(obj)))


def recover(file, default=None):
    if not file.is_file():
        return default
    try:
        return json.loads(sealed(file.read_bytes(), True))
    except (ValueError, UnicodeError):
        raise Problem("本机存档格式损坏，请保留备份。") from None


def short_id(prefix):
    return prefix + secrets.token_hex(6)


def title(text, limit=60):
    s = str(text or "").strip()
    if re.search(r"(?i)(://|authorization\s*[:=]|token=|@.+[.]\w+\b|[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})", s):
        return "隐藏名称"
    return "".join(c for c in s if c.isprintable())[:limit]


def hostname(value, allow_ip=False):
    s = str(value).strip().lower().rstrip(".")
    try:
        ip = ipaddress.ip_address(s)
        require(allow_ip and not ip.is_multicast and not ip.is_unspecified,
                "请填写有效的域名，不含协议、端口和路径。")
        return str(ip)
    except ValueError:
        pass
    try:
        s = s.encode("idna").decode("ascii")
    except UnicodeError:
        raise Problem("无法识别域名。") from None
    require(1 < len(s) <= 253 and "." in s and not s.endswith((".local", ".localhost"))
            and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", a) for a in s.split("."))
            and not s.rsplit(".", 1)[-1].isdigit(), "请填写完整域名，例如 api.example.com。")
    return s


@dataclass(frozen=True)
class Paths:
    home: Path
    state: Path
    install: Path

    @property
    def profiles(self):
        return self.home / "profiles"

    @property
    def index(self):
        return self.home / "profiles.yaml"

    @property
    def settings(self):
        return self.home / "verge.yaml"

    @property
    def config(self):
        return self.home / "config.yaml"

    @property
    def runtime(self):
        return self.home / "clash-verge.yaml"

    @property
    def exe(self):
        return self.install / "clash-verge.exe"

    @property
    def core(self):
        return self.install / "verge-mihomo.exe"

    @property
    def history(self):
        return self.state / "revisions"

    @property
    def profile_source(self):
        return self.state / "sources.dpapi"

    @property
    def preferred(self):
        return self.state / "preferences.dpapi"

    @property
    def captures(self):
        return self.state / "card-receipts.dpapi"

    @property
    def global_receipt(self):
        return self.state / "network-settings.dpapi"

