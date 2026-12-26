"""Clash Verge Rev 2.6.0 handoff. No edits to an open profile index or to a running core.

The only IPC request to the application is its documented scheme passed to its
own executable. The single-use, in-memory data channel is local to that process.
"""
from __future__ import annotations

import ctypes
import os
import secrets
import socket
import subprocess
import time
from pathlib import Path
from urllib.parse import quote

import psutil

from base import (HIDDEN, LIMIT, VERGE_ID, Problem, digest, read_bytes, read_doc,
                  require, safe_child, title, named_processes)
from native import active_clash, commit, lock, recheck, unchanged
from records import bind, duplicate, fingerprint, forget, remember

TTL = 25
ACK_SECONDS = 15
NO_CONFIRMATION = ("Clash 已接收快照，但尚未核实新卡。请先重读「配置与恢复」或查看 Clash 订阅页，"
                   "不要重复添加。澄路不会自动重试或切卡。")


def version(exe):
    """Check the executable resource without starting another application."""
    dll = ctypes.windll.version
    sz = dll.GetFileVersionInfoSizeW(str(exe), None)
    if not 0 < sz <= 2**20:
        return ()
    data = ctypes.create_string_buffer(sz)
    addr, length = ctypes.c_void_p(), ctypes.c_uint()
    if (not dll.GetFileVersionInfoW(str(exe), 0, sz, data)
            or not dll.VerQueryValueW(data, "\\", ctypes.byref(addr), ctypes.byref(length))
            or not addr.value or length.value < 16):
        return ()
    fixed = ctypes.cast(addr, ctypes.POINTER(ctypes.c_uint32))
    if fixed[0] != 0xFEEF04BD:
        return ()
    return fixed[2] >> 16, fixed[2] & 65535, fixed[3] >> 16


def native_process(paths):
    require(os.name=="nt" and paths.exe.is_file() and version(paths.exe)==(2,6,0),
            "当前仅验证 Clash Verge Rev 2.6.0 的运行中导入。可改为导出本地 YAML。")
    require(paths.home.resolve()==(Path(os.environ["APPDATA"])/VERGE_ID).resolve()
            and not paths.home.is_symlink() and not paths.home.is_junction()
            and not paths.index.is_symlink() and not paths.profiles.is_symlink() and not paths.profiles.is_junction(),
            "无法核对 Clash 标准目录，请使用本地 YAML。")
    running=named_processes("clash-verge.exe")
    require(len(running)==1,"需要唯一运行中的 Clash Verge 窗口或托盘进程。请重读或使用本地 YAML。")
    proc=running[0]
    try:
        require(Path(proc.exe()).samefile(paths.exe) and proc.is_running(),
                "运行中的 Clash 与安装路径不符，已停止。")
        # Record creation time as part of the psutil identity before handing off.
        proc.create_time()
    except (OSError,psutil.Error):
        raise Problem("无法核对 Clash 进程，请重读或使用本地 YAML。") from None
    return proc


def delivery(view):
    if not view.current:
        if any(c.get("type") in ("local","remote") for c in view.cards.values()):
            return "file","已有卡片但尚未选中。请先在 Clash 选好原卡，再重读。"
        return "first","没有已选订阅。第一张卡可能自动生效，须单独确认。"
    if not active_clash():
        return "local","Clash 已退出。仅在本机新增一张本地卡，不启动程序。"
    try:
        native_process(view.paths)
    except Problem as exc:
        return "file",str(exc)
    return "live","通过运行中的 Clash 新增本机快照，无需退出。"


def install_link(name,url):
    # The native decoder consumes the rest of the string following &url=.
    return "clash://install-config?name="+quote(name,safe="")+"&url="+quote(url,safe="")


def dispatch(paths,client,link):
    require(client.is_running(),"Clash 已退出，请重读。未启动新的主实例。")
    # Address the already verified executable, never an arbitrary scheme handler or shell.
    proc=subprocess.Popen([str(paths.exe),link],cwd=paths.install,close_fds=True,
                          stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
                          stderr=subprocess.DEVNULL,creationflags=HIDDEN)
    return proc


def owns_socket(client,peer,local):
    """The URL alone (visible locally) never authorizes receiving node material."""
    try:
        if not client.is_running():
            return False
        for conn in client.net_connections(kind="tcp4"):
            if (conn.status==psutil.CONN_ESTABLISHED and tuple(conn.laddr)==peer
                    and tuple(conn.raddr)==local and client.is_running()):
                return True
    except (psutil.Error,OSError):
        pass
    return False


def valid_request(conn,host,path):
    raw=b""
    while b"\r\n\r\n" not in raw and len(raw)<8192:
        chunk=conn.recv(2048)
        if not chunk:
            return False
        raw+=chunk
    if len(raw)>8192 or not raw.endswith(b"\r\n\r\n"):
        return False
    lines=raw[:-4].split(b"\r\n")
    if not secrets.compare_digest(lines[0], b"GET "+path.encode()+b" HTTP/1.1"):
        return False
    headers={}
    for line in lines[1:]:
        k,sep,v=line.partition(b":")
        k=k.lower()
        if not sep or k in headers or b" " in k or not k:
            return False
        headers[k]=v.strip()
    return (headers.get(b"host")==host.encode()
            and not {b"origin",b"referer",b"transfer-encoding",b"forwarded",b"x-forwarded-for"}.intersection(headers)
            and headers.get(b"content-length",b"0")==b"0")


def exchange(payload,name,client,send_link,guard,cancel,report,*,timeout=TTL,on_send=None):
    """One response to the verified Clash process. Does not log the nonce or body."""
    require(0<len(payload)<=LIMIT, "新卡为空或超过 12 MiB，请精简来源。")
    with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as listener:
        if os.name=="nt":
            listener.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        listener.bind(("127.0.0.1",0))
        listener.listen(4)
        local=listener.getsockname()
        host="127.0.0.1:"+str(local[1])
        path="/routefold/"+secrets.token_urlsafe(32)+"/profile.yaml"
        url="http://"+host+path
        require(not cancel.is_set(),"已取消新增，未发送新卡。")
        guard()
        report("正在等待 Clash 读取本机快照，当前选卡保持不变…")
        request=send_link(install_link(name,url))
        deadline=time.monotonic()+timeout
        try:
            while time.monotonic()<deadline:
                require(not cancel.is_set(),"已取消新增，未发送新卡。")
                require(client.is_running(),"Clash 已退出，未发送新卡。请重新预检。")
                if request and request.poll() not in (None,0):
                    raise Problem("Clash 未接受导入，请重读或导出 YAML。")
                listener.settimeout(.2)
                try:
                    conn,peer=listener.accept()
                except TimeoutError:
                    continue
                with conn:
                    conn.settimeout(1.5)
                    try:
                        if (peer[0]!="127.0.0.1" or not valid_request(conn,host,path)
                                or not owns_socket(client,peer,local)):
                            conn.sendall(b"HTTP/1.1 403 Forbidden\r\nConnection: close\r\nContent-Length: 0\r\n\r\n")
                            continue
                    except OSError:
                        continue
                    guard()
                    require(not cancel.is_set(),"已取消新增，未发送新卡。")
                    if on_send:on_send()
                    report("Clash 已开始导入，正在核实卡片与原订阅…")
                    # No positive update interval. CVR 2.6.0 does not schedule such a card.
                    header=(b"HTTP/1.1 200 OK\r\nContent-Type: application/yaml; charset=utf-8\r\n"
                            b"Cache-Control: no-store\r\nConnection: close\r\nContent-Length: "
                            +str(len(payload)).encode()+b"\r\n\r\n")
                    try:
                        conn.settimeout(5)
                        conn.sendall(header+payload)
                    except OSError:
                        raise Problem(NO_CONFIRMATION) from None
                    return url
        finally:
            if request is not None:
                try:request.wait(timeout=1.2)
                except subprocess.TimeoutExpired:pass
    raise Problem("未收到可核实的 Clash 请求，临时端口已关闭。请重读或使用「导出 YAML」。")


def selected(view):
    idx=read_doc(view.paths.index)
    uid=view.current
    items={c.get("uid"):c for c in idx.get("items") or []}
    require(uid and idx.get("current")==uid and items.get(uid,{}).get("type") in ("local","remote"),
        "主卡已变化或缺失，已停止。请先在 Clash 核实选卡。")
    for k,card in view.cards.items():
        require(k in items and all(items[k].get(field)==card.get(field)
                                  for field in ("file","type","name","option","url")),
                "订阅或扩展绑定已改变，请先确认原卡。")
    return idx


def wait_card(view,rec,url,*,timeout=ACK_SECONDS):
    paths=view.paths
    limit=time.monotonic()+timeout
    while time.monotonic()<limit:
        try:
            index=read_doc(paths.index)
            if index.get("items"):
                require(index.get("current")==view.current,
                        "导入期间选卡发生了变化。请到 Clash 核实，澄路没有自动切换或回写。")
                found=[c for c in index["items"] if c.get("uid") not in view.cards and c.get("url")==url]
                require(len(found)<=1,"Clash 中出现多张同来源快照，请到订阅页检查。")
                if found:
                    c=found[0]
                    require(c.get("type")=="remote" and c.get("uid") and c.get("name")==rec["name"],
                            "Clash 返回的卡片信息与预览不一致。请勿切换并先重读。")
                    f=safe_child(paths.profiles,c.get("file"))
                    if f.is_file():
                        require(fingerprint(read_bytes(f))==rec["payload_hash"],
                                "新卡内容与预览不一致，请勿切换。原卡仍保留。")
                        options=c.get("option") or {}
                        require(not options.get("update_interval") or options.get("allow_auto_update") is False,
                                "新卡出现额外刷新计划，请先在 Clash 关闭自动更新，暂勿启用。")
                        return c
        except (PermissionError,FileNotFoundError):
            pass
        time.sleep(.2)
    raise Problem(NO_CONFIRMATION)


def add_card(paths,plan,how,cancel,report):
    require(how in ("live","local"),"请选择明确的新增方式。")
    require(plan.previous,"第一张卡可能自动生效，不执行仅新增。")
    if how=="local":
        require(not cancel.is_set(),"已取消。")
        report("正在新增本地卡，保留原选卡与全局设置…")
        return commit(paths,plan,passive=True)
    with lock(paths):
        v=recheck(paths,plan)
        existing=duplicate(v,plan)
        if existing:
            return dict(existing,duplicate=True)
        client=native_process(paths)
        selected(v)
        before={f: digest(read_bytes(f)) if f.exists() else None for f in (paths.config,paths.settings,paths.runtime)}
        payload=plan.payload
        rec=remember(v,plan,"snapshot",payload)
        def guard():
            selected(v)
            require(client.is_running() and unchanged(paths,plan.originals),
                    "Clash 进程或原订阅已经变化，请重新预检。")
            require(all((digest(read_bytes(f)) if f.exists() else None)==h for f,h in before.items()),
                    "Clash 生效配置已变化，请重读。")
        started=False
        def on_send():
            nonlocal started
            started=True
        try:
            url=exchange(payload,plan.name,client,lambda link:dispatch(paths,client,link),guard,cancel,report,on_send=on_send)
        except Exception:
            if not started:forget(paths,plan)
            raise
        card=wait_card(v,rec,url)
        bind(paths,rec,card)
        try:guard()
        except Exception as exc:
            raise Problem("新卡已登记，但原选卡、配置或进程发生变化。请重读并在 Clash 确认，不要再次添加。") from exc
        return dict(rec,uid=card["uid"],file=card["file"])


def export_card(paths,plan,filename,*,portable=False):
    """Explicit local export only, never overwrite or export inside the app's stores."""
    with lock(paths):
        v=recheck(paths,plan)
        target=Path(filename)
        require(target.is_absolute() and target.suffix.lower() in (".yaml",".yml")
                and not str(target).startswith("\\\\") and ":" not in target.name,
                "请选择本机 YAML 文件。")
        require(not target.exists() and not target.is_symlink(),"请选择不存在的新文件，澄路不会覆盖已有配置。")
        parent=target.parent.resolve(strict=True)
        for root in (paths.home,paths.state,paths.install):
            require(not parent.is_relative_to(root.resolve()),"请导出到 Clash 与澄路目录之外的本机文件夹。")
        if portable and any(item.get("type")=="file" for item in plan.data.get("proxy-providers",{}).values()):
            # Verify the exact portable variant, with no references to another computer's cache.
            from dataclasses import replace
            from routing import compile_plan
            from validation import preflight
            compact=compile_plan(v,replace(plan.recipe,inline_daily=True),plan.uid)
            require({k:x for k,x in compact.data.items() if k!="proxy-providers"}==
                    {k:x for k,x in plan.data.items() if k!="proxy-providers"} and
                    all(x.get("type")=="inline" for x in compact.data["proxy-providers"].values()),
                    "导出时来源变化，请先重读。")
            preflight(paths,compact)
            v=recheck(paths,compact)
            plan=compact
        payload=plan.payload
        require(len(payload)<=LIMIT,"新卡超过 12 MiB。")
        rec=remember(v,plan,"export",payload)
        dest=parent/target.name
        try:
            with dest.open("xb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            require(read_bytes(dest)==payload,"文件校验未通过，请勿导入。")
        except BaseException:
            forget(paths,plan)
            raise
        return rec
