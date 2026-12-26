"""Read-only Mihomo telemetry. A probe is explicit, separate, and bounded."""
from __future__ import annotations

import collections
import http.client
import io
import ipaddress
import json
import os
import re
import socket
import ssl
import threading
import errno
import time
from pathlib import Path

import psutil
if os.name == "nt":
    import _winapi as win

from base import Problem, require, read_doc, title, named_processes
from routing import AI, DAY, find_match, CN_POLICY, CN_DOH

AIGROUPS={AI, "🤖 AI", "TW-AI"}
DOMAINS=("chatgpt.com","api.openai.com","gemini.google.com","aicode.googleapis.com")
BLOCK={"REJECT","REJECT-DROP","BLOCK","🛑 Block"}


def desktop_running():
    return bool(named_processes("clash-verge.exe"))


def core_processes():
    return named_processes("verge-mihomo.exe","verge-mihomo-alpha.exe")


def controller(paths):
    roots={paths.install.resolve(),(Path(os.environ.get("ProgramData","C:/ProgramData"))/
                                    "clash-verge-service"/"cores").resolve()}
    available=[]
    for p in core_processes():
        try:
            if Path(p.exe()).resolve().parent not in roots:continue
            for arg in p.cmdline():
                m=re.fullmatch(r"\\\\\.\\pipe\\verge-mihomo-[\w.-]+",arg)
                if m:
                    available.append((p.pid,m[0]))
                    break
        except (psutil.Error,OSError):continue
    require(len(available)==1,"暂未读到唯一的 Clash 内核。请检查 Clash Verge 是否正在运行。")
    return available[0]


class PipeStream:
    def __init__(self,h):self.h=h
    def makefile(self,*args,**kw):return self.h


_PIPE_LOCK=threading.Lock()


class LocalPipe(io.RawIOBase):
    """Bound both request and response, including a controller that accepts then stalls."""
    def __init__(self,name,timeout=4.0):
        super().__init__()
        self.deadline=time.monotonic()+timeout
        self.handle=win.CreateFile(name,win.GENERIC_READ|win.GENERIC_WRITE,0,0,
                                   win.OPEN_EXISTING,win.FILE_FLAG_OVERLAPPED,0)

    def readable(self):
        return True

    def close(self):
        handle=getattr(self,"handle",None)
        self.handle=None
        try:
            if handle is not None:win.CloseHandle(handle)
        finally:super().close()

    def complete(self,op,code):
        try:
            if code==win.ERROR_IO_PENDING:
                ms=max(0,int(1000*(self.deadline-time.monotonic())))
                if win.WaitForSingleObject(op.event,ms)!=win.WAIT_OBJECT_0:
                    raise TimeoutError("Clash 状态接口没有及时响应。")
        except BaseException:
            op.cancel()
            op.GetOverlappedResult(True)
            raise
        n,error=op.GetOverlappedResult(True)
        if error:raise OSError(errno.EPIPE,"Clash 状态连接已断开。")
        return n

    def send(self,buf):
        n=self.complete(*win.WriteFile(self.handle,buf,overlapped=True))
        if n!=len(buf):raise OSError(errno.EPIPE,"Clash 状态请求未发送完整。")

    def readinto(self,buffer):
        if not buffer:return 0
        if time.monotonic()>self.deadline:raise TimeoutError("Clash 状态接口响应超时。")
        try:
            op,code=win.ReadFile(self.handle,min(len(buffer),128*1024),overlapped=True)
            n=self.complete(op,code)
        except (BrokenPipeError,EOFError):
            return 0
        if n:buffer[:n]=op.getbuffer()
        return n


def _read_once(pipe,path):
    req=f"GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n".encode()
    with LocalPipe(pipe) as raw:
        raw.send(req)
        with http.client.HTTPResponse(PipeStream(io.BufferedReader(raw,65536)),method="GET") as msg:
            msg.begin()
            require(msg.status==200,"无法读取 Clash 的当前状态。")
            buf=msg.read(24*1024*1024+1)
            require(len(buf)<=24*1024*1024,"当前连接条目过多，请稍后查看。")
            return json.loads(buf)


def get(pipe,path):
    lab_query=(re.fullmatch(r"\\\\\.\\pipe\\routefold-test-[0-9a-f]{28}",pipe) and
               re.fullmatch(r"/dns/query\?name=[a-zA-Z0-9_.-]{1,253}&type=A",path))
    require(lab_query or path in ("/configs","/rules","/version","/connections","/proxies","/providers/proxies"),
            "不支持的控制接口。")
    # Retry transient pipe contention on this read-only API only.
    # The connection sampler, route checks and other clients share one pipe.
    with _PIPE_LOCK:
        for delay in (0,.014,.03,.06,.12,.24):
            if delay:time.sleep(delay)
            try:return _read_once(pipe,path)
            except (http.client.RemoteDisconnected,http.client.IncompleteRead):
                continue
            except OSError as ex:
                if ex.errno not in (errno.EINVAL,errno.EBUSY,errno.EPIPE,errno.ECONNRESET) and \
                        getattr(ex,"winerror",None) not in (109,231,232):raise
        raise Problem("Clash 状态接口繁忙，线路状态尚未确认。请稍后重新检查。")


def classify(c):
    chain=c.get("chains") or []
    if BLOCK.intersection(chain):return "已阻止"
    if "DIRECT"in chain:return "直连"
    if AIGROUPS.intersection(chain):return AI
    if DAY in chain or any(str(k).startswith("日常 ·")for k in chain):return DAY
    return "其他代理"


def label_for(conn):
    meta=conn.get("metadata")or{}
    return (title(meta.get("process"),65) or "未知应用", title(meta.get("host"),150)or "无域名")


def human(n,rate=False):
    if n is None:return "—"
    unit=0;v=max(float(n),0)
    while v>=1000 and unit<4:
        v/=1000
        unit+=1
    return (f"{v:,.0f}" if not unit or v>=100 else f"{v:.1f}" if v>=10 else f"{v:.2f}")+" "+(
        "B","KB","MB","GB","TB")[unit]+("/s" if rate else "")


class Meter:
    """Use deltas by connection id. Exclude bytes already sent when opening the window."""
    def __init__(self):
        self.reset()

    def reset(self):
        self.prev={}
        self.pid=None
        self.start=self.last=None
        self.bins=collections.deque(maxlen=90)
        self.flow=collections.Counter()
        self.windows=collections.deque()
        self.sum_up=self.sum_down=0
        self.window_sum=0
        self.samples=0
        self.gaps=0

    def feed(self,pid,raw,labels=(),at=None):
        at=time.monotonic()if at is None else at
        changed=self.pid is not None and (self.pid!=pid or at-self.last>15 or at<=self.last)
        if changed:
            self.prev={}
            self.gaps+=1
        self.pid=pid
        if self.start is None:self.start=at
        step=at-self.last if self.last is not None and not changed else 0
        live={}
        up=down=0
        rows=[]
        count=0
        leak=blocked=0
        for c in (raw.get("connections")or[]):
            key=c.get("id")
            if not key:continue
            u,d=(int(c.get(k)or 0)for k in("upload","download"))
            route=classify(c)
            live[key]=(u,d,route)
            old=self.prev.get(key,(0,0,route))
            a,b=(max(0,u-old[0]),max(0,d-old[1]))if step and old[2]==route else (0,0)
            if route!=AI and not labels:continue
            proc,host=label_for(c)
            must=False
            if labels and host!="无域名":
                hostlow=host.lower().rstrip(".")
                parts=hostlow.split(".")
                must=("="+hostlow)in labels or any(".".join(parts[j:])in labels for j in range(len(parts)-1))
            if route!=AI and not must:continue
            if route==AI:
                count+=1
                up+=a;down+=b
                if a or b:self.flow[proc,host]+=a+b
            elif route=="已阻止":blocked+=1
            else:leak+=1
            rows.append(dict(process=proc,host=host,route=route,up=u,down=d,
                             rate=(a+b)/step if step else 0,
                             node=title(str((c.get("chains")or["—"])[0]),90),
                             rule=title(c.get("rule"),45),inbound=(c.get("metadata")or{}).get("type")or""))
        rows.sort(key=lambda r:(r["route"]!=AI,r["rate"],r["up"]+r["down"]),reverse=True)
        self.prev=live;self.last=at
        self.sum_up+=up;self.sum_down+=down
        self.samples+=1
        if step:
            self.bins.append((up/step,down/step))
            self.windows.append((at,up+down));self.window_sum+=up+down
        while self.windows and at-self.windows[0][0]>=600:self.window_sum-=self.windows.popleft()[1]
        if len(self.flow)>4000:self.flow=collections.Counter(dict(self.flow.most_common(1500)))
        return dict(pid=pid,count=count,blocked=blocked,leak=leak,rows=rows,up=self.sum_up,down=self.sum_down,
                    up_rate=up/step if step else None,down_rate=down/step if step else None,peak=self.window_sum,
                    elapsed=int(at-self.start),history=list(self.bins),leaders=self.flow.most_common(8),
                    gaps=self.gaps,updated=time.strftime("%H:%M:%S"),samples=self.samples)

    def read(self,paths,labels):
        pid,pipe=controller(paths)
        return self.feed(pid,get(pipe,"/connections"),labels)


def active_state(paths):
    pid,pipe=controller(paths)
    cfg=get(pipe,"/configs")
    choices=get(pipe,"/proxies").get("proxies",{})
    t=cfg.get("tun")or{}
    key=next((k for k in (AI,"🤖 AI","TW-AI") if k in choices),"")
    group=choices.get(key)or{}
    day=next((k for k in choices if k==DAY or k.startswith("日常 ·")),"")
    def selected(k):return (choices.get(k)or{}).get("now")or""
    return dict(pid=pid,mode=cfg.get("mode",""),tun=bool(t.get("enable")),
                strict=bool(t.get("strict-route")),hijack=list(t.get("dns-hijack")or[]),
                mixed=int(cfg.get("mixed-port")or 0),ai=key,node=group.get("now")or"",
                members=list(group.get("all")or[]),daily=day,region=selected(day),
                daily_node=selected(selected(day)) or selected(day),
                current=read_doc(paths.index).get("current")or"")


def dns_state(paths,expect=None):
    active=active_state(paths)
    rt=read_doc(paths.runtime)
    dns=rt.get("dns")or{}
    dset=set(active["hijack"])
    scopes=dns.get("nameserver-policy")or{}
    suffix="#"+(active["ai"] or AI)
    def ok(v):
        return isinstance(v,list) and bool(v) and all(isinstance(t,str)and t.startswith("https://")and t.endswith(suffix)for t in v)
    keys=expect if expect is not None else ["chatgpt.com","openai.com","gemini.google.com","aicode.googleapis.com"]
    wanted={h[1:] if h.startswith("=")else "+."+h for h in keys}
    def covered(k):
        if k in scopes:return ok(scopes[k])
        parts=k.removeprefix("+.").split(".")
        for j in range(len(parts)-1):
            suffix_key="+."+".".join(parts[j:])
            if suffix_key in scopes:return ok(scopes[suffix_key])
        return False
    checked=sum(covered(k)for k in wanted)
    ns=dns.get("nameserver")or[]
    secure=bool(ns) and all(isinstance(u,str) and u.startswith("https://") and
                             (u.endswith("#"+(active["daily"] or DAY))or u.endswith(suffix)) for u in ns)
    regional=scopes.get(CN_POLICY)==list(CN_DOH)
    active["regional"]=regional
    active["legacy_dns"]=secure and not regional and not dns.get("direct-nameserver")
    return active,[
        ("规则模式与虚拟网卡",active["mode"].lower()=="rule" and active["tun"],"来自运行中内核"),
        ("Windows 严格路由",active["strict"],"检查运行时 strict-route"),
        ("UDP 与 TCP 53",bool({"udp://any:53","any:53"}&dset)and "tcp://any:53"in dset,"虚拟网卡接管传统 DNS"),
        ("虚拟地址解析",bool(dns.get("enable")) and dns.get("enhanced-mode")=="fake-ip","检查生成配置"),
        ("默认加密解析",secure and not dns.get("fallback")and not dns.get("direct-nameserver"),
         "默认 DNS 走代理，未设额外回退"),
        ("国内站点就近解析",regional,"GeoSite CN · 国内加密解析" if regional else
         "直连使用独立 DNS" if dns.get("direct-nameserver") else "国内直连若异常，建议分区加密"),
        ("AI 专线解析",bool(wanted) and len(wanted)==checked,f"生成配置命中 {checked} / {len(wanted)} 条"),
    ]


def single_probe(paths,host,allowed_nodes,port=0):
    """Open a TLS handshake through a preverified local listener. No HTTP request, token or login."""
    require(host in DOMAINS, "只允许检查内置服务地址。")
    a=active_state(paths)
    require(a["ai"]==AI and a["mode"].lower()=="rule" and a["node"]in allowed_nodes and
            set(a["members"])==set(allowed_nodes),"当前专线与预期不同，未发起网络检查。")
    p=port or a["mixed"]
    require(p>0,"本机混合端口尚未开启。")
    _,pipe=controller(paths)
    begin=time.monotonic()
    with socket.create_connection(("127.0.0.1",p),timeout=7)as c:
        src=c.getsockname()[1]
        c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        reply=b""
        while b"\r\n\r\n" not in reply and len(reply)<4000:
            part=c.recv(2048)
            if not part:break
            reply+=part
        require(b" 200 "in reply.split(b"\r\n")[0],"Clash 未接受探测连接。")
        with ssl.create_default_context().wrap_socket(c,server_hostname=host)as conn:
            for i in range(4):
                pool=get(pipe,"/connections").get("connections")or[]
                for row in pool:
                    m=row.get("metadata")or{}
                    if str(m.get("sourcePort"))==str(src)and m.get("host")==host:
                        cs=row.get("chains")or[]
                        require(classify(row)==AI and cs[0]in allowed_nodes,"发现意外线路，已中止。")
                        return dict(host=host,chain=cs,ms=int((time.monotonic()-begin)*1000),tls=conn.version())
                time.sleep(.15)
    raise Problem("未能从内核记录中确认本次探测路径。")

