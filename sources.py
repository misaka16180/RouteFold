"""Ingest nodes, never execute imported scripts or trust provider DNS/listeners."""
from __future__ import annotations
import base64
import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import time
import urllib.parse as url
import uuid
from dataclasses import dataclass, field
from pathlib import Path

import psutil

from base import (Problem, Paths, VERGE_ID, LIMIT, digest, dump_json, hostname, load_yaml, named_processes,
                  persist, read_bytes, read_doc, recover, require, safe_child, short_id, title)

PROTOCOLS = {"ss", "ssr", "vless", "vmess", "trojan", "http", "socks5", "hysteria",
             "hysteria2", "anytls", "tuic", "snell", "mieru"}
LABELS = "剩余流量|到期时间|过期时间|重置时间|套餐到期|订阅到期|官网地址|流量用尽|订阅地址|更新订阅|流量剩余"
RESERVED = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "GLOBAL", "COMPATIBLE"}
DANGEROUS = {"dialer-proxy", "interface-name", "routing-mark", "provider-name", "private-key",
             "private-key-path", "certificate", "client-cert", "client-key", "ca", "ca-str",
             "connect-timeout-file", "script", "path-file", "plugin-path", "plugin", "plugin-opts",
             "proxy-provider", "ca-file", "private-key-file", "tls-cert", "client-key-file",
             "listeners", "external-controller", "external-controller-pipe", "external-ui",
             "__proto__", "prototype", "constructor"}
GENERATED = re.compile(r"^Lrf[0-9a-f]{12}$")


def discover(prefer=None):
    if os.name != "nt":
        raise Problem("当前版本仅支持 Windows。")
    dirs = [Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Clash Verge",
            Path(os.environ["LOCALAPPDATA"]) / "Programs" / "Clash Verge",
            Path(os.environ["LOCALAPPDATA"]) / "Clash Verge"]
    if prefer:
        dirs.insert(0, Path(prefer))
    # Query the executable only for Clash. Opening every Windows process here
    # can stall the first window for several seconds on a busy desktop.
    try:running=named_processes("clash-verge.exe")
    except Problem:running=[]
    for p in running:
        try:
            if p.exe():dirs.insert(0, Path(p.exe()).parent)
        except (psutil.Error,OSError):
            continue
    root = next((p for p in dirs if (p / "clash-verge.exe").is_file()
                 and (p / "verge-mihomo.exe").is_file()), dirs[0]).resolve()
    return Paths(Path(os.environ["APPDATA"]) / VERGE_ID, Path(os.environ["LOCALAPPDATA"]) / "RouteFold", root)


def decode64(s):
    try:
        return base64.b64decode(s.strip().replace("-", "+").replace("_", "/") +
                                "=" * (-len(s.strip()) % 4), validate=True).decode("utf8")
    except (ValueError, UnicodeError):
        raise Problem("无法识别 Base64 内容。") from None


def _node_fields(value,depth=0):
    """Validate nested transport options before copying any provider data into a card."""
    require(depth<=12,"节点参数嵌套过深。")
    if isinstance(value,dict):
        for k,v in value.items():
            require(isinstance(k,str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,80}",k),
                    "节点字段名称无效。")
            field=k.lower().replace("_","-")
            require(k.lower() not in DANGEROUS and field not in DANGEROUS,
                    "跳过依赖外部文件、插件或上游代理的节点。")
            if field in {"skip-cert-verify","allowinsecure","insecure"}:
                require((k=="skip-cert-verify" and depth==0 and type(v) is bool) or v is False,
                        "无法确认节点证书校验选项。")
            _node_fields(v,depth+1)
    elif isinstance(value,list):
        for item in value:_node_fields(item,depth+1)
    elif isinstance(value,str):
        require(len(value)<32768 and not re.search(r"[\x00-\x08\x0b\x0c\x0e-\x1f]",value),
                "节点字段内容无效。")
    else:
        require(value is None or type(value) in (bool,int) or
                (isinstance(value,float) and math.isfinite(value)),"节点参数无效。")


def safe_node(obj, fallback="新节点"):
    require(isinstance(obj, dict), "节点信息格式错误。")
    _node_fields(obj)
    kind = str(obj.get("type", "")).lower()
    require(kind in PROTOCOLS, "不支持此类节点，请使用 Clash 格式的常见代理协议。")
    n = str(obj.get("name") or fallback).strip()
    require(n and len(n) <= 160 and n.upper() not in RESERVED and n == title(n, 160)
            and not re.search(LABELS, n) and not re.search(r"[,\r\n#]", n), "跳过状态信息或不安全的节点名称。")
    h = hostname(obj.get("server", ""), True)
    try:
        a = ipaddress.ip_address(h)
        require(not (a.is_loopback or a.is_link_local or getattr(a,"ipv4_mapped",None) or "%" in h
                     or (a.version==4 and (a.packed[0]==0 or a.packed[0]>=224))),
                "为避免代理回环，不使用回环、保留或链路本地节点。")
    except ValueError:
        pass
    p = str(obj.get("port", ""))
    require(re.fullmatch("[0-9]{1,5}",p) and 1 <= int(p) <= 65535, "节点端口无效。")
    if kind in ("vless", "vmess"):
        try:
            uuid.UUID(str(obj.get("uuid", "")))
        except ValueError:
            raise Problem("节点缺少有效的 UUID。") from None
    if kind in ("ss", "ssr", "trojan", "anytls", "hysteria2", "snell"):
        require(bool(obj.get("password") or obj.get("psk")), "节点缺少口令。")
    return {**obj, "type":kind, "name":n, "server":h, "port":int(p)}


def one_uri(s, i=1):
    try:
        part = url.urlsplit(s)
        kind = {"hy2":"hysteria2","socks":"socks5"}.get(part.scheme, part.scheme)
        name = url.unquote(part.fragment).strip() or f"{kind.upper()} {i:02d}"
        if kind == "vmess":
            v = json.loads(decode64((part.netloc+part.path).split("#")[0]))
            require(isinstance(v,dict),"VMess 内容无效。")
            require(v.get("net","tcp") in ("ws","tcp","grpc"), "VMess 传输方式不受支持，请提供 YAML。")
            n = dict(name=v.get("ps") or name, type=kind, server=v["add"], port=int(v["port"]),
                     uuid=v["id"], alterId=int(v.get("aid") or 0), network=v.get("net","tcp"),
                     cipher=v.get("scy","auto"), tls=v.get("tls")=="tls", udp=True)
            if v.get("sni"): n["servername"]=v["sni"]
            if any(k.lower().replace("_","-") in ("allowinsecure","insecure","skip-cert-verify") and
                   str(value).lower() not in ("0","false") for k,value in v.items()):
                n["skip-cert-verify"]=True
            if n["network"] == "ws":
                n["ws-opts"]={"path":v.get("path","/"), "headers":{"Host":v.get("host",v["add"])}}
            if n["network"] == "grpc": n["grpc-opts"]={"grpc-service-name":v.get("path","")}
            return safe_node(n)
        if kind == "ss" and "@" not in part.netloc:
            part = url.urlsplit("ss://" + decode64((part.netloc+part.path).rstrip("/")))
        require(kind in {"vless", "trojan", "hysteria2","ss","socks5","http","anytls"}, "请用 Clash YAML 或常见节点分享链接。")
        q = dict(url.parse_qsl(part.query, keep_blank_values=True))
        require(not any(k.lower().replace("_","-") in DANGEROUS for k in q),
                "不加载依赖插件、文件或代理链的链接。")
        n = dict(name=name,type=kind,server=part.hostname,port=part.port,udp=kind!="http")
        if any(k.lower().replace("_","-") in ("allowinsecure","insecure","skip-cert-verify") and
               v.lower() not in ("0","false") for k,v in q.items()):
            n["skip-cert-verify"]=True
        user = url.unquote(part.username or "")
        pwd = url.unquote(part.password or "")
        if kind=="ss":
            if not pwd:
                user,pwd=decode64(user).split(":",1)
            n.update(cipher=user,password=pwd)
        elif kind in ("socks5","http"):
            require(part.path in ("","/"),"请将 HTTP 订阅下载为文件后导入。")
            if user:n.update(username=user,password=pwd)
        else:
            if kind=="vless":
                require(q.get("security","") in ("none","","tls","reality"),"不支持该 VLESS 安全参数。")
                n["uuid"]=user
                n["tls"]=q.get("security","none") in ("tls","reality")
                if q.get("flow"):n["flow"]=q["flow"]
                if q.get("security")=="reality":
                    n["reality-opts"]={"public-key":q["pbk"],"short-id":q.get("sid","")}
                if q.get("encryption") not in (None,"","none"):n["encryption"]=q["encryption"]
            else:
                n["password"]=user+(":"+pwd if pwd else "")
            if kind in ("vless","trojan"):
                net=q.get("type") or "tcp"
                require(net in ("tcp","ws","grpc","http","h2"), "请使用 Clash YAML 导入该传输协议。")
                n["network"]=net
                if net=="ws":
                    n["ws-opts"]={"path":q.get("path","/")}
                    if q.get("host"):n["ws-opts"]["headers"]={"Host":q["host"]}
                if net=="grpc":n["grpc-opts"]={"grpc-service-name":q.get("serviceName","")}
                if net in ("http","h2"):n[net+"-opts"]={"host":[q.get("host",part.hostname)],"path":q.get("path","/")}
            if q.get("sni"):n["servername" if kind=="vless" else "sni"]=q["sni"]
            if q.get("fp"):n["client-fingerprint"]=q["fp"]
            if q.get("alpn"):n["alpn"]=q["alpn"].split(",")
            if kind=="hysteria2" and q.get("obfs"):
                n.update(obfs=q["obfs"]);n["obfs-password"]=q.get("obfs-password","")
        return safe_node(n)
    except (TypeError, KeyError, ValueError, UnicodeError, AttributeError, IndexError, OverflowError, RecursionError):
        raise Problem("节点链接缺少必要字段，建议改用服务商的 Clash YAML。") from None


def filter_nodes(values):
    require(isinstance(values,list) and len(values)<=5000, "单个来源最多支持 5,000 个节点。")
    good=[]; names=set(); rejected=0; labels=0
    for i,v in enumerate(values):
        if isinstance(v,dict)and re.search(LABELS,str(v.get("name",""))):
            labels+=1;continue
        try:n=safe_node(v,f"节点 {i+1}")
        except Problem:rejected+=1;continue
        if n["name"]in names:rejected+=1;continue
        names.add(n["name"]);good.append(n)
    return good,rejected,labels


def parse_nodes(raw):
    require(raw and len(raw)<=LIMIT,"来源没有内容或大于 12 MiB。")
    try:text=raw.decode("utf-8-sig").strip()
    except UnicodeError:raise Problem("请使用 UTF-8 格式的订阅。") from None
    if not re.search(r"(?m)^\s*(?:proxies|proxy-providers)\s*:",text) and re.fullmatch(r"[\w\s+/=-]+",text):
        text=decode64("".join(text.split()))
    if re.match(r"^[a-z0-9+.-]+://",text,re.I):
        lines=[s.strip()for s in text.splitlines() if s.strip()]
        require(len(lines)<=5000, "来源超过 5,000 行。")
        nodes=[];bad=0
        for i,line in enumerate(lines):
            try:nodes.append(one_uri(line,i+1))
            except Problem:bad+=1
        good,skipped,_=filter_nodes(nodes)
        result=good,bad+skipped
    else:
        data=load_yaml(text.encode())
        good,skipped,_=filter_nodes(data.get("proxies")or[])
        result=good,skipped
    require(result[0],"没有可用节点。请选择包含 proxies 列表的 Clash YAML 或节点分享链接。")
    return result


def get_https(uri, *, max_size=LIMIT, domain=None):
    """A bounded fetch initiated by the user. No HTTP downgrade or local/private URL."""
    for i in range(4):
        try:
            loc=url.urlsplit(uri)
            require(loc.scheme=="https" and loc.hostname and not loc.username and not loc.password
                    and not loc.fragment and len(uri)<10000, "请使用完整的 HTTPS 链接。")
            host=hostname(loc.hostname,True)
            require(not domain or host==domain, "仅接受指定的公开规则域名。")
            port=loc.port or 443
            answers=socket.getaddrinfo(host,port,type=socket.SOCK_STREAM)
            def allowed(addr):
                ip=ipaddress.ip_address(addr)
                # Local fake addresses are deliberately issued by the installed network client.
                return (ip.is_global and not ip.is_multicast) or ip in ipaddress.ip_network("198.18.0.0/15") or ip in ipaddress.ip_network("2001:2::/48")
            require(answers and all(allowed(a[4][0])for a in answers), "不向内网或回环地址请求订阅，请直接导入文件。")
            conn=http.client.HTTPSConnection(host,port,timeout=12,context=ssl.create_default_context())
            address=answers[0][4]
            conn._create_connection=lambda addr,timeout,*args,**kwargs:socket.create_connection(address[:2],timeout=timeout)
            try:
                target=url.urlunsplit(("","",loc.path or "/",loc.query,""))
                conn.request("GET",target,headers={"User-Agent":"Clash-Verge/2.6.0 (RouteFold)","Accept-Encoding":"identity"})
                r=conn.getresponse()
                if r.status in (301,302,303,307,308) and r.getheader("Location"):
                    uri=url.urljoin(uri,r.getheader("Location"));continue
                require(r.status==200, "服务商返回 HTTP "+str(r.status)+"。请检查链接或改用本地文件。")
                buf=r.read(max_size+1)
                require(len(buf)<=max_size,"内容超出大小限制。")
                return buf
            finally:conn.close()
        except (OSError,ValueError,UnicodeError,http.client.HTTPException) as exc:
            raise Problem("无法通过 HTTPS 获取来源。请检查网络、证书或导入本地文件。")from exc
    raise Problem("重定向过多，已停止。")


@dataclass
class Source:
    uid: str
    name: str
    kind: str
    nodes: list = field(default_factory=list,repr=False)
    cache: str = ""
    checksum: str = ""
    remaining: float|None = None
    skipped: int = 0
    labels: int = 0
    file_safe: bool = False
    @property
    def risky(self):
        return sum(bool(p.get("skip-cert-verify")) for p in self.nodes)

    def node(self, n):
        return next((p for p in self.nodes if p["name"]==n),None)


def from_import(p):
    good,skipped,labels=filter_nodes(p["nodes"])
    return Source(p["uid"],title(p["name"]),p["kind"],good,checksum=digest(dump_json(good)),
                  skipped=skipped+p.get("skipped",0),labels=labels)


def import_nodes(paths, alias, value, uid=""):
    saved=recover(paths.profile_source,[])
    old=next((x for x in saved if x["uid"]==uid),None)
    if old and value is None:value=old.get("url") or ""
    remote=isinstance(value,str) and value.startswith("https://") and "\n" not in value
    raw=get_https(value) if remote else (value.encode()if isinstance(value,str)else value)
    nodes,rejected=parse_nodes(raw)
    name=title(alias,32) or f"导入线路 {len(saved)+1}"
    require(not any(x["name"]==name and x["uid"]!=uid for x in saved),"已存在同名来源，请换一个名称。")
    p=dict(uid=uid or short_id("local_"),name=name,kind="HTTPS 订阅"if remote else"本地导入",
           url=value if remote else None,nodes=nodes,skipped=rejected,updated=int(time.time()))
    saved=[x for x in saved if x["uid"]!=p["uid"]]+[p]
    persist(paths.profile_source,saved)
    return from_import(p)


def remove_import(paths,uid):
    require(uid.startswith("local_"),"只允许移除澄路内导入的来源。")
    rows=recover(paths.profile_source,[])
    persist(paths.profile_source,[x for x in rows if x["uid"]!=uid])


@dataclass
class Scan:
    paths: Paths
    current: str
    cards: dict=field(repr=False)
    inputs: list[Source]=field(repr=False)
    runtime: dict=field(repr=False)
    settings: dict=field(repr=False)
    config: dict=field(repr=False)
    notes: list[str]=field(default_factory=list)
    managed: dict=field(default_factory=dict,repr=False)
    changed_cards: set=field(default_factory=set,repr=False)
    @property
    def current_name(self):
        return title(self.cards.get(self.current,{}).get("name")) or "尚未启用订阅"

    def find(self, uid):
        return next((s for s in self.inputs if s.uid==uid),None)


def scan(paths):
    from records import lookup, registry
    index=read_doc(paths.index)
    cards={z["uid"]:z for z in (index.get("items") or []) if isinstance(z,dict)and z.get("uid")}
    current=index.get("current")or""
    sources=[]; notes=[]; managed={}; changed=set(); web=[]
    receipts=registry(paths)
    for u,c in cards.items():
        if c.get("type")not in ("local","remote"):continue
        name=title(c.get("name"))or"未命名配置"
        try:
            f=safe_child(paths.profiles,c.get("file"));raw=read_bytes(f)
            rec,edited=lookup(paths,receipts,c,raw)
            if rec:
                managed[u]=rec
                continue
            if edited or GENERATED.fullmatch(u):
                changed.add(u)
                notes.append(name+" 的内容与本机记录不符或记录缺失，已停止按已验证方案识别。")
                continue
            data=load_yaml(raw);original=data.get("proxies")or[]
            if c["type"]=="local" and "x-routefold" in data:
                web.append((c,name,data))
                continue
            opts=c.get("option")or{};extra=cards.get(opts.get("proxies"),{})
            overlay=read_doc(safe_child(paths.profiles,extra["file"]))if extra.get("file")else{}
            more=bool(any(overlay.get(k)for k in ("prepend","append","delete")))
            candidates=(overlay.get("prepend")or[])+[z for z in original if isinstance(z,dict)and z.get("name")not in (overlay.get("delete")or[])]+(overlay.get("append")or[])
            nodes,skipped,labels=filter_nodes(candidates)
            e=c.get("extra") or {}
            rem=max((e.get("total",0) or 0)-(e.get("upload",0) or 0)-(e.get("download",0) or 0),0)/2**30 if e.get("total")else None
            if nodes:
                sources.append(Source(u,name,"Clash 订阅"if c["type"]=="remote"else"Clash 本地",nodes,f.name,
                                      digest(raw),rem,skipped,labels,not more and skipped==0 and len(nodes)+labels==len(original)))
            if not nodes or data.get("proxy-providers"):
                notes.append(name+" 含外部节点集合或缺少可识别节点，仅列出可验证的节点。")
        except (Problem,ValueError,TypeError,KeyError,OSError,AttributeError):
            notes.append(name+" 的缓存暂不可用。请保留原卡并检查订阅。")
    try:
        sources.extend(from_import(p)for p in recover(paths.profile_source,[]))
    except (Problem,TypeError,KeyError):
        notes.append("无法读取澄路自己的加密来源。请使用保存时的 Windows 账户。")
    runtime=read_doc(paths.runtime) if current else {}
    result=Scan(paths,current,cards,sources,runtime,read_doc(paths.settings),read_doc(paths.config),notes,managed,changed)
    if web:
        from webcard import recognize
        for card,name,obj in web:
            try:
                rec,inputs=recognize(result,card,name,obj)
                managed[card["uid"]]=rec
                sources.extend(inputs)
            except (Problem,ValueError,TypeError,KeyError,AttributeError,IndexError,OverflowError):
                changed.add(card["uid"])
                notes.append(name+" 未通过网页版格式核对。请在新版网页重新导出，保留原卡。")
    return result

