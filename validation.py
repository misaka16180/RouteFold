"""Local-only preflight. Neither writes to Clash nor passes a real node to a running test proxy."""
from __future__ import annotations

import contextlib
import copy
import json
import os
import re
import secrets
import shutil
import socket
import socketserver
import struct
import ipaddress
import subprocess
import tempfile
import threading
import time
from pathlib import Path
import psutil

from base import (HIDDEN, Problem, digest, dump_yaml, read_bytes, read_doc, require, safe_child)
from engine import get
from routing import AI, DAY, ALL, find_match, split_rule, dns_config, CN_POLICY
from sources import scan


def verify_plan(plan):
    cfg=plan.data
    gr=cfg.get("proxy-groups") or []
    require(gr and gr[0].get("name")==AI and cfg.get("mode")=="rule","专线组或分流模式缺失。")
    ai_nodes=[x["name"]for x in cfg["proxies"]]
    require(1<=len(ai_nodes)<=2 and len(set(ai_nodes))==len(ai_nodes)and
            gr[0].get("proxies")==ai_nodes and not gr[0].get("use")and
            gr[0].get("type")in("select","fallback")and gr[0].get("empty-fallback")=="REJECT",
            "AI 出口必须仅包含亲自指定的专线。")
    require(all(not (set(g.get("proxies")or[])&set(ai_nodes+[AI])) for g in gr[1:]),
            "发现其他分组误用专线。")
    dns=cfg.get("dns")or{}
    expected=dns_config(plan.labels,bool(plan.counts),plan.recipe.strict,plan.recipe.split_cn)
    require(dns==expected,"DNS 解析策略与所选模式不一致。请重新生成。")
    require(dns.get("enable")and not dns.get("fallback") and dns.get("enhanced-mode")=="fake-ip",
            "DNS 模式不符合预期。")
    if plan.recipe.strict:
        require(not dns.get("direct-nameserver")and all(u.startswith("https://")and u.endswith("#"+(DAY if plan.counts else AI)) for u in dns["nameserver"]),
                "严格模式禁止使用额外的直连解析器。")
    rules=cfg["rules"]
    k=0
    for key in plan.labels:
        body=("DOMAIN,"+key[1:]) if key.startswith("=")else("DOMAIN-SUFFIX,"+key)
        require(rules[k:k+2]==[body+","+AI,body+",REJECT"],"目标规则顺序异常。")
        k+=2
        h=key[1:] if key.startswith("=")else "+."+key
        ns=dns["nameserver-policy"].get(h)
        require(ns and all(u.startswith("https://")and u.endswith("#"+AI)for u in ns),"AI 解析未绑定专线。")
    for i,r in enumerate(rules):
        head,t,tail=split_rule(r)
        if t==AI:
            require(i+1<len(rules)and rules[i+1]==head+",REJECT"+tail,"发现缺少拦截后备的专线规则。")
    require(all(not find_match(h,plan.labels)for h in ("api.example.cn","api.deepseek.com")),
            "请将国内中转和 DeepSeek 保留在日常分流。")


def verify_extensions(view):
    # A global script executes after import in Clash. Never run arbitrary user JavaScript here.
    mg=view.cards.get("Merge",{})
    js=view.cards.get("Script",{})
    if mg.get("file"):
        obj=read_doc(safe_child(view.paths.profiles,mg["file"]))
        require(not set(obj)&{"proxies","proxy-providers","proxy-groups","dns","tun","rules",
                               "rule-providers","mode","listeners","hosts","prepend-rules","append-rules"},
                "Clash 全局覆写会影响分流或 DNS。请先检查全局扩展，原文件未变更。")
    if js.get("file"):
        text=read_bytes(safe_child(view.paths.profiles,js["file"])).decode("utf-8-sig")
        script=re.sub(r"//[^\n]*|/\*.*?\*/|\s+","",text,flags=re.S)
        require(not script or re.fullmatch(r"functionmain\(config(?:,\w+)?\)\{returnconfig;?\};?",script),
                "检测到自定义全局脚本，无法离线确认它是否改变出口。请在 Clash 中先检查该脚本。")


def _recv(c,n):
    buf=b""
    while len(buf)<n:
        raw=c.recv(n-len(buf))
        if not raw:raise EOFError
        buf+=raw
    return buf


class Sink(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            s=self.request
            s.settimeout(3)
            ver,methods=_recv(s,2)
            if ver!=5:return
            _recv(s,methods)
            s.sendall(b"\x05\x00")
            ver,cmd,_,atyp=_recv(s,4)
            if atyp==3:_recv(s,_recv(s,1)[0])
            elif atyp in (1,4):_recv(s,4 if atyp==1 else 16)
            else:return
            _recv(s,2)
            if self.server.down:
                self.server.failed.set()
                s.sendall(b"\x05\x01\x00\x01\x7f\0\0\1\0\0")
                return
            s.sendall(b"\x05\x00\x00\x01\x7f\0\0\1\0\0")
            buf=b""
            while b"\r\n\r\n"not in buf and len(buf)<4096:
                raw=s.recv(1024)
                if not raw:return
                buf+=raw
            s.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\nX-RouteFold: "+self.server.label+b"\r\n\r\n")
        except (EOFError,OSError):pass


class LocalServer(socketserver.ThreadingTCPServer):
    daemon_threads=True
    request_queue_size=196
    allow_reuse_address=False


@contextlib.contextmanager
def sink(label):
    with LocalServer(("127.0.0.1",0),Sink)as srv:
        srv.label=label.encode()
        srv.down=False
        srv.failed=threading.Event()
        thread=threading.Thread(target=srv.serve_forever,args=(.07,),daemon=True)
        thread.start()
        try:yield srv
        finally:
            srv.shutdown()
            thread.join(timeout=2)


def mock_ports():
    """DNS binds TCP and UDP on the same number. Check both before launching."""
    def reserve(sock,number):
        if os.name=="nt":
            sock.setsockopt(socket.SOL_SOCKET,socket.SO_EXCLUSIVEADDRUSE,1)
        sock.bind(("127.0.0.1",number))
    with socket.socket() as mixed:
        # Windows assigns consecutive ephemeral ports, sometimes whole blocks of
        # which are occupied by outbound UDP. Do not race that pool on handoff.
        for _ in range(48):
            try:
                reserve(mixed,18000+secrets.randbelow(28000))
                break
            except OSError:pass
        else:raise Problem("无法为模拟内核分配本机 TCP 端口。")
        for _ in range(48):
            with socket.socket() as tcp, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as udp:
                try:
                    number=18000+secrets.randbelow(28000)
                    reserve(tcp,number)
                    reserve(udp,number)
                except OSError:
                    continue
                return mixed.getsockname()[1],tcp.getsockname()[1]
    raise Problem("无法为本机模拟同时分配 TCP 和 UDP 端口。未新增卡片。")


class ListenerBusy(Problem):
    """Only the isolated, credential-free replica may be launched again."""


def mock_listening(proc,listen,dnsport):
    """A ready controller doesn't imply DNS is bound. Only probe this child."""
    try:
        sockets=psutil.Process(proc.pid).net_connections(kind="inet4")
    except (OSError,psutil.Error):
        return False
    tcp={x.laddr.port for x in sockets if x.laddr and x.laddr.ip=="127.0.0.1"
         and x.type==socket.SOCK_STREAM and x.status==psutil.CONN_LISTEN}
    udp={x.laddr.port for x in sockets if x.laddr and x.laddr.ip=="127.0.0.1"
         and x.type==socket.SOCK_DGRAM}
    return {listen,dnsport}<=tcp and dnsport in udp and proc.poll() is None


def _udp_answer(c,q):
    """Bounded retransmission for a lost loopback datagram, never a public retry."""
    for delay in (.4,.8,1.6):
        c.settimeout(delay)
        c.send(q)
        try:return c.recv(2400)
        except TimeoutError:pass
    raise Problem("本机模拟 DNS 未回复 UDP 查询，未新增卡片。请稍后重新预检。")


def dns_probe(dnsport,host,qtype,tcp=False):
    """A private DNS listener on the mock, with no upstream other than loopback."""
    ident=secrets.randbelow(65000)
    h=b"".join(bytes([len(k)])+k.encode("ascii")for k in host.split("."))+b"\x00"
    q=struct.pack("!6H",ident,0x100,1,0,0,0)+h+struct.pack("!HH",qtype,1)
    addr=("127.0.0.1",dnsport)
    if tcp:
        with socket.create_connection(addr,timeout=3)as c:
            c.sendall(struct.pack("!H",len(q))+q)
            reply=_recv(c,struct.unpack("!H",_recv(c,2))[0])
    else:
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM)as c:
            c.connect(addr);reply=_udp_answer(c,q)
    uid,flags,qs,ans,_,_=struct.unpack("!6H",reply[:12])
    require(uid==ident and flags&15==0 and flags&0x8000 and qs==1,"本机模拟 DNS 无有效响应。")
    # Mihomo deliberately disables its IPv6 pool without a working IPv6 route.
    # Only a local, authoritative NOERROR NODATA is accepted in place of fake AAAA.
    if qtype==28 and flags&0x0400 and ans==0:return "NODATA"
    require(ans>0,"本机模拟 DNS 无虚拟地址。")
    idx=len(q)
    if reply[idx]&192==192:idx+=2
    else:
        while reply[idx]:idx+=reply[idx]+1
        idx+=1
    kind,_,ttl,length=struct.unpack("!HHIH",reply[idx:idx+10])
    address=ipaddress.ip_address(reply[idx+10:idx+10+length])
    wanted=ipaddress.ip_network("198.18.0.0/16" if qtype==1 else "2001:2::/64")
    require(kind==qtype and address in wanted,"本机模拟 DNS 未返回预期虚拟地址。")
    return str(address)


def _probe(listener,host):
    # A plain domain CONNECT to the replica. All exits are loopback sinks or REJECT.
    with socket.create_connection(("127.0.0.1",listener),timeout=2.8)as c:
        c.sendall(f"CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n".encode())
        resp=b""
        while b"\r\n\r\n"not in resp:
            v=c.recv(1024)
            if not v:return ""
            resp+=v
        if b" 200 "not in resp:return ""
        c.sendall(f"GET /probe HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
        buf=b""
        while b"\r\n\r\n" not in buf and len(buf)<4096:
            v=c.recv(1024)
            if not v:break
            buf+=v
        m=re.search(br"X-RouteFold: (\w+)",buf)
        return m[1].decode() if m else ""


def local_core(paths,w):
    require(paths.core.is_file()and paths.exe.is_file(),"请先安装 Clash Verge Rev 或选择它的安装目录。")
    for name in ("Country.mmdb","geoip.dat","geosite.dat","ASN.mmdb"):
        source=next((p/name for p in (paths.home, paths.install/"resources")if(p/name).is_file()),None)
        require(source is not None,"缺少 Clash 的本地地理库 "+name+"，未联网下载。")
        shutil.copyfile(source,w/name)
    (w/"profiles").mkdir()
    exe=w/"routefold-check.exe"
    shutil.copyfile(paths.core,exe)
    return [str(exe),"-d",str(w),"-f",str(w/"candidate.yaml")]


def local_syntax(plan,paths,w,args):
    cfg=copy.deepcopy(plan.data)
    cfg.update({"allow-lan":False,"geo-auto-update":False,"tun":{"enable":False}})
    for p in cfg.get("proxy-providers",{}).values():
        if p["type"]!="file":continue
        f=Path(p["path"]).name
        require(p["path"]=="./profiles/"+f,"节点来源超出预期目录。")
        # Only the node list is relevant to the compiler.
        src=safe_child(paths.profiles,f)
        require(digest(read_bytes(src))==plan.originals.get(f),"订阅缓存已更新。")
        (w/"profiles"/f).write_bytes(dump_yaml({"proxies":read_doc(src).get("proxies",[])}))
    (w/"candidate.yaml").write_bytes(dump_yaml(cfg))
    cmd=subprocess.run(args+["-t"],cwd=w,timeout=22,creationflags=HIDDEN,stdin=subprocess.DEVNULL,
                       stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    require(cmd.returncode==0,"当前 Clash 内核未通过本地配置检查，请检查节点兼容性和规则格式。")


class _LocalResolver(socketserver.BaseRequestHandler):
    """Reply only to the test core, using distinct TEST-NET addresses per policy."""
    def handle(self):
        packet,udp=self.request
        if len(packet)<17 or packet[4:6]!=b"\0\1":return
        end=packet.find(b"\0",12)
        if end<0 or end+5>len(packet):return
        question=packet[12:end+5]
        answer=b""
        if question[-4:]==b"\0\1\0\1":
            answer=struct.pack("!HHHIH",0xc00c,1,1,5,4)+socket.inet_aton(self.server.reply)
        header=packet[:2]+struct.pack("!HHHHH",0x8180,1,int(bool(answer)),0,0)
        udp.sendto(header+question+answer,self.client_address)


@contextlib.contextmanager
def lab_resolver(ip):
    with socketserver.UDPServer(("127.0.0.1",0),_LocalResolver) as sock:
        sock.reply=ip
        t=threading.Thread(target=sock.serve_forever,args=(.04,),daemon=True)
        t.start()
        try:yield ["127.0.0.1:"+str(sock.server_address[1])]
        finally:sock.shutdown();t.join(timeout=2)


def verify_mock_policy(named,plan,all_keys=False):
    """Exercise the installed core's real selector, without network DNS or TUN."""
    wanted={}
    for i,key in enumerate(plan.labels):
        h=key.lstrip("=")
        if all_keys or i<3 or h in ("openai.com","chatgpt.com","gemini.google.com","claude.ai"):
            wanted[h]="192.0.2.1"
            if not key.startswith("=") and len(h)<245:wanted["rftest."+h]="192.0.2.1"
    for h in ("example.com.cn","www.example.com.cn","www.bilibili.com","example.org"):
        if find_match(h,plan.labels):continue
        cn=(h.endswith(".cn") and not plan.recipe.strict) or (
            h!="example.org" and plan.recipe.dns_mode=="balanced")
        wanted[h]="192.0.2.2" if cn else "192.0.2.3"
    for host,address in wanted.items():
        reply=get(named,"/dns/query?name="+host+"&type=A")
        ips=[a.get("data") for a in reply.get("Answer",[]) or []]
        require(ips==[address],"本机 DNS 分区模拟与预期不一致。请检查 Clash 的 GeoSite 地理库和内核版本。")
    return len(wanted)


def replica(plan,w,args,all_keys=False):
    with contextlib.ExitStack()as st:
        ai=st.enter_context(sink("PRIVATE"))
        daily=st.enter_context(sink("DAILY"))
        def dummy(n,s):
            return {"name":n["name"],"type":"socks5","server":"127.0.0.1","port":s.server_address[1]}
        cfg=copy.deepcopy(plan.data)
        listen,dnsport=mock_ports()
        cfg.update({"mixed-port":listen,"bind-address":"127.0.0.1","allow-lan":False,"ipv6":False,
                    "tun":{"enable":False},"log-level":"silent","dns":{"enable":False},
                    "geo-auto-update":False,"find-process-mode":"off","profile":{"store-selected":False}})
        cfg.pop("listeners",None)
        premium=st.enter_context(lab_resolver("192.0.2.1"))
        local=st.enter_context(lab_resolver("192.0.2.2"))
        upstream=st.enter_context(lab_resolver("192.0.2.3"))
        policies={k:local if k in (CN_POLICY,"+.cn") else premium
                  for k in plan.data["dns"]["nameserver-policy"]}
        cfg["ipv6"]=True
        cfg["dns"]={**plan.data["dns"],"listen":f"127.0.0.1:{dnsport}","nameserver-policy":policies,
                    "use-hosts":False,"use-system-hosts":False,
                    "default-nameserver":["127.0.0.1"],"nameserver":upstream,"proxy-server-nameserver":upstream,
                    "direct-nameserver":[]}
        cfg["proxies"]=[dummy(n,ai) for n in cfg["proxies"]]
        for v in cfg.get("proxy-providers",{}).values():
            v["health-check"]={"enable":False}
            if v["type"]=="file":
                f=safe_child(w/"profiles",Path(v["path"]).name)
                rows=read_doc(f)["proxies"]
                f.write_bytes(dump_yaml({"proxies":[dummy(x,daily)for x in rows]}))
            else:v["payload"]=[dummy(x,daily)for x in v["payload"]]
        for group in cfg["proxy-groups"]:
            if "url"in group:group["url"]="http://127.0.0.1:17843/generate_204"
        # Only the explicitly compiled AI prefix is tested. All other flows are
        # routed to a local sink or forcibly rejected. No inherited DIRECT here.
        cfg["rules"]=cfg["rules"][:2*len(plan.labels)]+["MATCH,"+(DAY if plan.counts else "REJECT")]
        f=w/"candidate.yaml"
        f.write_bytes(dump_yaml(cfg))
        named=r"\\.\pipe\routefold-test-"+secrets.token_hex(14)
        proc=subprocess.Popen(args+["-ext-ctl-pipe",named],cwd=w,stdin=subprocess.DEVNULL,
                              stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,creationflags=HIDDEN)
        try:
            limit=time.monotonic()+14
            api=None
            while time.monotonic()<limit:
                require(proc.poll()is None,"本地模拟内核无法启动，请确认安全软件和内核版本。")
                try:
                    api=get(named,"/proxies")["proxies"]
                    if AI in api and (not plan.counts or ALL in api and len(api[ALL].get("all",[]))>=plan.counts[ALL]):break
                except (OSError,ValueError,KeyError,Problem):pass
                time.sleep(.12)
            require(api and AI in api,"本地预检内核响应超时。")
            ready_until=time.monotonic()+3
            while not mock_listening(proc,listen,dnsport):
                if time.monotonic()>=ready_until or proc.poll() is not None:
                    raise ListenerBusy("本机模拟内核的 TCP 或 UDP 监听尚未就绪，未新增卡片。请重新预检。")
                time.sleep(.08)
            require(api[AI]["all"]==[n["name"]for n in cfg["proxies"]],"模拟专线成员不一致。")
            dns_cases=verify_mock_policy(named,plan,all_keys)
            local_dns={}
            for qtype in (1,28):
                for tcp in (True,False):
                    addr=dns_probe(dnsport,"rf-local-check.example.org",qtype,tcp)
                    require(local_dns.setdefault(qtype,addr)==addr,"TCP 与 UDP 的模拟 DNS 结果不一致。")
            if plan.counts:
                require(api[DAY]["now"]==plan.recipe.region,"日常默认地区未正确加载。")
                for region,n in plan.counts.items():
                    group=api.get(region,{}).get("all",[])
                    require(len(group)==n and not set(group)&set(api[AI]["all"]),"地区节点数不一致，请检查该来源的节点名称。")
            targets=[]
            for h in ("chatgpt.com","api.openai.com","gemini.google.com","aicode.googleapis.com","claude.ai","muse.ai"):
                if find_match(h,plan.labels):targets.append(h)
            if not targets:targets=[next(iter(plan.labels)).lstrip("=")]
            for h in targets:
                require(_probe(listen,h)=="PRIVATE","模拟请求未到达指定专线。")
            if plan.counts and not find_match("routine.example.net",plan.labels):
                require(_probe(listen,"routine.example.net")=="DAILY","日常模拟请求未到达日常分组。")
            ai.down=True
            try:failed=_probe(listen,targets[0])
            except OSError:failed=""
            require(not failed and ai.failed.is_set(),"未能确认专线断开后的故障处理。")
            if plan.counts and not find_match("routine.example.net",plan.labels):
                require(_probe(listen,"routine.example.net")=="DAILY","模拟专线故障影响了日常分流。")
            ai.down=False
            require(_probe(listen,targets[0])=="PRIVATE","本机专线恢复后未回到指定分组。")
            return len(targets),("NODATA" if local_dns[28]=="NODATA" else "fake-ip"),dns_cases
        finally:
            if proc.poll()is None:proc.terminate()
            try:proc.wait(timeout=4)
            except subprocess.TimeoutExpired:proc.kill();proc.wait()


def _clear_mock(workspace):
    """Windows can keep a mapped image busy briefly after the child has exited."""
    end=time.monotonic()+5
    while True:
        try:
            workspace.cleanup()
            return
        except OSError as exc:
            if getattr(exc,"winerror",None) not in (5,32,33,145) or time.monotonic()>=end:
                raise Problem("临时校验目录仍被程序占用，尚未新增。请稍后重试并检查澄路记录目录中的 rf-check 文件夹。") from exc
            time.sleep(.12)


def preflight(paths,plan,notify=lambda x:None,*,all_keys=False):
    plan.checked=""
    notify("检查专线边界与原卡扩展…")
    verify_extensions(scan(paths))
    verify_plan(plan)
    paths.state.mkdir(exist_ok=True,parents=True)
    scratch=tempfile.TemporaryDirectory(prefix="rf-check-",dir=paths.state)
    try:
        w=Path(scratch.name)
        notify("使用已安装的内核检查语法…")
        args=local_core(paths,w)
        try:local_syntax(plan,paths,w,args)
        except subprocess.TimeoutExpired:
            raise Problem("本机语法检查超时，未提交配置。请检查内核文件是否被占用。") from None
        notify("在本机模拟正常请求与专线故障…")
        try:
            try:count,aaaa,dns_cases=replica(plan,w,args,all_keys)
            except ListenerBusy:
                notify("本机模拟端口冲突，正在更换端口重测一次…")
                count,aaaa,dns_cases=replica(plan,w,args,all_keys)
        except TimeoutError:
            raise Problem("本机模拟端口响应超时，未提交配置。这次检查不使用真实专线。") from None
    finally:
        _clear_mock(scratch)
    plan.checked=plan.stamp
    return {"targets":count,"regions":len(plan.counts),"rules":len(plan.data["rules"]),
            "source_count":len(plan.originals),"offline":True,"mock_dns_queries":4,"mock_aaaa":aaaa,
            "policy_checks":dns_cases}

