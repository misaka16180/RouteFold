"""Off-thread orchestration for RouteFold. No service or scheduled task."""
from __future__ import annotations

import concurrent.futures as futures
import re
import socket
import threading
import time
from urllib.parse import urlsplit

from base import Problem, digest, display_error, dump_json, now, persist, read_doc, recover, require, safe_child
from engine import AI, DAY, DOMAINS, active_state, dns_state, get, controller, single_probe
from native import (active_clash, commit, desktop_running, journal, launch, recover_transaction, restore,
                    network_only, network_record, revision, unchanged, wait_closed)
from handoff import delivery
from records import duplicate
from routing import Recipe, compile_plan, defaults, find_match, net_changes, parse_target
from sources import get_https, scan
from validation import preflight

DEFAULT_FEED="https://raw.githubusercontent.com/v2fly/domain-list-community/master/data/openai"


def parse_feed(body):
    require(len(body)<=220000,"远程地址表太长，请使用精简文本。")
    try:t=body.decode("utf-8-sig")
    except UnicodeError:raise Problem("地址清单必须为 UTF-8 文本。")from None
    vals=[];rejected=0
    for s in t.splitlines():
        s=s.split("#",1)[0].strip().strip("'\"")
        if not s or s=="payload:":continue
        if s.startswith("- "):s=s[2:].strip(" '\"")
        if s.startswith(("include:","regexp:","keyword:")):rejected+=1;continue
        s=s.split(" ",1)[0]
        for prefix,r in (("full:","="),("domain:",""),("DOMAIN-SUFFIX,",""),("DOMAIN,","=")):
            if s.startswith(prefix):
                s=r+s[len(prefix):].split(",")[0]
                break
        try:
            if ":"in s:raise Problem("非域名。")
            vals.append(parse_target(s))
        except Problem:rejected+=1
    require(0<len(vals)<=900,"清单无有效域名，或超过 900 项。")
    return list(dict.fromkeys(vals)),rejected


def fetch_feed(uri):
    u=urlsplit(uri)
    require(u.scheme=="https"and u.netloc=="raw.githubusercontent.com" and not u.query and not u.fragment
            and re.fullmatch(r"/[\w.-]+/[\w.-]+/[\w./-]+",u.path)and ".." not in u.path,
            "使用 GitHub 的公开 Raw HTTPS 链接，不要带令牌。")
    return parse_feed(get_https(uri,max_size=220000,domain="raw.githubusercontent.com"))


def overview(paths):
    from diagnostics import live_labels
    view=scan(paths)
    previous=view.managed.get(view.current)
    saved=previous["recipe"]if previous else None
    r=defaults(view,saved)
    if r.ai_source and not view.find(r.ai_source):r.ai_source="";r.ai_node=""
    problem=""
    try:p=compile_plan(view,r)
    except Problem as e:p=None;problem=display_error(e)
    try:live,dns=dns_state(paths,live_labels(view.runtime) or None)
    except Exception:live=None;dns=[]
    if previous and live:
        live["verified"]=matches_runtime(view,previous,live)
    return view,r,previous,p,problem,live,dns


def review(paths,r,notify):
    v=scan(paths)
    q=compile_plan(v,r)
    result=preflight(paths,q,notify)
    result["delivery"],result["reason"]=delivery(v)
    result["duplicate"]=duplicate(v,q)
    return v,q,result


def card_file(view,record):
    card=view.cards.get(record["uid"],{})
    require(card and card.get("file"),"未找到对应的 Clash 卡片。")
    return read_doc(safe_child(view.paths.profiles,card["file"]))


def matches_runtime(view,record,state):
    """Never infer active routing from the selected card name alone."""
    cfg=card_file(view,record)
    members=[v.get("name") for v in cfg.get("proxies",[])]
    dns=cfg.get("dns") or {}
    actual=view.runtime.get("dns") or {}
    main=next((g for g in view.runtime.get("proxy-groups",[]) if g.get("name")==AI),None)
    return bool(state["current"]==view.current==record["uid"] and state["ai"]==AI
                and state["mode"].lower()=="rule" and state.get("tun") and state["node"] in members
                and main and main.get("proxies")==members and not main.get("use")
                and (not record["recipe"]["daily"] or (state.get("daily")==DAY and state.get("region")))
                and dns.get("enable") and all(actual.get(k)==dns.get(k) for k in (
                    "enable","enhanced-mode","nameserver","nameserver-policy","fallback","direct-nameserver"))
                and set(state["members"])==set(members) and cfg.get("rules")
                and view.runtime.get("rules")==cfg.get("rules")
                and all(x in (view.runtime.get("proxies")or[]) for x in cfg.get("proxies",[])))


def probe(paths,report=lambda t:None):
    view=scan(paths)
    rec=view.managed.get(view.current)
    require(rec,"启用澄路新卡后可测试真实专线。")
    cfg=card_file(view,rec)
    require(matches_runtime(view,rec,active_state(paths)),"生效配置与新卡不一致，已取消联网测试。")
    allowed=[z["name"]for z in cfg["proxies"]]
    wanted=[h for h in DOMAINS if any(
        r in ("DOMAIN,"+h+","+AI,"DOMAIN-SUFFIX,"+h+","+AI) or
        r.startswith("DOMAIN-SUFFIX,")and r.endswith(","+AI)and h.endswith("."+r.split(",")[1])
        for r in cfg.get("rules",[]))]
    require(wanted,"当前未选中默认检测域名。")
    results=[]
    for host in wanted:
        report("检查加密连接 · "+host)
        try:results.append(single_probe(paths,host,allowed))
        except Exception as e:results.append(dict(host=host,error=display_error(e)))
    return results


def check_loaded(paths,record):
    view=scan(paths)
    require(view.current==record["uid"],"Clash 当前选卡与本次新卡不符。")
    require(view.current in view.managed,"卡片内容已修改，请重读。")
    cfg=card_file(view,record)
    rt=view.runtime
    members=[x["name"]for x in cfg["proxies"]]
    a=active_state(paths)
    require(a["ai"]==AI and a["current"]==view.current and set(a["members"])==set(members)
            and a["node"]in members,"运行中内核未载入专线成员。")
    require(a["mode"].lower()=="rule"and a["tun"],"内核尚未启用规则和虚拟网卡。")
    require(rt.get("rules")==cfg.get("rules"),"Clash 全局扩展或内核改变了生效规则。")
    require(all((rt.get("dns")or{}).get(k)==v for k,v in cfg["dns"].items()
                if k in ("enable","nameserver-policy","nameserver","enhanced-mode","fallback","direct-nameserver")),
            "生效 DNS 受到其他设置影响。")
    if record["recipe"]["strict"]:
        require(a["strict"]and "tcp://any:53"in a["hijack"]and bool(set(a["hijack"])&{"any:53","udp://any:53"}),
                "严格路由或 53 端口接管尚未生效。")
    if record["recipe"]["daily"]:
        require(a["daily"]==DAY,"日常分组尚未就绪。")
        _,pipe=controller(paths)
        allp=get(pipe,"/proxies")["proxies"]
        require(len(allp[DAY]["all"])>1 and allp.get(a["region"]),"日常来源尚未就绪。")
        require(not set(members)&set(allp[DAY]["all"]),"日常分组意外引用 AI 节点。")
    return a


def handover(paths,item,cancel,report,undo=False,repair=False,network=False):
    """Call only after explicit confirmation. Nothing is written before Clash exits."""
    if not (undo or repair or network):
        require(item.checked and item.checked==item.stamp,"请重新预检。")
        require(not item.previous,"已有订阅时，请先仅新增，再由你在 Clash 手动选卡。")
    require(paths.exe.is_file(),"请先找到 Clash Verge 的安装目录。")
    was_running=active_clash()
    wait_closed(paths,cancel,report)
    require(not cancel.is_set(),"已取消。")
    report("正在提交本机事务，请保持澄路开启…")
    receipt=dict(time=now(),kind="network"if network else "repair"if repair else"restore"if undo else"new",
                 committed=False,loaded=False)
    try:
        if network:
            receipt["skip"]=network_only(paths,item["uid"],item["changes"],undo=undo)
            receipt["uid"]=item["uid"]
        elif repair:
            recover_transaction(paths)
        elif undo:
            receipt["skip"]=restore(paths,item["uid"])
            receipt["uid"]=item["previous"]
        else:
            rec=commit(paths,item,passive=False)
            receipt["uid"]=rec["uid"]
        receipt["committed"]=True
    except BaseException:
        if was_running and not journal(paths).exists()and not active_clash():launch(paths)
        raise
    report("新配置已写入，等待 Clash Verge 启动…" if not(undo or repair or network) else "正在重新打开 Clash Verge…")
    try:
        launch(paths)
    except Exception:
        if not active_clash()and not(undo or repair or network):
            restore(paths,rec["uid"])
            raise Problem("Clash 无法启动，已切回上一张卡。请检查 Clash 安装目录。")
        raise
    deadline=time.monotonic()+50
    error="正在等待内核。"
    while time.monotonic()<deadline:
        try:
            if repair or undo or network:
                a=active_state(paths)
                require(repair or a["current"]==receipt["uid"],"尚未确认原选卡。")
                if network and not undo:
                    rec=revision(paths,receipt["uid"])
                    require(rec,"未找到原选卡。")
                    a=check_loaded(paths,rec)
            else:
                a=check_loaded(paths,rec)
            receipt["loaded"]=True
            receipt["mode"]=a["mode"]
            receipt["tun"]=a["tun"]
            break
        except Exception as e:
            error=display_error(e)
            time.sleep(.9)
    if not receipt["loaded"]:
        receipt["detail"]=error
        if not (undo or repair or network)and not active_clash():
            restore(paths,rec["uid"])
            launch(paths)
            receipt["detail"]="未检测到新卡内核，已恢复上一张卡。"
    if not(undo or repair or network):
        receipt["originals_ok"]=unchanged(paths,rec["originals"])
    persist(paths.state/"last.dpapi",receipt)
    return receipt

