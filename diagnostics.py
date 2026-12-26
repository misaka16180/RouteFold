"""An explicit local snapshot. Reports use fixed vocabulary and counts, never connection details."""
from __future__ import annotations
from collections import Counter
import time
from base import VERSION, require, read_doc
from routing import AI, DAY, split_rule, domain_key, CN_POLICY, CN_DOH
from sources import scan
from engine import controller, classify, get, dns_state


def live_labels(cfg):
    result={}
    for text in cfg.get("rules") or []:
        if not isinstance(text,str):continue
        body,dest,_=split_rule(text)
        if dest!=AI:continue
        key=domain_key(body)
        if key:result[key]=True
    return result


def counts_for(rows,labels,allowed):
    counts=Counter()
    for item in rows:
        meta=item.get("metadata") or {}
        name=str(meta.get("host") or "").lower().rstrip(".")
        if not name:
            counts["unknown"]+=1
            continue
        parts=name.split(".")
        if "="+name not in labels and not any(".".join(parts[i:]) in labels for i in range(len(parts)-1)):
            continue
        kind=classify(item)
        if kind=="已阻止":counts["blocked"]+=1
        elif kind==AI and (item.get("chains") or [""])[0] in allowed:counts["verified"]+=1
        else:counts["other"]+=1
    return counts


def snapshot(paths):
    from rf_tasks import matches_runtime
    view=scan(paths)
    labels=live_labels(view.runtime)
    state,checks=dns_state(paths,labels or None)
    rec=view.managed.get(view.current)
    verified=bool(rec and matches_runtime(view,rec,state))
    pid,pipe=controller(paths)
    rows=get(pipe,"/connections").get("connections") or []
    require(state["pid"]==pid and view.current==state["current"]==read_doc(paths.index).get("current"),
            "读取时选卡或内核发生变化，请重试。")
    summary=counts_for(rows,labels,state["members"] if verified else [])
    dns=view.runtime.get("dns") or {}
    table=dns.get("nameserver-policy") or {}
    mode=("分区加密" if table.get(CN_POLICY)==list(CN_DOH) else
          "独立直连解析" if dns.get("direct-nameserver") else "未确认分区")
    tips=[]
    if not rec:tips.append("当前卡缺少可验证的澄路记录。先核对 Clash 的选卡，手动改过的文件需要重新预检。")
    elif not verified:tips.append("选卡与生效配置尚未核对通过。检查规则模式、虚拟网卡、全局覆写和代理组。")
    if not state["strict"] or "tcp://any:53" not in state["hijack"]:
        tips.append("系统 DNS 接管不完整。如需严格路由，先检查局域网或 VPN 兼容性，再单独确认全局选项。")
    if mode=="未确认分区":tips.append("若国内直连站点出现 TLS 错误，试用分区加密，预检并切换新卡。")
    if summary["other"]:tips.append("请在实时连接中逐条核对其他路径，尤其是换卡前建立的长连接。")
    if not summary["verified"]:tips.append("本次没有可确认的专线连接。打开所选 AI 服务再检查，空闲时可能为零。")
    lines=[f"澄路 RouteFold {VERSION}    {time.strftime('%Y-%m-%d %H:%M:%S')}","",
           "当前卡与运行配置"+("已核对" if verified else "待核对"),
           f"专线域名条件 {len(labels)} 条    解析方案 {mode}",
           "运行检查"]
    lines.extend(("✓  " if ok else "○  ")+name+"  ·  "+desc for name,ok,desc in checks)
    lines.extend(["","当前可见连接（仅按目标域名统计）",
                  f"已核对专线 {summary['verified']}    阻断 {summary['blocked']}    其他或未核实 {summary['other']}",
                  f"另有 {summary['unknown']} 条连接没有主机名，无法按域名归类。","","建议"])
    lines.extend("• "+t for t in (tips or ["通过本次配置检查。可另行验证浏览器实际解析出口。"]))
    lines.extend(["","仅反映采样时刻。无法据此判断全部历史流量、套餐扣费或账号状态。"])
    return "\n".join(lines)
