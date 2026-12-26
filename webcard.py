"""Recognise an unmodified, local web export by recompiling every rule and group.

No authorisation follows from the metadata itself. This module only reads data.
"""
from dataclasses import asdict, replace
import json
import re

from base import require
from routing import Recipe, CATALOG, DNS_MODES, REGIONS, compile_plan, parse_target
from sources import Source, safe_node
from records import fingerprint


def recognize(view,card,name,cfg):
    meta=cfg.get("x-routefold")
    require(isinstance(meta,dict) and set(meta)=={"format","services","custom","dns","region"} and
            type(meta["format"]) is int and meta["format"]==1,"无法识别此版本的网页卡。")
    services=meta["services"]
    require(isinstance(services,list) and len(services)<=len(CATALOG) and
            services==[s for s in CATALOG if s in services],"网页卡服务清单不符。")
    custom=meta["custom"]
    require(isinstance(custom,list) and len(custom)<=1000 and
            all(isinstance(k,str) and parse_target(k)==k for k in custom),"网页卡自定义地址不符。")
    uid=card["uid"]
    require(card["type"]=="local" and re.fullmatch(r"[\w-]{1,80}",uid) and
            meta["dns"] in DNS_MODES and meta["region"] in REGIONS,"请导入本地卡。")
    main=cfg["proxies"]
    require(isinstance(main,list) and 1<=len(main)<=2,"专线数量不符。")
    nodes=[]
    for raw,prefix in zip(main,("首选 · ","备用 · ")):
        require(raw["name"].startswith(prefix),"专线名称不符。")
        nodes.append(safe_node(dict(raw,name=raw["name"][len(prefix):])))
    require(len({p["name"] for p in nodes})==len(nodes),"专线名称重复。")
    prefix="web_"+uid+"_"
    inputs=[Source(prefix+"ai",name+" · 专线","网页快照",nodes)]
    config=Recipe(ai_source=inputs[0].uid,ai_node=nodes[0]["name"],region=meta["region"],keep=False,
                  services=services,custom=custom,strict=meta["dns"]!="compat",
                  split_cn=meta["dns"]=="balanced",inline_daily=True)
    if len(nodes)>1:
        config.spare_source=inputs[0].uid
        config.spare_node=nodes[1]["name"]
    daily=cfg.get("proxy-providers")
    if daily:
        require(set(daily)=={"rf-daily-1"},"日常分组不符。")
        raw=daily["rf-daily-1"]["payload"]
        require(isinstance(raw,list) and 0<len(raw)<=5000,"日常节点数量不符。")
        safe=[safe_node(p) for p in raw]
        require(not any(p.get("skip-cert-verify") for p in safe),"日常节点关闭了证书校验。")
        inputs.append(Source(prefix+"day",name+" · 日常","网页快照",safe))
        config.daily=[inputs[-1].uid]
    require(not any(view.find(s.uid) for s in inputs),"此来源标识已存在。")
    verify_view=replace(view,inputs=inputs,config={**view.config,"ipv6":True})
    q=compile_plan(verify_view,config,preview_only=True)
    body={k:v for k,v in cfg.items() if k!="x-routefold"}
    def canonical(value):
        return json.dumps(value,sort_keys=True,allow_nan=False,separators=(",",":"))
    require(canonical(q.data)==canonical(body),"卡片与本机编译结果不同。")
    return dict(uid=uid,file=card["file"],name=name,mode="web",at=int(card.get("updated") or 0),
                previous="",previous_name="原卡",changes=[],recipe=asdict(config),
                payload_hash=fingerprint(q.payload),rules_hash=q.rules_hash),inputs
