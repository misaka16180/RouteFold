"""Pure compiler: subscriptions supply data, Clash Verge remains the network engine."""
from __future__ import annotations
import copy
import re
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path

from base import Problem, digest, dump_json, dump_yaml, hostname, read_doc, require, short_id, title
from sources import LABELS, Scan, Source, GENERATED

AI, DAY = "AI 专线", "日常分流"
CN_POLICY = "geosite:cn"
LOCAL_DOH = ("https://223.5.5.5/dns-query","https://223.6.6.6/dns-query")
CN_DOH = tuple(url+"#DIRECT" for url in LOCAL_DOH)
DNS_MODES = {
    "balanced": ("分区加密  ·  推荐","AI 走专线解析，国内站点用国内加密 DNS，其余跟随日常线路。适合国内直连和海外代理并用。"),
    "private": ("统一代理解析","AI 走专线解析，其他站点也用代理解析。国内直连站点可能分配到较远或不可达的地址。"),
    "compat": ("直连兼容","AI 使用专线解析，允许 .cn 和直连流量用国内加密 DNS。检测页可能显示多地解析器。"),
}
US, ALL, JP, SG = "美国自动", "全区自动", "日本自动", "新加坡自动"
REGIONS = {
    US:r"美国|美西|美东|🇺🇸|洛杉矶|圣何塞|纽约|西雅图|(?i:\b(?:US|USA|United States)\b)",
    ALL:"",
    JP:r"日本|东京|大阪|🇯🇵|(?i:\b(?:JP|Japan)\b)",
    SG:r"新加坡|狮城|🇸🇬|(?i:\b(?:SG|Singapore)\b)",
}
URL204 = "http://cp.cloudflare.com/generate_204"
AI_URL = "https://www.gstatic.com/generate_204"
STATIC = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
REMOTE_ROOTS = {"google.com","googleapis.com","googleusercontent.com","gstatic.com","microsoft.com",
                "github.com","cloudflare.com","amazonaws.com","com.cn","co.uk","github.io","azure.com"}
SITES = {
 "OpenAI · Codex": """openai.com chatgpt.com chat.com oaistatic.com oaiusercontent.com oaistatsig.com
    chatgpt.livekit.cloud openaiassets.blob.core.windows.net openaicomproductionae4b.blob.core.windows.net
    openaiapi-site.azureedge.net production-openaicom-storage.azureedge.net openaicom.imgix.net
    openaicom-api-bdcpf8c6d2e9atf6.z01.azurefd.net openai.com.cdn.cloudflare.net cdn.openaimerge.com sora.com""",
 "Gemini · Antigravity": """gemini.google.com gemini.google gemini.gstatic.com gemini.googleusercontent.com
    antigravity.google antigravity.google.com antigravity.static.usercontent.goog antigravity-unleash.goog
    ai.google.dev aistudio.google.com ai.studio notebooklm.google notebooklm.google.com
    aicode.clients.google.com aicode.clients6.google.com
    aicode.googleapis.com aiplatform.googleapis.com generativelanguage.googleapis.com generativelanguage-pa.googleapis.com
    antigravity-pa.googleapis.com antigravity.googleapis.com businessaicode.googleapis.com
    cloudaicompanion.googleapis.com cloudcode-pa.googleapis.com daily-cloudcode-pa.googleapis.com
    jetski-webchannel.googleapis.com gemini-pa.googleapis.com geminicloudaicompanion.googleapis.com
    geminicodeassist.googleapis.com notebooklm-pa.googleapis.com notebooklm.googleapis.com
    aisandbox-pa.googleapis.com appsgenaiserver-pa.googleapis.com""",
 "Claude": "claude.ai claude.com claudeusercontent.com anthropic.com claude.app claude.site claude.ai.cdn.cloudflare.net",
 "Google 登录": "=accounts.google.com =oauth2.googleapis.com =auth.cloud.google",
 "其他 AI": "muse.ai x.ai grok.com perplexity.ai perplexity.com pplx.ai cursor.com cursor.sh cursorapi.com githubcopilot.com copilot.microsoft.com",
}
SITES["Gemini · Antigravity"] += " " + " ".join(
    f"{x}-pa.{y}.google.com" for x in ("alkalicore","alkalimakersuite","geminiweb","appsgenaiserver","webchannel-alkalimakersuite")
    for y in ("clients","clients6"))
CATALOG = {k:v.split()for k,v in SITES.items()}
SYSTEM_GROUPS = set(REGIONS)|{AI, DAY, "GLOBAL"}


def _host_from_text(value):
    try:
        it=urllib.parse.urlsplit(value if "://" in value else "//"+value)
        require(it.scheme in ("","http","https") and it.username is None and it.password is None and
                it.port!=0 and "\\" not in it.netloc,"请填写不带账号或密钥的主机名或 HTTP(S) 网址。")
        return hostname(it.hostname or "")
    except ValueError:
        raise Problem("主机名或网址无效，请检查括号和端口。") from None


def parse_target(value):
    value=value.strip().lower()
    whole=value.startswith("=")
    clean=value[1:] if whole else value.removeprefix("*.").removeprefix("+.")
    h=_host_from_text(clean)
    require(h not in REMOTE_ROOTS and not h.endswith((".cn",".deepseek.com")) and h!="deepseek.com",
            "该地址范围太广或属于国内服务，请输入具体的 AI 主机名。")
    return ("="if whole else "")+h


def targets_text(raw):
    vals=[]
    for line,r in enumerate(raw.splitlines(),1):
        r=r.strip()
        if not r or r.startswith("#"):continue
        try:vals.append(parse_target(r))
        except Problem as e:raise Problem(f"第 {line} 行 · {e}") from None
    require(len(vals)<=1000,"最多一次添加 1,000 个地址。")
    return list(dict.fromkeys(vals))


def clean_match(host, key):
    if key.startswith("="):return host==key[1:]
    return host==key or host.endswith("."+key)


def find_match(value, targets):
    value=value.strip()
    if not value:return ""
    h=_host_from_text(value)
    exact="="+h
    if exact in targets:return exact
    return next((key for key in sorted(targets,key=len,reverse=True)if clean_match(h,key)), "")


@dataclass
class Recipe:
    ai_source:str=""
    ai_node:str=""
    daily:list[str]=field(default_factory=list)
    region:str=US
    keep:bool=True
    strict:bool=True
    services:list[str]=field(default_factory=lambda:list(CATALOG))
    custom:list[str]=field(default_factory=list)
    spare_source:str=""
    spare_node:str=""
    skip_unsafe:bool=False
    check_interval:int=900
    feed:list[str]=field(default_factory=list)
    name:str=""
    split_cn:bool=True
    inline_daily:bool=False

    @property
    def dns_mode(self):
        return ("balanced" if self.split_cn else "private") if self.strict else "compat"

    @classmethod
    def restore(cls,record):
        return cls(**{k:v for k,v in record.items() if k in cls.__dataclass_fields__})


def defaults(scan:Scan, previous=None):
    if previous:
        return Recipe.restore(previous)
    r=Recipe(keep=bool(scan.runtime.get("rules")))
    gr=scan.runtime.get("proxy-groups") or []
    # Only reuse a dedicated, unambiguous choice. Do not guess which provider is premium.
    AI_names={v for g in gr if g.get("name")in {AI,"🤖 AI"} for v in g.get("proxies",[]) if len(g.get("proxies",[]))==1}
    locations=[(s,p)for s in scan.inputs for p in s.nodes if p["name"] in AI_names and not p.get("skip-cert-verify")]
    if len(locations)==1:
        s,p=locations[0]
        r.ai_source=s.uid;r.ai_node=p["name"]
    daypaths={p.get("path","").split("/")[-1]for p in (scan.runtime.get("proxy-providers")or{}).values()if isinstance(p,dict)and p.get("type")=="file"}
    r.daily=[s.uid for s in scan.inputs if s.cache and s.cache in daypaths and s.uid!=r.ai_source]
    if len(r.daily)>1:r.daily=[]
    if not r.ai_source and len(scan.inputs)==1 and len(scan.inputs[0].nodes)==1:
        r.ai_source=scan.inputs[0].uid
        if not scan.inputs[0].risky:r.ai_node=scan.inputs[0].nodes[0]["name"]
    return r


def split_rule(r):
    tail=""
    if r.lower().endswith(",no-resolve"):
        r,tail=r[:-11],",no-resolve"
    body,sep,target=r.rpartition(",")
    if not sep:return "", "", ""
    return body,target.strip(),tail


def domain_key(body):
    p=body.split(",")
    if len(p)!=2 or p[0] not in ("DOMAIN","DOMAIN-SUFFIX"):return ""
    h=p[1].strip().lower().rstrip(".")
    if not re.fullmatch("[a-z0-9._-]+",h):return ""
    return ("="if p[0]=="DOMAIN"else"")+h


def _ai_name(s):
    return s in (AI,"🤖 AI","🤖AI网站","AI","AI 专用","AI服务","OpenAI","ChatGPT") or bool(
        re.fullmatch(r"[^A-Za-z0-9]*(?:openai|chatgpt|gemini|claude|ai|人工智能)(?:服务|分流|网站|专线)?",s,re.I))


def _target_categories(groups, direct_allowed=True):
    """Retain the old direct/block decisions but never import a third-party exit."""
    aliases={}
    for g in groups:
        if not isinstance(g,dict):continue
        name=g.get("name","")
        members=g.get("proxies")or[]
        if _ai_name(name):aliases[name]=AI
        elif g.get("type")=="select" and members and members[0]in ("DIRECT","REJECT","REJECT-DROP","PASS"):
            aliases[name]=members[0]
        else:aliases[name]=DAY if direct_allowed else "DIRECT"
    for _ in range(4):
        for g in groups:
            name=g.get("name","")
            members=g.get("proxies")or[]
            if not _ai_name(name)and g.get("type")=="select" and members and aliases.get(members[0])in ("DIRECT","REJECT","REJECT-DROP","PASS"):
                aliases[name]=aliases[members[0]]
    return aliases


def category_plan(view,groups,enabled):
    """Keep meaningful native category selectors, never copy their old endpoints."""
    aliases=_target_categories(groups,enabled)
    entries=[]
    chosen={v.get("name"):v.get("now") for v in
            (view.cards.get(view.current,{}).get("selected") or []) if isinstance(v,dict)}
    for g in groups:
        name=g.get("name","")
        if (not name or name in SYSTEM_GROUPS or name in STATIC or _ai_name(name)
                or g.get("type")!="select" or g.get("use") or name.startswith("日常 ·")
                or name!=title(name,90) or ","in name):
            continue
        old=list(g.get("proxies")or[])
        if len(old)<2:continue
        choices=[]
        for n in [chosen.get(name)]+old:
            if n not in old:continue
            dest=n if n in STATIC else aliases.get(n,DAY if enabled else "DIRECT")
            if dest not in (DAY,"DIRECT","REJECT","REJECT-DROP"):continue
            if dest not in choices:choices.append(dest)
        if len(choices)>1:entries.append({"name":name,"type":"select","proxies":choices})
        elif choices:aliases[name]=choices[0]
    for g in entries:aliases[g["name"]]=g["name"]
    return aliases,entries


def build_rules(scan,r):
    has_day=bool(r.daily)
    destination=DAY if has_day else "DIRECT"
    labels={}
    for cat in r.services:
        for k in CATALOG.get(cat,[]):labels[k]=cat
    for k in r.feed:labels[parse_target(k)]="GitHub"
    for k in r.custom:labels[parse_target(k)]="手动添加"
    require(len(labels)<=1800,"自定义域名过多。")
    # Place approved destinations ahead of legacy wildcard rules, with an adjacent rejection.
    protected=[];tail_rules=[];non_domain=0;warnings=[]
    original=scan.runtime if r.keep else {}
    require(not r.keep or original.get("rules"),"暂时没有可接续的分流。请选择内置分流。")
    groups=original.get("proxy-groups")or[]
    aliases,_=category_plan(scan,groups,has_day)
    original_rules=original.get("rules")or[]
    require(len(original_rules)<=45000,"当前规则过多，请选内置分流生成。")
    pending=""
    for s in original_rules:
        require(isinstance(s,str)and len(s)<20000,"原有规则含无效内容，请改用内置分流。")
        body,target,extra=split_rule(s)
        if not body:continue
        require(not re.search(r"(?:^|\()(?i:rule-set|sub-rules|script),",body),
                "当前分流依赖外部规则集或子规则。请先用内置分流，原订阅仍会保留。")
        if s==pending:
            pending=""
            continue
        pending=""
        mapped=target if target in STATIC else aliases.get(target, AI if _ai_name(target) else destination)
        if mapped==AI:
            pending=f"{body},REJECT{extra}"
            k=domain_key(body)
            if k:
                labels.setdefault(k,"沿用原卡")
            else:
                non_domain+=1
                protected.extend([f"{body},{AI}{extra}",pending])
        else:
            tail_rules.append(f"{body},{mapped}{extra}")
    require(bool(labels),"至少保留一组 AI 地址，或添加一个专线域名。")
    if not original_rules:
        tail_rules=[
            "DOMAIN,localhost,DIRECT","DOMAIN-SUFFIX,local,DIRECT","IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve","IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve","IP-CIDR6,::1/128,DIRECT,no-resolve",
            "IP-CIDR6,fc00::/7,DIRECT,no-resolve","IP-CIDR6,fe80::/10,DIRECT,no-resolve",
            "DOMAIN-SUFFIX,cn,DIRECT","DOMAIN-SUFFIX,deepseek.com,DIRECT"]
        if has_day:tail_rules+=["GEOSITE,cn,DIRECT","GEOIP,CN,DIRECT"]
    if not any(x.startswith(("MATCH,","FINAL,"))for x in tail_rules):
        tail_rules.append("MATCH,"+destination)
    first=[]
    for k in labels:
        key="DOMAIN,"+k[1:] if k.startswith("=") else "DOMAIN-SUFFIX,"+k
        first.extend((key+","+AI,key+",REJECT"))
    if non_domain:warnings.append(f"沿用 {non_domain} 条其他 AI 匹配条件，包括原有的进程、IP 或关键词规则。")
    return first+protected+tail_rules,labels,warnings


def tally(nodes):
    return {g:sum(1 for node in nodes if not pattern or re.search(pattern,node))for g,pattern in REGIONS.items()}


def dns_config(labels, day, strict, split_cn=True):
    remote=DAY if day else AI
    def doh(out):
        return [f"https://{a}/dns-query#{out}" for a in ("1.1.1.1","1.0.0.1")]
    ai=doh(AI)
    table={k[1:] if k.startswith("=")else"+."+k:ai.copy()for k in labels}
    bootstrap=list(LOCAL_DOH)
    if not strict:table["+.cn"]=bootstrap.copy()
    elif split_cn:table[CN_POLICY]=list(CN_DOH)
    return {"enable":True,"ipv6":True,"enhanced-mode":"fake-ip","fake-ip-range":"198.18.0.1/16",
            "fake-ip-range6":"2001:2::0/64","prefer-h3":False,"respect-rules":False,
            "fake-ip-filter":["+.lan","+.local","localhost"],"default-nameserver":bootstrap,
            "proxy-server-nameserver":bootstrap.copy(),"proxy-server-nameserver-policy":{},
            "nameserver":doh(remote),"nameserver-policy":table,
            "direct-nameserver":[] if strict else bootstrap.copy(),"direct-nameserver-follow-policy":True,
            "fallback":[]}


def net_changes(scan,r):
    """The GUI owns these fields. A local profile alone cannot enable TUN on Windows."""
    changes=[]
    wanted=[("verge","enable_tun_mode",True),("config","mode","rule"),
            ("config","tun.auto-route",True),("config","tun.auto-detect-interface",True)]
    if scan.settings.get("enable_dns_settings"):wanted.append(("verge","enable_dns_settings",False))
    if r.strict:
        wanted.append(("config","tun.strict-route",True))
        dns=list((scan.config.get("tun")or{}).get("dns-hijack") or [])
        if "any:53"not in dns and "udp://any:53"not in dns:dns.append("any:53")
        if "tcp://any:53"not in dns:dns.append("tcp://any:53")
        wanted.append(("config","tun.dns-hijack",dns))
    for file,k,new in wanted:
        obj=scan.config if file=="config"else scan.settings
        names=k.split(".")
        for x in names[:-1]:obj=obj.get(x)or{}
        require(isinstance(obj,dict),"无法读取现有全局选项，请检查 Clash。")
        if obj.get(names[-1])!=new:
            changes.append(dict(file=file,key=k,existed=names[-1]in obj,old=obj.get(names[-1]),new=new))
    return changes


def select_node(scan,uid,name):
    s=scan.find(uid)
    require(s and name,"请在「线路选择」中选好 AI 来源和专线节点。")
    p=s.node(name)
    require(p,"原专线节点已变更，请重新选择。")
    require(not p.get("skip-cert-verify"),"该节点跳过证书验证，不能作为 AI 专线。请选证书验证正常的节点。")
    return copy.deepcopy(p)


def group_plan(scan,r):
    main=select_node(scan,r.ai_source,r.ai_node)
    selected=[main]
    if r.spare_source or r.spare_node:
        selected.append(select_node(scan,r.spare_source,r.spare_node))
        require((selected[0]["server"], selected[0]["port"]) != (selected[1]["server"], selected[1]["port"]),
                "首选和备用的服务器相同，请更换备用节点。")
    protected={(n["server"],n["port"])for n in selected}
    for i,n in enumerate(selected):
        n["name"]=("首选 · "if not i else"备用 · ")+n["name"]
    ai={"name":AI,"type":"select","proxies":[p["name"] for p in selected],"empty-fallback":"REJECT"}
    if len(selected)>1:ai.update(type="fallback",url=AI_URL,interval=300,timeout=6500,lazy=True)
    providers={};names=[]; warnings=[];unsafe=0
    require(len(set(r.daily))==len(r.daily) and len(r.daily)<=12,"日常来源重复或超过 12 份。")
    require(r.check_interval in (300,900,1800,3600),"不支持该检测间隔。")
    for i,uid in enumerate(r.daily):
        src=scan.find(uid)
        require(src,"找不到先前绑定的日常来源，请重新选择。")
        clean=[p for p in src.nodes if (p["server"],p["port"])not in protected and
               not(r.skip_unsafe and p.get("skip-cert-verify"))]
        require(clean,"日常来源没有独立的可用节点。可取消日常来源，仅为 AI 分流。")
        prefix=f"{i+1:02d} · " if len(r.daily)>1 else ""
        names.extend(prefix+p["name"]for p in clean)
        unsafe+=sum(bool(p.get("skip-cert-verify"))for p in clean)
        provider={"health-check":{"enable":True,"url":URL204,"interval":r.check_interval,"lazy":True,
                                  "timeout":6000,"expected-status":"204"}}
        if prefix:provider["override"]={"additional-prefix":prefix}
        if not r.inline_daily and src.file_safe and len(clean)==len(src.nodes) and not r.skip_unsafe and uid not in (r.ai_source,r.spare_source):
            provider.update(type="file",path="./profiles/"+src.cache,interval=3600)
            provider["exclude-filter"]=LABELS
            provider["exclude-type"]="Direct|Reject|RejectDrop|Pass|Compatible"
        else:
            provider.update(type="inline",payload=clean)
        providers[f"rf-daily-{i+1}"]=provider
    if unsafe:warnings.append(f"日常来源内 {unsafe} 条节点跳过证书验证。可在「线路选择」中排除，AI 组已隔离。")
    if not names:return selected,[ai],providers,{},warnings
    require(len(names)==len(set(names)) and not (set(names)&(SYSTEM_GROUPS|set(ai["proxies"]))),"存在重名节点，请为来源修改名称。")
    counts={k:v for k,v in tally(names).items()if v}
    require(r.region in counts,"选定地区没有候选节点。请选择全区自动或有节点的地区。")
    order=[r.region]+[g for g in counts if g!=r.region]
    daily={"name":DAY,"type":"select","proxies":order,"use":list(providers),"empty-fallback":"REJECT"}
    groups=[ai,daily]
    for g in order:
        entry={"name":g,"type":"url-test","url":URL204,"use":list(providers),
               "lazy":True,"tolerance":50,"empty-fallback":"REJECT"}
        if REGIONS[g]:entry["filter"]=REGIONS[g]
        groups.append(entry)
    return selected,groups,providers,counts,warnings


@dataclass
class Plan:
    uid:str
    name:str
    recipe:Recipe
    previous:str
    data:dict=field(repr=False)
    labels:dict=field(repr=False)
    counts:dict
    changes:list
    warnings:list
    originals:dict=field(repr=False)
    rules_hash:str=""
    checked:str=""
    @property
    def payload(self):
        return dump_yaml(self.data)
    @property
    def stamp(self):
        return digest(dump_json([self.uid,self.name,self.previous,asdict(self.recipe),self.changes,self.originals,self.data]))


def compile_plan(scan,r,uid=None,preview_only=False):
    r=copy.deepcopy(r)
    require(not r.name or (len(r.name)<=32 and r.name==title(r.name) and ","not in r.name),"请用简短的方案名，不要填写订阅链接。")
    selected,groups,providers,counts,warnings=group_plan(scan,r)
    if r.keep:
        _,extra_groups=category_plan(scan,scan.runtime.get("proxy-groups")or[],bool(counts))
        groups+=extra_groups
    rules,labels,extras=build_rules(scan,r);warnings+=extras
    key=uid or short_id("Lrf")
    nm="澄路 · "+(r.name or "AI 分流")+" · "+key[-4:].upper()
    cfg={"mode":"rule","log-level":"warning","ipv6":scan.config.get("ipv6",True),
         "allow-lan":False,"profile":{"store-selected":True},"tcp-concurrent":True,
         "find-process-mode":"always","proxies":selected,"proxy-groups":groups,
         "dns":dns_config(labels,bool(counts),r.strict,r.split_cn),"rules":rules}
    if providers:cfg["proxy-providers"]=providers
    if r.keep:
        for l in scan.runtime.get("listeners",[]) or []:
            if isinstance(l,dict) and l.get("type")in ("http","socks","mixed") and l.get("listen")in ("127.0.0.1","::1") and not any(k in l for k in ("proxy","rule","users","dialer-proxy","special-rules"))and isinstance(l.get("port"),int):
                cfg.setdefault("listeners",[]).append({k:l[k]for k in ("name","type","listen","port")if k in l})
            else:
                warnings.append("未沿用非标准监听器。请检查原来使用该端口的应用。")
    if not r.daily:warnings.append("仅 AI 模式，未指定日常代理。其他目标依规则直连或拦截，外部 DNS 使用 AI 专线。")
    if not r.strict:warnings.append("兼容模式允许国内及直连域名使用独立解析器，可能被 DNS 检测识别。")
    elif not r.split_cn:warnings.append("统一代理解析可能使国内直连站点打开缓慢或出现 TLS 错误。遇到此类情况可改为分区加密。")
    if r.keep and any(g.get("use")for g in (scan.runtime.get("proxy-groups")or[]) if g.get("type")=="select"and g.get("name")!=DAY and not str(g.get("name","")).startswith("日常 ·")):
        warnings.append("原卡中的节点集合会被所选日常来源替换，旧卡保留。")
    ctx=scan.paths
    originals={}
    # All existing profiles (including their extensions) are immutable inputs.
    for c in (() if preview_only else scan.cards.values()):
        f=c.get("file")
        if not f:continue
        full=ctx.profiles/f
        if full.is_file():
            from base import safe_child, read_bytes
            originals[f]=digest(read_bytes(safe_child(ctx.profiles,f)))
    name_set={r.ai_source,*r.daily}
    if r.spare_source:name_set.add(r.spare_source)
    for k in name_set:
        s=scan.find(k)
        if s and s.cache and not preview_only:require(s.checksum==originals.get(s.cache),"订阅缓存已更新，请重新扫描。")
    return Plan(key,nm,r,scan.current,cfg,labels,counts,net_changes(scan,r),warnings,originals,
                digest(dump_json(rules)))

