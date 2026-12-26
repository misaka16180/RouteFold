/* RouteFold Web compiler. No fetch, storage or remote subscription resolution. */
(function (root) {
  "use strict";
  const spec = root.RouteFoldCatalog, yaml = root.jsyaml;
  class InputError extends Error {}
  const check = (test, reason) => { if (!test) throw new InputError(reason); };
  const isObject = v => v !== null && typeof v === "object" && !Array.isArray(v);
  const bytes = s => new TextEncoder().encode(s).byteLength;
  const sourceLimit=3*1024*1024,profileLimit=10*1024*1024;
  const commonError = "请使用含 proxies 列表的 Clash YAML 或常见节点链接。";
  const nodeLabels = new RegExp(spec.labels);
  const uuid = /^[\da-f]{8}-[\da-f]{4}-[\da-f]{4}-[\da-f]{4}-[\da-f]{12}$/i;
  const blocked = new Set([...spec.dangerous, "__proto__", "prototype", "constructor", "plugin", "plugin-opts",
                           "dialer_proxy", "proxy-provider","ca-file","private-key-file","tls-cert","client-key-file",
                           "interface_name", "listeners", "external-controller", "external-controller-pipe", "external-ui"]);
  const reserved = new Set([...spec.reserved, spec.ai,spec.day,...Object.keys(spec.regions)]);
  const unpack = value => {
    const compact = value.replace(/\s+/g, "").replace(/-/g,"+").replace(/_/g,"/");
    check(compact.length <= 3*1024*1024 && /^[a-zA-Z0-9+/]+={0,2}$/.test(compact), "无法读取 Base64 内容。");
    try {
      return new TextDecoder("utf-8",{fatal:true}).decode(Uint8Array.from(atob(compact), c => c.charCodeAt(0)));
    } catch {throw new InputError("无法读取 Base64 内容，请改用原始 YAML。");}
  };
  function budgetTree(value) {
    let entries=0, length=0;
    const path=new Set();
    const visit=(target,depth)=>{
      check(depth<=24 && ++entries<=110000, "文件层级或条目过多。请精简后重试。");
      if (typeof target==="string") length+=target.length;
      check(length<=4*1024*1024,"展开后文件过大。请精简节点后再试。");
      if(!target || typeof target!=="object")return;
      check(!path.has(target),"不支持循环引用。");
      path.add(target);
      for(const key of Object.keys(target)){
        check(!["__proto__","prototype","constructor"].includes(key),"文件含有不允许的键。");
        length+=key.length;
        visit(target[key],depth+1);
      }
      path.delete(target);
    };
    visit(value,0);
  }
  function validateObject(obj,depth=0) {
    check(depth<=12,"节点过于复杂。");
    if(Array.isArray(obj))return obj.forEach(x=>validateObject(x,depth+1));
    if(isObject(obj)) {
      for(const [k,v] of Object.entries(obj)){
        const field=k.toLowerCase().replace(/_/g,"-");
        check(!blocked.has(k.toLowerCase()) && !blocked.has(field) && /^[\w-]{1,80}$/.test(k),"该节点依赖插件、外部文件或其他代理。");
        check(!/^(?:skip-cert-verify|insecure|allowinsecure)$/.test(field) || v===false,"节点跳过证书验证。");
        validateObject(v,depth+1);
      }
    } else if(typeof obj==="string"){
      check(obj.length<32768 && !/[\x00-\x08\x0b\x0c\x0e-\x1f]/.test(obj),"节点数据无效。");
    } else check(obj===null || typeof obj==="boolean" || Number.isFinite(obj),"不支持的节点数据。");
  }
  function normalizeHost(input,allowIP=false){
    const value=String(input||"").trim().toLowerCase().replace(/\.$/,"");
    check(!!value && !/[\s/\\@%#?,\x00-\x1f]/.test(value),"请填写完整的主机名。");
    let host="";
    try{
      const formatted=value.includes(":") && !value.startsWith("[") ? "["+value+"]" : value;
      host=new URL("https://"+formatted).hostname.replace(/^\[|\]$/g,"");
    }catch { throw new InputError("请填写合法的主机名。"); }
    if (/^\d+\.\d+\.\d+\.\d+$/.test(host)||host.includes(":")){
      check(allowIP && !/^(?:0\.|127\.|169\.254\.|(?:22[4-9]|23\d|24\d|25[0-5])\.|::$|::1$|::ffff:|fe[89ab]|ff)/i.test(host),
            "请填写完整的公网域名，节点不能指向本机或链路本地地址。");
      return host;
    }
    check(host.includes(".") && host.length<=253 && !/\.(?:localhost|local|\d+)$/.test(host) &&
      host.split(".").every(part=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part)),"请填写完整域名，如 api.example.org。");
    return host;
  }
  function safeNode(raw,i=0){
    check(isObject(raw),"节点格式无效。");
    validateObject(raw);
    const n={...raw};
    n.type=String(n.type||"").toLowerCase();
    check(spec.protocols.includes(n.type),"不支持该协议。");
    n.name=String(n.name||("节点 "+(i+1))).trim();
    check(n.name && n.name.length<=160 && !nodeLabels.test(n.name) && !reserved.has(n.name.toUpperCase()) &&
      !/([,#\x00-\x1f\x7f-\x9f\u200b-\u200f\u202a-\u202e\u2066-\u2069\ufeff]|:\/\/|token=|@.+[.]\w+\b|authorization\s*[:=]|[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/i.test(n.name),
       "节点名称不适合展示。");
    n.server=normalizeHost(n.server,true);
    check(/^\d{1,5}$/.test(String(n.port)) && Number(n.port)>=1 && Number(n.port)<=65535,"端口无效。");
    n.port=Number(n.port);
    if(["vmess","vless"].includes(n.type))check(uuid.test(n.uuid),"UUID 格式有误。");
    if(["ss","ssr","trojan","anytls","hysteria2","snell"].includes(n.type)) {
      check((typeof n.password==="string" && n.password.length>0) || (typeof n.psk==="string" && n.psk.length>0),
            "口令缺失或格式有误，纯数字口令请加引号。");
    }
    if(n.type==="ss")check(typeof n.cipher==="string" && n.cipher,"SS 节点缺少加密方式。");
    if(n.type==="tuic")check(n.token || (uuid.test(n.uuid)&&n.password),"TUIC 凭证不完整。");
    if(n.network)check(["tcp","ws","http","h2","grpc"].includes(n.network),"不支持此传输方式。");
    return n;
  }

  function link(text,i) {
    const cut=text.indexOf("://");
    let type=text.slice(0,cut).toLowerCase();
    if(type==="hy2")type="hysteria2";
    if(type==="socks")type="socks5";
    check(["vless","vmess","trojan","ss","socks5","http","hysteria2","anytls"].includes(type),commonError);
    const body=text.slice(cut+3).split("#")[0];
    const name=decodeURIComponent(text.split("#").slice(1).join("#"))||type.toUpperCase()+" "+String(i+1).padStart(2,"0");
    if(type==="vmess"){
      const v=JSON.parse(unpack(body));
      check(isObject(v) && Object.entries(v).every(([k,x])=>
         !/^(?:skip-cert-verify|insecure|allowinsecure)$/i.test(k.replace(/_/g,"-")) || /^(0|false)$/i.test(String(x))),
         "该节点跳过证书验证。");
      const n={name:v.ps||name,type,server:v.add,port:v.port,uuid:v.id,alterId:Number(v.aid||0),
               network:v.net||"tcp",cipher:v.scy||"auto",tls:v.tls==="tls",udp:true};
      check(["ws","tcp","grpc"].includes(n.network),"VMess 传输方式不受支持。");
      if(v.sni)n.servername=v.sni;
      if(v.fp)n["client-fingerprint"]=v.fp;
      if(v.host && n.network==="tcp")check(!v.type||v.type==="none","请使用该传输的 YAML。");
      if(n.network==="ws")n["ws-opts"]={path:v.path||"/",headers:{Host:v.host||v.add}};
      if(n.network==="grpc")n["grpc-opts"]={"grpc-service-name":v.path||""};
      return n;
    }
    let content=body;
    if(type==="ss"&&!body.split("?")[0].includes("@")){
      const raw=unpack(body.split("?")[0].replace(/\/$/,""));
      const mid=raw.lastIndexOf("@");
      check(mid>0,"SS 链接格式错误。");
      content=encodeURIComponent(raw.slice(0,mid).split(":")[0])+":"+encodeURIComponent(raw.slice(0,mid).split(":").slice(1).join(":"))+
              raw.slice(mid)+(body.includes("?")?"?"+body.split("?")[1]:"");
    }
    const u=new URL("node://"+content),q=Object.fromEntries(u.searchParams.entries());
    for(const [k,x] of u.searchParams){
      const field=k.toLowerCase().replace(/_/g,"-");
      check(!blocked.has(k.toLowerCase()) && !blocked.has(field) && (!/^(?:allowinsecure|insecure|skip-cert-verify)$/.test(field) || /^(0|false)$/i.test(x)),
            "节点要求关闭证书校验或使用插件。");
    }
    const n={name,type,server:u.hostname,port:u.port,udp:type!=="http"};
    const user=decodeURIComponent(u.username),pass=decodeURIComponent(u.password);
    if(type==="ss"){
      const token=pass?user+":"+pass:unpack(user);
      const sep=token.indexOf(":");check(sep>0,"SS 链接格式错误。");
      n.cipher=token.slice(0,sep);n.password=token.slice(sep+1);
    }else if(type==="socks5"||type==="http"){
      check(!u.pathname||u.pathname==="/","HTTP 订阅地址请先在 Clash 下载为文件。");
      if(user){n.username=user;n.password=pass;}
    }else{
      if(type==="vless"){
        n.uuid=user;
        check(["none","","tls","reality"].includes(q.security||""),"无法识别 VLESS 安全参数。");
        n.tls=["tls","reality"].includes(q.security);
        if(q.flow)n.flow=q.flow;
        if(q.security==="reality"){
          check(q.pbk && q.sni,"Reality 缺少关键字段。");
          n["reality-opts"]={"public-key":q.pbk,"short-id":q.sid||""};
        }
        if(q.encryption&&q.encryption!=="none")n.encryption=q.encryption;
      }else n.password=user+(pass?":"+pass:"");
      if(["vless","trojan"].includes(type)){
        n.network=q.type||"tcp";
        if(n.network==="ws"){
          n["ws-opts"]={path:q.path||"/"};
          if(q.host)n["ws-opts"].headers={Host:q.host};
        }
        if(n.network==="grpc")n["grpc-opts"]={"grpc-service-name":q.serviceName||""};
        if(["http","h2"].includes(n.network))throw new InputError("此传输请使用原始 YAML。");
      }
      if(q.sni)n[type==="vless"?"servername":"sni"]=q.sni;
      if(q.alpn)n.alpn=q.alpn.split(",");
      if(q.fp)n["client-fingerprint"]=q.fp;
      if(type==="hysteria2"&&q.obfs){n.obfs=q.obfs;n["obfs-password"]=q["obfs-password"]||"";}
    }
    return n;
  }
  function restoreCard(obj){
    const m=obj["x-routefold"],bad="文件经过修改或版本不同，无法完整恢复，请改用原始订阅。";
    check(isObject(m) && m.format===1 && Array.isArray(m.services) && Array.isArray(m.custom) &&
      m.custom.every(v=>typeof v==="string") && Array.isArray(obj.proxies) && [1,2].includes(obj.proxies.length),bad);
    const nodes=obj.proxies.map((p,i)=>{
      const prefix=i?"备用 · ":"首选 · ";
      check(isObject(p) && typeof p.name==="string" && p.name.startsWith(prefix),bad);
      return safeNode({...p,name:p.name.slice(prefix.length)},i);
    });
    const pool=obj["proxy-providers"]?.["rf-daily-1"]?.payload||[];
    check(Array.isArray(pool) && pool.length<=5000,bad);
    const draft={primary:nodes[0],spare:nodes[1],daily:pool.map(safeNode),region:m.region,
                 services:m.services,raw:m.custom.join("\n"),dns:m.dns};
    const normalize=v=>Array.isArray(v)?v.map(normalize):isObject(v)?
       Object.fromEntries(Object.keys(v).sort().map(k=>[k,normalize(v[k])])):v;
    check(JSON.stringify(normalize(obj))===JSON.stringify(normalize(build(draft))),bad);
    return {nodes,skipped:0,restored:draft};
  }
  function parse(raw){
    check(typeof raw==="string" && raw.length<=profileLimit,"文件超过 10 MiB，请精简后再试。");
    const size=bytes(raw),large=size>sourceLimit;
    check(!large || (size<=profileLimit && /^\uFEFF?# RouteFold [\d.]+ \| /.test(raw)),
          "普通来源最多 3 MiB，澄路网页导出的配置最多 10 MiB。");
    let text=raw.replace(/^\uFEFF/,"").trim();
    check(text,"还没有输入内容。");
    if(/^[\w+/=\s-]+$/.test(text))text=unpack(text).trim();
    check(!/^https:\/\//i.test(text),"这是订阅网址。网页不会请求该地址，请在 Clash 里打开订阅文件，或用桌面版读取 HTTPS 订阅。");
    const links=/^[\da-z+.-]+:\/\//i.test(text);
    let list;
    if(links)list=text.split(/\r?\n/).map(s=>s.trim()).filter(line=>line&&!line.startsWith("#"));
    else{
      let obj;
      try{ obj=yaml.load(text,{schema:yaml.JSON_SCHEMA,maxDepth:24,maxTotalMergeKeys:0}); }
      catch{throw new InputError("无法读取 YAML，请检查缩进、重复字段或格式。");}
      budgetTree(obj);
      if(obj && Object.hasOwn(obj,"x-routefold"))return restoreCard(obj);
      check(!large,"普通来源最多 3 MiB，请精简节点后再试。");
      list=Array.isArray(obj)?obj:obj?.proxies;
      if(!list && obj?.["proxy-providers"])throw new InputError("文件只引用远程节点集合，请导入包含实际节点的原始订阅文件。");
    }
    check(Array.isArray(list) && list.length>0,commonError);
    check(list.length<=5000,"最多读取 5,000 个节点。");
    const seen=new Set(),nodes=[];
    let last;
    list.forEach((v,i)=>{
      try{
        const n=safeNode(links?link(v,i):v,i);
        check(!seen.has(n.name),"存在同名节点。");
        seen.add(n.name);nodes.push(n);
      }catch(e){if(e instanceof InputError)last=e.message;}
    });
    check(nodes.length,"未找到可用节点。"+(last||commonError));
    return {nodes,skipped:list.length-nodes.length};
  }

  function plainHost(input){
    let v=String(input||"").trim();
    if(v.includes("://")||v.includes("/")||/:\d+$/.test(v)){
      let u;
      try{u=new URL(v.includes("://")?v:"https://"+v);}catch{throw new InputError("主机名或网址无效。");}
      check(/^https?:$/.test(u.protocol) && !u.username && !u.password,"请填写不带账号、口令的网址。");
      v=u.hostname;
    }
    return normalizeHost(v);
  }
  function targets(raw){
    const out=new Set();
    for(const [i,row] of raw.split(/\r?\n/).entries()){
      const s=row.trim().toLowerCase();
      if(!s||s.startsWith("#"))continue;
      try{
        const exact=s.startsWith("=");
        const h=plainHost(s.replace(/^(?:=|\*\.|\+\.)/,""));
        check(!spec.broad.includes(h)&&!h.endsWith(".cn")&&h!=="deepseek.com"&&!h.endsWith(".deepseek.com"),
            "域名范围过宽或属于国内服务，请填写具体的海外 AI 主机。");
        out.add((exact?"=":"")+h);
      }catch(e){throw new InputError("第 "+(i+1)+" 行"+(e instanceof InputError?" · "+e.message:"无法识别。"));}
    }
    check(out.size<=1000,"最多自定义 1,000 个域名。");
    return [...out];
  }
  function collect(services,raw=""){
    const selected=Object.keys(spec.services).filter(k=>services.includes(k));
    const custom=targets(raw);
    const labels=[...new Set([...selected.flatMap(k=>spec.services[k]),...custom])];
    check(labels.length,"至少选择一种服务，或添加一个自定义域名。");
    return {selected,custom,labels};
  }
  function match(input,labels){
    const h=plainHost(input);
    if(labels.includes("="+h))return "="+h;
    return labels.filter(k=>!k.startsWith("=")&&(k===h||h.endsWith("."+k))).sort((a,b)=>b.length-a.length)[0]||"";
  }
  function endpoint(n){return n.server.toLowerCase()+"|"+String(n.port);}
  function separate(list,picks){
    const avoid=new Set(picks.filter(Boolean).map(endpoint));
    return list.filter(n=>!avoid.has(endpoint(n))&&!reserved.has(n.name.toUpperCase())&&
        !n.name.startsWith("首选 · ")&&!n.name.startsWith("备用 · "));
  }
  function tally(list){
    const counts={};
    for(const [key,pattern] of Object.entries(spec.regions)){
      const regex=pattern?new RegExp(pattern.replace("(?i:","(?:"),"i"):null;
      const n=regex?list.filter(x=>regex.test(x.name)).length:list.length;
      if(n)counts[key]=n;
    }
    return counts;
  }
  function build(input) {
    const {selected,custom,labels}=collect(input.services,input.raw);
    const picks=[safeNode(input.primary)];
    if(input.spare){
      check(input.primary.name!==input.spare.name && endpoint(input.primary)!==endpoint(input.spare),"请为备用选择不同的节点。");
      picks.push(safeNode(input.spare,1));
    }
    const available=separate((input.daily||[]).map(safeNode),picks);
    check(!input.daily?.length||available.length,"日常来源与 AI 节点重合，请更换文件或改为仅 AI。");
    check(new Set(available.map(n=>n.name)).size===available.length,"日常来源中存在同名节点。");
    const counts=tally(available);
    const region=available.length?input.region:spec.all;
    check(!available.length || Object.hasOwn(counts,region),"请选择有可用节点的地区。");
    const mode=input.dns;
    check(Object.hasOwn(spec.resolver,mode),"请选择 DNS 方案。");
    const cfg=structuredClone(spec.common);
    cfg.proxies=picks.map((n,i)=>({...n,name:(i===0?"首选 · ":"备用 · ")+n.name}));
    cfg["proxy-groups"]=[{...(input.spare?spec.spare:spec.single),proxies:cfg.proxies.map(n=>n.name)}];
    if(available.length){
      const order=[region,...Object.keys(counts).filter(k=>k!==region)];
      cfg["proxy-providers"]={"rf-daily-1":{...spec.provider,payload:available}};
      cfg["proxy-groups"].push({...spec.daily,proxies:order},...order.map(k=>spec.countries[k]));
    }
    cfg.dns=structuredClone(spec.resolver[mode]);
    if(!available.length)cfg.dns.nameserver=spec.aiDoH;
    const dnsKeys={};
    cfg.rules=[];
    for(const label of labels){
      const exact=label.startsWith("=");
      const host=exact?label.slice(1):label;
      const head=(exact?"DOMAIN,":"DOMAIN-SUFFIX,")+host+",";
      cfg.rules.push(head+spec.ai,head+"REJECT");
      dnsKeys[(exact?"":"+.")+host]=spec.aiDoH;
    }
    cfg.dns["nameserver-policy"]={...dnsKeys,...cfg.dns["nameserver-policy"]};
    cfg.rules.push(...(available.length?spec.tail:spec.standalone));
    cfg["x-routefold"]={format:1,services:selected,custom,dns:mode,region};
    return cfg;
  }
  function exportYaml(input){
    check(!input.demo,"体验节点是示例，不能导出，请先使用自己的文件。");
    const cfg=build(input);
    const header="# RouteFold "+spec.version+" | Private local profile. Contains credentials. Do not share.\n";
    let content;
    try{
      content=yaml.dump(cfg,{noRefs:true,lineWidth:-1,quotingType:"'",noCompatMode:false,forceQuotes:true});
      check(bytes(header+content)<=profileLimit,"生成的文件过大，请减少节点数量。");
      const back=yaml.load(content,{schema:yaml.JSON_SCHEMA,maxDepth:24});
      budgetTree(back);
      check(JSON.stringify(cfg)===JSON.stringify(back),
          "YAML 回读结果有差异，未导出。");
    }catch(e){throw e instanceof InputError?e:new InputError("无法验证导出文件，请检查配置。");}
    return header+content;
  }
  root.RouteFold=Object.freeze({parse,plainHost,targets,collect,match,separate,tally,build,exportYaml,InputError,endpoint});
})(globalThis);
