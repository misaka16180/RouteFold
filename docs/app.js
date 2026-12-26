/* The page has no external data channel. All user text goes through textContent. */
(() => {
  "use strict";
  const $=id=>document.getElementById(id);
  const all=q=>Array.from(document.querySelectorAll(q));
  const show=(id,yes=true)=>{$(id).hidden=!yes;};
  const text=(id,str)=>{$(id).textContent=str;};
  const R=globalThis.RouteFold,S=globalThis.RouteFoldCatalog;
  if(!R||!S||!globalThis.jsyaml||!globalThis.structuredClone){show("fatal");return;}
  if(window.self!==window.top){document.body.textContent="请在独立窗口打开澄路，避免泄露订阅。";return;}
  text("ver","v"+S.version);
  const defaultState=()=>({ai:null,daily:null,useDaily:false,demo:false,busy:false,rev:0});
  let state=defaultState(), pasteDest="ai",confirmJob;
  const listen=(id,event,f)=>$(id).addEventListener(event,f);
  const click=(id,f)=>listen(id,"click",f);
  const open=id=>$(id).showModal();
  const fail=(msg,where="problem")=>{
    text(where,msg);show(where);
    $(where).scrollIntoView({block:"nearest"});
  };
  function error(e,where){
    fail(e instanceof R.InputError ? e.message : "文件读取失败。请检查文件格式或改用标准 YAML。",where);
  }
  function protect(f){
    return (...args)=>{try{f(...args);}catch(e){error(e,$("pane2").open?"ruleError":$("pane3").open?"exportError":"problem");}};
  }
  function resetDownload(){
    show("downloaded",false);show("explain",true);show("exportError",false);
  }
  function option(name,value){return new Option(name,String(value));}
  Object.entries(S.services).forEach(([name,hosts])=>{
    const label=document.createElement("label"),box=document.createElement("input"),n=document.createElement("small");
    box.type="checkbox";box.checked=true;box.value=name;box.autocomplete="off";
    box.addEventListener("change",refresh);
    label.className="pick";n.textContent=String(hosts.length);label.append(box,document.createTextNode(name),n);
    $("services").append(label);
  });
  for(const [id,[title]] of Object.entries(S.dns))$("dns").add(option(title,id));
  const selection=()=>all("#services input:checked").map(el=>el.value);
  const edited=()=>!!(state.ai||state.daily||state.useDaily||$("custom").value||
                       $("dns").value!=="balanced"||selection().length!==Object.keys(S.services).length);
  const selectedHosts=()=>R.collect(selection(),$("custom").value);
  function chosen(id){return $(id).value===""?null:state.ai?.nodes[Number($(id).value)]||null;}
  function picks(){
    const first=chosen("primary");
    return [first,$("withSpare").checked?chosen("spare"):null];
  }
  function dailyNodes(){return state.useDaily&&state.daily?R.separate(state.daily.nodes,picks()):[];}
  function firstLine(nodes,skipped=0){
    return "已读取 "+nodes.length+" 个节点"+(skipped?" · 已过滤 "+skipped+" 条":"");
  }
  function renderAI(){
    const list=state.ai?.nodes||[];
    show("dropAI",!list.length);show("readyAI",!!list.length);
    $("primary").replaceChildren(option("请选择可信的首选节点",""),...list.map((n,i)=>option(n.name,i)));
    if(list.length===1||state.demo)$("primary").value="0";
    if(list.length)text("aiCount",firstLine(list,state.ai.skipped));
    $("withSpare").checked=false;renderSpare();
  }
  function renderSpare(){
    const first=chosen("primary");
    const alts=(state.ai?.nodes||[]).map((n,i)=>[n,i]).filter(([n])=>first&&R.endpoint(n)!==R.endpoint(first));
    const old=$("spare").value;
    $("spare").replaceChildren(option("请选择可信的备用节点",""),...alts.map(([n,i])=>option(n.name,i)));
    if(alts.some(([,i])=>String(i)===old))$("spare").value=old;
    if(!alts.length)$("withSpare").checked=false;
    show("spareArea",!!alts.length);show("spareBox",$("withSpare").checked);
  }
  function renderDaily(){
    const enabled=state.useDaily;
    $("day").setAttribute("aria-pressed",String(enabled));
    $("direct").setAttribute("aria-pressed",String(!enabled));
    show("dayBox",enabled);show("readyDay",!!state.daily);show("dropDay",!state.daily);
    show("changeDay",enabled&&!!state.daily);
    const rows=dailyNodes(), counts=R.tally(rows);
    const previous=$("regions").value;
    $("regions").replaceChildren(...Object.entries(counts).map(([key,count])=>option(key+"  ·  "+count+" 个节点",key)));
    $("regions").value=counts[previous]?previous:counts[S.preferred]?S.preferred:S.all;
    if(state.daily&&enabled){
      const skipped=state.daily.skipped+state.daily.nodes.length-rows.length;
      text("dayCount",firstLine(rows,skipped));
      text("regionHint",rows.length?"按节点名识别地区。导入后可在 Clash 的日常分流组里手动选点。":"日常节点与专线重合或名称冲突。请更换来源，或选其他流量直连。");
    }
  }
  function lookup(){
    const output=$("outMatch");output.className="";
    const input=$("query").value;
    if(!input.trim()){output.textContent="输入域名，或点下方示例。";return;}
    try{
      const label=R.match(input,selectedHosts().labels);
      const host=R.plainHost(input);
      const title=document.createElement("strong"),rule=document.createElement("span");
      if(label){
        output.className="matched";
        title.textContent="AI 专线"+(picks()[0]?"":"（待选节点）");
        rule.textContent=label[0]==="="?"精确匹配 "+label.slice(1):"匹配 "+label;
      }else if(!state.useDaily||/(?:^|\.)(?:cn|local|deepseek\.com)$/.test(host)){
        title.textContent="直连";rule.textContent="未命中专线规则";
      }else{
        title.textContent="未命中专线";
        rule.textContent="国内地址直连，其余走日常线路。地区由内核判断。";
      }
      output.replaceChildren(title,rule);
    }catch(e){output.classList.add("warn");output.textContent=e instanceof R.InputError?e.message:"请输入有效的域名。";}
  }
  function refresh(){
    resetDownload();show("problem",false);show("ruleError",false);
    const [prime,spare]=picks();
    const enough=!!prime && (!$("withSpare").checked||!!spare) && (!state.useDaily||dailyNodes().length>0);
    const mode=$("dns").value;
    let ok=enough;
    try{
      const c=selectedHosts();
      text("chosenRules",c.selected.length+" 组服务 · "+c.labels.length+" 个域名");
      text("outCount",c.labels.length+" 条");text("extra",c.custom.length?c.custom.length+" 条":"");
    }catch(e){
      ok=false;text("outCount","请检查规则");text("extra","");
      text("chosenRules","请检查规则");text("ruleError",e.message);show("ruleError");
    }
    text("outAI",prime?prime.name+(spare?" + 备用":""):"尚未选择");
    text("outDay",!state.useDaily?"直连":$("regions").value||"请选择日常节点");
    text("outDNS",S.dns[mode][0].split("  ")[0]);
    text("dnsNote",S.dns[mode][1]+(!state.useDaily?" 未添加日常订阅，默认解析也走专线。":""));
    text("status",state.demo?"示例预览":!state.ai?"待选节点":ok?"可导出":"待补全");
    $("review").querySelector("span").textContent=state.demo?"预览示例配置":"核对并导出";
    $("status").classList.toggle("on",ok);
    document.querySelector(".preview").classList.toggle("hasNodes",ok);
    show("try",!state.demo);show("reset",!state.demo&&edited());
    show("demoNote",state.demo);

    lookup();
  }
  function settings(){
    const [primary,spare]=picks();
    if(!state.ai)throw new R.InputError("请先选择 AI 专线文件，或粘贴节点链接。没有文件时也能用示例体验。");
    if(!primary)throw new R.InputError("请选择一个可信的首选节点。");
    if($("withSpare").checked&&!spare)throw new R.InputError("请选择一个备用节点，或取消启用备用。");
    if(state.useDaily&&!dailyNodes().length)throw new R.InputError("请添加独立的日常线路，或选择其他流量直连。");
    return {primary,spare,daily:state.useDaily?state.daily.nodes:[],region:$("regions").value||S.all,
       services:selection(),raw:$("custom").value,dns:$("dns").value,demo:state.demo};
  }
  function drawSummary(){
    const input=settings(), cfg=R.build(input),c=selectedHosts();
    const rows=[
      ["首选节点",input.primary.name],["故障处理",input.spare?"仅切至 "+input.spare.name:"专线不可用时阻断匹配请求"],
      ["日常分流",state.useDaily?input.region+" · 共 "+dailyNodes().length+" 个候选":"其他流量直连"],
      ["目标域名",c.labels.length+" 条，含 "+c.custom.length+" 条手动输入"],
      ["DNS",S.dns[input.dns][0].split("  ")[0]],["配置检查",cfg.rules.length+" 条规则 · 已通过本地结构检查"]
    ];
    $("summary").replaceChildren();
    for(const [key,value] of rows){
      const dt=document.createElement("dt"),dd=document.createElement("dd");
      dt.textContent=key;dd.textContent=value;$("summary").append(dt,dd);
    }
    text("summaryTitle",state.demo?"示例配置预览":"导出前核对");
    $("export").querySelector("span").textContent=state.demo?"使用我的节点":"下载 YAML";
  }
  function go(n,scroll=true){
    if(state.busy)return;
    refresh();
    if(n===2){open("pane2");return;}
    if(n===3){
      try{selectedHosts();}
      catch(e){open("pane2");return;}
      try{drawSummary();}
      catch(e){
        error(e);
        const missing=!state.ai?"loadAI":!picks()[0]?"primary":
          $("withSpare").checked&&!picks()[1]?"spare":state.useDaily&&!state.daily?"loadDay":null;
        if(missing)$(missing).focus({preventScroll:true});
        return;
      }
      open("pane3");return;
    }
    for(const id of ["pane2","pane3"])if($(id).open)$(id).close();
    if(scroll&&$("main").getBoundingClientRect().top<0)$("main").scrollIntoView({block:"start"});
  }
  function forget(){
    state=defaultState();
    $("raw").value="";$("custom").value="";$("dns").value="balanced";$("query").value="chatgpt.com";
    for(const box of all("#services input"))box.checked=true;
    for(const id of ["fileAI","fileDay"])$(id).value="";
    $("listContent").replaceChildren();$("summary").replaceChildren();
    document.querySelector(".custom").open=false;
    for(const id of ["aiCount","dayCount","downloadName","problem","pasteError"])text(id,"");
    renderAI();renderDaily();go(1,false);
  }

  function tryExample(){
    forget();
    state.demo=true;
    const fake=(name,i)=>({type:"socks5",name,server:"192.0.2."+i,port:1080});
    state.ai={nodes:[fake("专线 A · 示例",1),fake("专线 B · 示例",2)],skipped:0};
    state.daily={nodes:[fake("美国 01",3),fake("日本 01",4),fake("新加坡 01",5),fake("美国 02",6)],skipped:0};
    state.useDaily=true;renderAI();renderDaily();go(1);
  }
  function ask(job,msg){
    confirmJob=job;text("confirmCopy",msg);open("confirm");
  }
  function clearForUse(){forget();go(1);}
  function addContent(input,dest){
    const source=R.parse(input);
    if(source.restored){
      if(dest!=="ai")throw new R.InputError("这是一份完整配置，请在 AI 专线区打开。");
      const d=source.restored;
      if(!state.demo && edited())throw new R.InputError("导入整份配置会替换已有草稿，请先清空本页内容。");
      forget();state.ai=source;state.useDaily=!!d.daily.length;
      state.daily=state.useDaily?{nodes:d.daily,skipped:0}:null;
      renderAI();$("primary").value="0";
      $("withSpare").checked=!!d.spare;renderSpare();if(d.spare)$("spare").value="1";
      renderDaily();if(state.useDaily)$("regions").value=d.region;
      for(const cb of all("#services input"))cb.checked=d.services.includes(cb.value);
      $("custom").value=d.raw;document.querySelector(".custom").open=!!d.raw;
      $("dns").value=d.dns;go(1,false);
      text("aiCount","已恢复网页配置 · "+source.nodes.length+" 个专线节点");
      return;
    }
    if(state.demo && dest!=="ai")throw new R.InputError("请先退出示例，再导入自己的日常节点。");
    if(state.demo)forget();
    state[dest]=source;
    if(dest==="ai")renderAI();else {state.useDaily=true;$("regions").replaceChildren();}
    renderDaily();go(1,false);
    if(dest==="ai"&&source.nodes.length>1)$("primary").focus({preventScroll:true});
    if(dest==="daily"&&!dailyNodes().length)fail("日常节点与专线重合或名称冲突，没有可用的日常节点。");
  }
  async function upload(f,dest){
    if(!f||state.busy||document.querySelector("dialog[open]"))return;
    const s=state;
    const action=++s.rev;
    state.busy=true;
    $("next").disabled=true;$("review").disabled=true;
    try{
      if(f.size>10*1024*1024)throw new R.InputError("文件超过 10 MiB，请精简节点。");
      const buf=await f.arrayBuffer();
      if(s!==state||action!==s.rev)return;
      const content=new TextDecoder("utf-8",{fatal:true}).decode(buf);
      s.busy=false;
      addContent(content,dest);
    }catch(e){if(s===state)error(e);}
    finally{s.busy=false;$("next").disabled=false;$("review").disabled=false;}
  }
  function showList(){
    const {selected,custom,labels}=selectedHosts();
    text("listTitle","已选域名 · 去重后 "+labels.length+" 条");
    $("listContent").replaceChildren();
    for(const key of [...selected,...(custom.length?["自定义"]:[])]){
      const group=document.createElement("details"),summary=document.createElement("summary"),area=document.createElement("div");
      const list=key==="自定义"?custom:S.services[key];
      summary.textContent=key+" · "+list.length;area.textContent=list.join("\n");
      group.append(summary,area);group.open=$("listContent").childElementCount===0;
      $("listContent").append(group);
    }
    open("listDialog");
  }
  function download(){
    if(state.demo){clearForUse();return;}
    const yaml=R.exportYaml(settings());
    const when=new Date();
    const pad=n=>String(n).padStart(2,"0");
    const filename="RouteFold-"+when.getFullYear()+pad(when.getMonth()+1)+pad(when.getDate())+"-"+pad(when.getHours())+pad(when.getMinutes())+pad(when.getSeconds())+".yaml";
    const url=URL.createObjectURL(new Blob([yaml],{type:"application/yaml;charset=utf-8"}));
    const a=document.createElement("a");
    a.href=url;a.download=filename;document.body.append(a);
    try{a.click();}finally{a.remove();setTimeout(()=>URL.revokeObjectURL(url),15000);}
    text("downloadName",filename+" · 在 Clash 里新建本地配置，选择这个文件。");
    show("downloaded");show("explain",false);
    $("export").querySelector("span").textContent="重新下载";
    $("downloaded").scrollIntoView({block:"nearest"});
  }
  all("[data-open]").forEach(b=>b.addEventListener("click",()=>open(b.dataset.open)));
  function clearPaste(){$("raw").value="";text("pasteError","");show("pasteError",false);}
  all("[data-close]").forEach(b=>b.addEventListener("click",()=>{
    const dlg=b.closest("dialog");
    if(dlg.id==="paste")clearPaste();
    dlg.close();
  }));
  all("[data-step]").forEach(b=>b.addEventListener("click",protect(()=>go(Number(b.dataset.step)))));
  all("[data-paste]").forEach(b=>b.addEventListener("click",()=>{
    pasteDest=b.dataset.paste;text("pasteHead",pasteDest==="ai"?"粘贴 AI 专线":"粘贴日常线路");
    $("raw").value="";show("pasteError",false);open("paste");
  }));
  listen("paste","cancel",clearPaste);
  listen("paste","close",()=>{if(!$("paste").open)clearPaste();});
  click("readPaste",()=>{
    try{addContent($("raw").value,pasteDest);clearPaste();$("paste").close();}
    catch(e){error(e,"pasteError");}
  });
  all(".chips button").forEach(b=>b.addEventListener("click",()=>{$("query").value=b.textContent;lookup();}));
  for(const key of ["AI","Day"]){
    const dest=key==="AI"?"ai":"daily",area=$("drop"+key);
    click("load"+key,()=>$("file"+key).click());
    listen("file"+key,"change",e=>{const f=e.target.files[0];e.target.value="";upload(f,dest);});
    area.addEventListener("dragover",e=>{e.preventDefault();area.classList.add("over");});
    area.addEventListener("dragleave",()=>area.classList.remove("over"));
    area.addEventListener("drop",e=>{
      e.preventDefault();area.classList.remove("over");
      if(e.dataTransfer.files.length!==1){fail("请一次拖入一份文件。");return;}
      upload(e.dataTransfer.files[0],dest);
    });
  }
  for(const event of ["drop","dragover"])window.addEventListener(event,e=>e.preventDefault());
  click("changeAI",()=>{
    if(state.demo){clearForUse();return;}
    state.ai=null;renderAI();renderDaily();refresh();
  });
  click("changeDay",()=>{
    if(state.demo){clearForUse();return;}
    state.daily=null;renderDaily();refresh();
  });
  listen("primary","change",()=>{renderSpare();renderDaily();refresh();});
  listen("withSpare","change",()=>{renderSpare();renderDaily();refresh();});
  listen("spare","change",()=>{renderDaily();refresh();});
  click("day",()=>{state.useDaily=true;renderDaily();refresh();});
  click("direct",()=>{state.useDaily=false;renderDaily();refresh();});
  listen("regions","change",refresh);listen("custom","input",refresh);listen("dns","change",refresh);
  listen("query","input",lookup);click("lookup",lookup);
  listen("query","keydown",e=>{if(e.key==="Enter")lookup();});
  click("applyRules",()=>{
    try{selectedHosts();$("pane2").close();}
    catch(e){error(e,"ruleError");}
  });
  click("dropAI",e=>{if(!e.target.closest("button"))$("fileAI").click();});
  click("export",protect(download));click("showList",protect(showList));
  click("reset",()=>ask(clearForUse,"清空当前网页中的节点、规则和预览。已下载的文件及 Clash 不受影响。"));
  click("try",()=>edited()?
        ask(tryExample,"进入示例会清除本页已填写的内容，已下载的配置不会被更改。"):tryExample());
  click("exitDemo",clearForUse);
  click("confirmAction",()=>{const job=confirmJob;confirmJob=null;$("confirm").close();job?.();});
  window.addEventListener("pagehide",()=>{for(const d of all("dialog[open]"))d.close();forget();});
  forget();
})();
