"""Reversible, cold-only local profiles for Clash Verge Rev. There is no runtime writer."""
from __future__ import annotations

import base64
import contextlib
import copy
import os
import re
import subprocess
import time
from dataclasses import asdict
from pathlib import Path

from base import (Problem, atomic, digest, dump_json, dump_yaml, load_yaml, now, persist, sealed,
                  read_bytes, read_doc, recover, require, safe_child, short_id, title)
from engine import desktop_running, core_processes
from routing import DAY, Recipe, compile_plan, net_changes
from records import duplicate, fingerprint
from sources import scan, GENERATED


@contextlib.contextmanager
def lock(paths):
    import msvcrt
    paths.state.mkdir(parents=True,exist_ok=True)
    with (paths.state/"writer.lock").open("a+b")as f:
        if f.tell()==0:f.write(b"0");f.flush()
        f.seek(0)
        try:msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
        except OSError as exc:raise Problem("另一个澄路窗口正在写入，请等待完成。")from exc
        try:yield
        finally:
            f.seek(0);msvcrt.locking(f.fileno(),msvcrt.LK_UNLCK,1)


def active_clash():
    return bool(desktop_running() or core_processes())


def ready(paths):
    require(not active_clash(),"Clash 正在运行。为保护旧配置，需从托盘完全退出后再写入。")
    for p in (paths.home,paths.profiles,paths.state,paths.history):
        require(not p.is_symlink()and not getattr(p,"is_junction",lambda:False)(),
                "不支持链接目录，未写入任何配置。")
    for p in (paths.index,paths.config,paths.settings):
        require(not p.is_symlink(), "配置路径指向链接，已停止。")


def wait_closed(paths,stop,notify,limit=1200):
    deadline=time.monotonic()+limit
    gone=None
    sent=None
    while time.monotonic()<deadline:
        if stop.is_set():raise Problem("已取消等待，尚未更改 Clash。")
        state="等待你从托盘退出 Clash Verge。请勿退出澄路。" if active_clash() else "确认 Clash 已完全退出…"
        if state!=sent:notify(state);sent=state
        if state.startswith("等待"):gone=None
        else:
            sig=tuple((f.stat().st_size,f.stat().st_mtime_ns)if f.is_file()else None
                      for f in (paths.index,paths.settings,paths.config))
            if not gone or gone[0]!=sig:gone=(sig,time.monotonic())
            if time.monotonic()-gone[1]>1.35:return
        stop.wait(.32)
    raise Problem("等待已结束。没有写入新卡，可重新预检。")


def unchanged(paths,originals):
    changed=[]
    for f,h in originals.items():
        fp=safe_child(paths.profiles,f)
        if not fp.is_file()or digest(read_bytes(fp))!=h:changed.append(f)
    return not changed


def get_field(src,key):
    for k in key.split("."):
        if not isinstance(src,dict)or k not in src:return False,None
        src=src[k]
    return True,src


def edit(cfg,items,undo=False):
    obj=copy.deepcopy(cfg)
    skipped=[]
    for field in items:
        exists,old=get_field(obj,field["key"])
        if undo:
            if not exists or old!=field["new"]:
                skipped.append(field["key"])
                continue
        else:
            require(exists==field["existed"] and old==field["old"],
                    "全局设置已被更改，请重新预检。")
        p=obj
        seq=field["key"].split(".")
        for k in seq[:-1]:
            if k not in p or p[k]is None:p[k]={}
            p=p[k]
            require(isinstance(p,dict),"已有全局选项格式不兼容。")
        if undo and not field["existed"]:p.pop(seq[-1],None)
        else:p[seq[-1]]=field["old"]if undo else field["new"]
    return obj,skipped


def pointer(index,uid,add=()):
    """Retain native comments/whitespace where possible. Re-parse and compare before use."""
    doc=load_yaml(index) if index else {}
    require(not doc or "items"in doc,"配置索引结构未知，未写入。")
    a=doc.get("items")or[]
    require(isinstance(a,list) and all(isinstance(c,dict)and c.get("uid")for c in a),
            "订阅索引异常，请先在 Clash 中检查原卡。")
    ids=[c["uid"]for c in [*a,*add]]
    require(len(set(ids))==len(ids),"存在重复的配置编号，请重新检测。")
    require(not uid or uid in ids,"要切换到的旧卡已被移除。")
    doc={**doc,"current":uid or None,"items":[*a,*add]}
    plain=index.decode("utf-8-sig") if index else ""
    valid=not uid or re.fullmatch(r"[\w-]+",uid)
    if valid and a and re.search(r"(?m)^items:[ \t]*\r?$",plain):
        patch,n=re.subn(r"(?m)^current:[^\r\n]*","current: "+(uid or "null"),plain)
        if n==1:
            suffix=dump_yaml(list(add))if add else b""
            result=(patch.rstrip()+"\n").encode()+suffix
            try:
                if load_yaml(result)==doc:return result
            except Problem:pass
    result=b"# Profiles Config for Clash Verge\n\n"+dump_yaml(doc)
    require(load_yaml(result)==doc,"订阅索引回读不一致。")
    return result


def additions(view,plan):
    require(GENERATED.fullmatch(plan.uid) and plan.uid not in view.cards,"卡片编号冲突，请再次预检。")
    files={};items=[];options={}
    t=int(time.time())
    def add(ty,key,body,**fields):
        name=key+(".js" if ty=="script" else ".yaml")
        path=safe_child(view.paths.profiles,name)
        require(not path.exists()and name not in files,"新卡文件重名，未替换旧文件。")
        files[name]=body
        items.append(dict(uid=key,type=ty,file=name,updated=t,**fields))
    templates={"merge":b"{}\n","script":b"// RouteFold - identity\nfunction main(config) { return config; }\n",
               "groups":b"prepend: []\nappend: []\ndelete: []\n"}
    templates["rules"]=templates["groups"]
    templates["proxies"]=templates["groups"]
    if not view.cards:
        for ty in ("merge","script"):
            add(ty,ty.capitalize(),templates[ty],name=None)
    for ty in ("merge","script","rules","proxies","groups"):
        key=short_id(ty[0])
        options[ty]=key
        add(ty,key,templates[ty],name=None)
    select=[dict(name=DAY,now=plan.recipe.region)] if plan.counts else []
    add("local",plan.uid,plan.payload,name=plan.name,option=options,selected=select)
    return items,files


def backup_path(paths,uid):
    require(isinstance(uid,str)and GENERATED.fullmatch(uid),"无法识别澄路卡片。")
    return paths.history/(uid+".dpapi")


def revision(paths,uid):
    if not uid:return None
    return scan(paths).managed.get(uid)


def journal(paths):
    return paths.state/"operation.dpapi"


def raw_or_none(f):
    return read_bytes(f)if f.is_file()else None


def blob(b):
    return base64.b64encode(b).decode("ascii") if b is not None else None


def before_data(item):
    return base64.b64decode(item["old"],validate=True) if item["old"]is not None else None


def file_record(before,after):
    return {"old":blob(before),"after":digest(after)}


def system_files(paths):
    return {"verge":paths.settings,"config":paths.config,"index":paths.index,
            "network":paths.global_receipt}


def rollback_journal(paths):
    """Recover an interrupted transaction; never overwrite a later user edit."""
    op=recover(journal(paths))
    if not op:return
    ready(paths)
    require(op["home"]==str(paths.home),"上次操作位于其他目录，请使用原路径。")
    sys=system_files(paths)
    for name,item in op["files"].items():
        current=raw_or_none(sys[name])
        require(current==before_data(item)or(current is not None and digest(current)==item["after"]),
                "检测到中途外部修改。为保留你的变更，未覆盖当前配置。")
    for name in reversed(list(op["files"])):
        f=sys[name];item=op["files"][name];prior=before_data(item)
        cur=raw_or_none(f)
        if cur==prior:continue
        require(cur is not None and digest(cur)==item["after"],"恢复时检测到其他改动，已中止。")
        if prior is None:f.unlink()
        else:atomic(f,prior)
    for name,h in op["new"].items():
        f=safe_child(paths.profiles,name)
        if f.is_file()and digest(read_bytes(f))==h:f.unlink()
    if op.get("hist"):
        rev=backup_path(paths,op["hist"])
        if rev.exists()and recover(rev,{}).get("operation")==op["id"]:rev.unlink()
    journal(paths).unlink()


def recover_transaction(paths):
    with lock(paths):rollback_journal(paths)


def _apply(paths,files,changes,before,after,originals,record=None,guard=ready):
    """The index is committed last, after every referenced file is in place."""
    require(not journal(paths).exists(),"检测到未完成的写入，请先恢复上一次操作。")
    op=dict(id=short_id("op_"),time=now(),home=str(paths.home),
            new={k:digest(v)for k,v in files.items()},hist=record["uid"]if record else None,
            files={k:file_record(before[k],after[k])for k in after})
    system=system_files(paths)
    if record:require(not backup_path(paths,record["uid"]).exists(),"本次卡片已有历史，请重新预检。")
    guard(paths)
    persist(journal(paths),op)
    try:
        if files:paths.profiles.mkdir(exist_ok=True,parents=True)
        for k,b in files.items():
            file=safe_child(paths.profiles,k)
            require(not file.exists(),"发现文件名冲突，已停止。")
            fd=os.open(file,os.O_WRONLY|os.O_CREAT|os.O_EXCL|getattr(os,"O_BINARY",0),0o600)
            with os.fdopen(fd,"wb")as h:
                h.write(b);h.flush();os.fsync(h.fileno())
            require(digest(read_bytes(file))==op["new"][k],"新卡回读不一致，已停止。")
        if record:
            persist(backup_path(paths,record["uid"]),dict(record,operation=op["id"],backups=op["files"],created=op["new"]))
        require(unchanged(paths,originals),"原订阅文件已变化，请重新预检。")
        for k in after:
            guard(paths)
            require(raw_or_none(system[k])==before[k],"预计写入的索引或设置已变化，未覆盖外部修改。")
            atomic(system[k],after[k])
            require(raw_or_none(system[k])==after[k],"写入验证失败，需恢复。")
        require(unchanged(paths,originals),"原文件已变化，未完成写入。")
        journal(paths).unlink()
    except BaseException:
        rollback_journal(paths)
        raise


def _prepare(paths,changes,undo=False):
    before={k:raw_or_none(f)for k,f in system_files(paths).items()}
    after={};skipped=[]
    for name in ("config","verge"):
        fields=[v for v in changes if v["file"]==name]
        if not fields:continue
        prior=load_yaml(before[name]) if before[name]else {}
        doc,notes=edit(prior,fields,undo)
        skipped+=notes
        if prior!=doc:
            if not undo and name=="config" and before[name]is None:
                doc.setdefault("tun",{}).setdefault("stack","mixed")
                doc["tun"].setdefault("dns-hijack",["any:53","tcp://any:53"])
            raw=b"# Clash Verge\n\n"+dump_yaml(doc)
            require(load_yaml(raw)==doc,"新设置回读不一致，已停止。")
            after[name]=raw
    return before,after,skipped


def recheck(paths,plan):
    """Compare against the same snapshot the user reviewed, before any delivery."""
    from validation import verify_extensions, verify_plan
    require(not journal(paths).exists(),"检测到未完成的写入，请先恢复。")
    require(plan.checked and plan.checked==plan.stamp,"请先通过这份配置的离线预检。")
    current=scan(paths)
    require(current.current==plan.previous,"主卡已经切换，未替换你的选择。请重新预检。")
    if current.current:
        require(current.cards.get(current.current,{}).get("type") in ("remote","local"),
                "当前选卡无法核对，请先在 Clash 中检查订阅。")
    require(unchanged(paths,plan.originals),"订阅已更新。请重新预检，以免覆盖新内容。")
    fresh=compile_plan(current,plan.recipe,plan.uid)
    require(fresh.stamp==plan.stamp and fresh.labels==plan.labels and fresh.rules_hash==plan.rules_hash,
            "来源、现有分流或全局选项已更改，请重新预检。")
    verify_extensions(current)
    verify_plan(plan)
    return current


def commit(paths,plan,*,passive=True):
    """Append only by default. Activation is permitted solely for an empty installation."""
    with lock(paths):
        ready(paths)
        current=recheck(paths,plan)
        if passive:
            require(plan.previous,"尚无已选卡，Clash 可能自动启用第一张卡。请使用首次设置或导出。")
            existing=duplicate(current,plan)
            if existing:return dict(existing,duplicate=True)
        else:
            require(not plan.previous and not any(i.get("type") in ("local","remote")
                        for i in current.cards.values()),"已有订阅时禁止自动启用。请仅新增，在 Clash 中手动选卡。")
        items,files=additions(current,plan)
        changes=[] if passive else plan.changes
        before,after,_=_prepare(paths,changes)
        prior=load_yaml(before["index"]or b"")
        require((prior.get("current")or"")==plan.previous,"原主卡已更改。")
        require((prior.get("items")or[])==list(current.cards.values()),"订阅列表已变动，未新增。请重新预检。")
        after["index"]=pointer(before["index"],plan.previous if passive else plan.uid,items)
        if passive:
            require(set(after)=={"index"} and load_yaml(after["index"])["current"]==plan.previous,
                    "无法保留原有选卡，已停止。")
        record=dict(uid=plan.uid,name=plan.name,previous=plan.previous,previous_name=current.current_name,
                    at=now(),originals=plan.originals,changes=changes,recipe=asdict(plan.recipe),
                    mode="local" if passive else "setup",recommendations=plan.changes,
                    payload_hash=fingerprint(plan.payload),file=plan.uid+".yaml",
                    plan_stamp=plan.stamp,rules_hash=plan.rules_hash)
        _apply(paths,files,changes,before,after,plan.originals,record)
        return record


def restore(paths,uid):
    with lock(paths):
        ready(paths)
        record=revision(paths,uid)
        require(record and record.get("uid")==uid,"找不到本机恢复记录。")
        require(record.get("mode","setup")=="setup","这张卡未修改全局选项，请直接在 Clash 的订阅页选择原卡。")
        before,after,skipped=_prepare(paths,record["changes"],True)
        doc=load_yaml(before["index"]or b"")
        prev=record["previous"]
        require((doc.get("current")or"")in (uid,prev),"主卡已由你更换，不执行自动回退。")
        if prev:
            old=next((v for v in doc["items"] if v.get("uid")==prev),{})
            require(old and safe_child(paths.profiles,old["file"]).is_file(),"上一张卡已移除，请在 Clash 内选择其他来源。")
        after["index"]=pointer(before["index"],prev)
        _apply(paths,{},[],before,after,{})
        return skipped


def network_record(paths):
    entry=recover(paths.global_receipt,{})
    if not entry.get("active"):return None
    require(entry["home"]==str(paths.home.resolve()),"全局选项备份属于另一份 Clash 目录。")
    return entry


def network_only(paths,uid,changes,*,undo=False):
    """Separate, explicitly confirmed settings action. Never touch current or profiles."""
    with lock(paths):
        ready(paths)
        require(not journal(paths).exists(),"请先恢复未完成的写入。")
        existing=network_record(paths)
        v=scan(paths)
        require(uid==v.current,"选卡已经变化，全局设置未修改。请重新检查。")
        if undo:
            require(existing and existing["changes"]==changes,"全局选项备份已变化，请重新检查。")
        else:
            require(not existing,"请先恢复上次的全局设置。")
            rec=v.managed.get(uid)
            require(rec and changes and changes==net_changes(v,Recipe.restore(rec["recipe"])),
                    "仅允许按当前澄路卡已确认的设置操作，请重读。")
        before,after,skips=_prepare(paths,changes,undo)
        active=dict(home=str(paths.home.resolve()),uid=uid,at=now(),changes=changes,active=not undo)
        after["network"]=sealed(dump_json(active))
        require("index" not in after and before["index"]==raw_or_none(paths.index),
                "订阅索引已变化，请重读。")
        _apply(paths,{},changes,before,after,{})
        return skips


def launch(paths):
    require(paths.exe.is_file(),"找不到 Clash Verge 程序，请先选择安装目录。")
    if not desktop_running():
        subprocess.Popen([str(paths.exe)],cwd=paths.install,close_fds=True,
                         stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)

