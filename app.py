"""澄路 RouteFold for Windows. Runs only while the window is open."""
from __future__ import annotations

import concurrent.futures
import copy
import datetime
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

from PySide6.QtCore import QObject, Signal, QUrl, QLockFile
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QMainWindow, QDialog, QMessageBox, QFileDialog, QPlainTextEdit
from base import (Problem, display_error, require, read_doc, recover, persist, title, VERGE_ID, VERSION, HIDDEN)
from design import *
from dialogs import ImportDialog, ReviewDialog, confirm, rows, describe
from engine import Meter, AI, DAY, human, dns_state, active_state
from routing import DNS_MODES, CN_POLICY
from diagnostics import snapshot,live_labels
from native import active_clash, journal, revision, network_record
from handoff import add_card, export_card, native_process
from records import fingerprint
from routing import net_changes
from routing import (Recipe, ALL, US, REGIONS, CATALOG, build_rules, group_plan, find_match, targets_text,
                     compile_plan, tally, defaults)
from sources import discover, import_nodes, remove_import, scan, GENERATED
from views import Views,NAV
from rf_tasks import overview,review,fetch_feed,probe,handover,DEFAULT_FEED,matches_runtime


def fmt_time(epoch):
    try:return time.strftime("%m-%d %H:%M",time.localtime(int(epoch))) if epoch else "—"
    except (ValueError,OverflowError,OSError):return "—"


def setcombo(cb,key):
    ix=cb.findData(key)
    if ix>=0:cb.setCurrentIndex(ix)


def short_name(name,n=31):
    z=str(name).replace("🇺🇸","").replace("🇯🇵","").replace("🇸🇬","").strip()
    return z if len(z)<=n else z[:n-1]+"…"


def text_view(parent,caption,explain,value,want=False,copyable=False):
    d=QDialog(parent);d.setWindowTitle(caption);d.resize(625,500)
    b=layout(d,pad=23,gap=12)
    b.addWidget(label(caption,19,TEXT,True));b.addWidget(hint(explain))
    area=QPlainTextEdit();area.setReadOnly(True);area.setPlainText(value)
    b.addWidget(area,1)
    if want:b.addLayout(hbox(None,button("取消",d.reject),button("加入草稿",d.accept,"primary")))
    elif copyable:
        def copy_report():
            QApplication.clipboard().setText(value)
            copy_btn.setText("已复制")
        copy_btn=button("复制报告",copy_report)
        b.addLayout(hbox(None,copy_btn,button("关闭",d.accept,"primary")))
    else:b.addLayout(hbox(None,button("关闭",d.accept,"primary")))
    return d.exec()==QDialog.DialogCode.Accepted


class Bus(QObject):
    result=Signal(int,object,object)
    update=Signal(int,str)
    frame=Signal(int,object,object)


class Window(Views):
    def __init__(self,paths=None,run_meter=True):
        super().__init__()
        self.paths=paths or discover()
        opts={}
        try:opts=recover(self.paths.preferred,{})
        except Exception:pass
        if not paths and opts.get("install"):self.paths=discover(opts["install"])
        self.epoch=0;self.motion=0;self.job=None
        self.view=None;self.plan=None;self.current=None;self.live=None;self.checks=[]
        self.last_added="";self.extra_settings=None;self.verified=False
        self.monitor_stamp=None
        self.last_poll=0
        self.freeze=True;self.dirty=False;self.blocked=False;self.cancel=threading.Event()
        self.daily={};self.feed=[];self.last_meter=None;self.warned=False
        self.meter=Meter();self.reader_busy=False;self.run_meter=run_meter
        self.bus=Bus(self)
        self.bus.result.connect(self.job_done);self.bus.update.connect(self.progress);self.bus.frame.connect(self.frame)
        self.initialize()
        self.render_sample(None,"等待读取内核…")
        self.delay=QTimer(self);self.delay.setSingleShot(True);self.delay.setInterval(225)
        self.delay.timeout.connect(self.redraw)
        self.timer=QTimer(self);self.timer.setInterval(1200);self.timer.timeout.connect(self.tick)
        self.reader_started=0
        self.warn.setCurrentIndex(max(0,self.warn.findData(opts.get("warn",500))))
        self.warn.currentIndexChanged.connect(self.save_options)
        self.ai_source.currentIndexChanged.connect(lambda:self.change_source(False))
        self.back_source.currentIndexChanged.connect(lambda:self.change_source(True))
        for x in (self.ai_node,self.back_node,self.inherit,self.dns_mode,self.region,self.freq):
            x.currentIndexChanged.connect(self.changed)
        for x in (self.spare,self.skip_unsafe,*self.catchecks.values()):x.toggled.connect(self.changed)
        self.nickname.textEdited.connect(self.changed);self.custom.textChanged.connect(self.changed)
        self.spare.toggled.connect(self.backrow.setVisible)
        self.freeze=False
        self.reload(force=True)
        if self.run_meter:self.timer.start()

    def save_options(self):
        self.warned=False
        try:persist(self.paths.preferred,{"install":str(self.paths.install),"warn":self.warn.currentData()})
        except Exception as e:self.notice(display_error(e))

    def show_error(self,e):
        self.notice(display_error(e),failure=True)

    def notice(self,text,failure=False):
        self.alert.show();self.alert_msg.setText(text)
        self.alert_msg.setStyleSheet("font-size:13px;font-weight:600;color:"+ (RED if failure else BLUE)+";")
        self.pbar.setVisible(self.job is not None);self.close_msg.setVisible(self.job is None)
        if not self.job:self.cancel_btn.hide()
        self.alert.setToolTip(text)

    def hide_msg(self):
        if not self.job:self.alert.hide()

    def progress(self,epoch,message):
        if epoch==self.epoch and self.job:
            self.notice(message)
            self.cancel_btn.setVisible(self.blocked and message.startswith(("等待你","正在等待 Clash 读取")))

    def task(self,info,fn,finish,commit=False):
        if self.job:return
        self.epoch+=1;epoch=self.epoch;bus=self.bus;self.job=finish
        self.blocked=commit
        self.cancel=threading.Event()
        self.primary.setEnabled(False);self.refresh_btn.setEnabled(False)
        self.cancel_btn.hide()
        for i in (1,2,4,5):self.boxes[i].setEnabled(False)
        self.notice(info)
        def run():
            try:
                val=fn(lambda msg:bus.update.emit(epoch,msg))
                bus.result.emit(epoch,val,None)
            except Exception as ex:
                try:bus.result.emit(epoch,None,ex)
                except RuntimeError:pass
        threading.Thread(target=run,name="routefold-job",daemon=not commit).start()

    def job_done(self,epoch,value,err):
        if self.epoch!=epoch or not self.job:return
        finish=self.job;self.job=None;self.blocked=False
        self.primary.setEnabled(True);self.refresh_btn.setEnabled(True)
        for i in (1,2,4,5):self.boxes[i].setEnabled(True)
        self.hide_msg()
        if err is not None:
            self.show_error(err)
            self.crash_btn.setVisible(journal(self.paths).is_file())
            self.primary.setEnabled(not journal(self.paths).is_file())
            return
        try:finish(value)
        except Exception as e:self.show_error(e)

    def cancel_wait(self):
        self.cancel.set();self.cancel_btn.hide()

    def reload(self,force=False,alert="",draft=None,adopt="",saved=False):
        if self.job:return
        if self.dirty and not force and not confirm(self,"重读配置","重读会放弃这次尚未预检的编辑，当前网络不变。","重读"):return
        def finish(data):
            self.view,self.base,self.current,self.plan,problem,self.live,self.checks=data
            self.active_labels=set(live_labels(self.view.runtime))
            self.extra_settings=network_record(self.paths)
            self.verified=bool(self.live and self.live.get("verified"))
            self.monitor_stamp=self.stamp(self.paths)
            pending_spare=bool(draft and not saved and self.spare.isChecked())
            if draft:
                self.base=draft
                self.base.daily=[k for k in self.base.daily if self.view.find(k)]
                if self.base.ai_source and not self.view.find(self.base.ai_source):
                    self.base.ai_source="";self.base.ai_node=""
            if adopt:
                src=self.view.find(adopt)
                if src and pending_spare and self.base.ai_source and not self.base.spare_source:
                    self.base.spare_source=src.uid
                    good=[n["name"]for n in src.nodes if not n.get("skip-cert-verify")]
                    if len(good)==1:self.base.spare_node=good[0]
                elif src and not self.base.ai_source:
                    self.base.ai_source=src.uid
                    good=[n["name"]for n in src.nodes if not n.get("skip-cert-verify")]
                    if len(good)==1:self.base.ai_node=good[0]
            self.fill()
            if pending_spare and not self.spare.isChecked():
                self.spare.setChecked(True)
            self.dirty=bool(draft) and not saved
            self.redraw()
            self.status()
            if not self.last_meter or not self.live or self.last_meter["pid"]!=self.live["pid"]:
                self.usage_clear()
            if journal(self.paths).is_file():
                self.notice("上次写入未完成。请先到「配置与恢复」检查。",True)
                self.primary.setEnabled(False);self.go(5)
            elif not self.paths.exe.is_file():
                self.go(1)
                self.notice("尚未找到 Clash Verge Rev，请在「线路选择」中定位安装目录。",True)
            elif alert:self.notice(alert)
            elif not self.view.inputs:
                self.go(1)
                if self.view.notes:self.notice(" ".join(self.view.notes[:2]))
            elif self.view.notes:self.notice(" ".join(self.view.notes[:2]))
            elif not self.base.ai_source and not self.current:
                self.go(1)
                self.notice("请在首选行指定 AI 来源和节点。日常订阅另选，原订阅保持不变。")
            elif problem and not draft:self.notice(problem)
        self.task("只读检查 Clash 配置与现有来源…",lambda tell:overview(self.paths),finish)

    def fill(self):
        self.freeze=True
        v,r=self.view,self.base
        try:
            blank=not v.inputs
            self.first_panel.setVisible(blank)
            self.first_info.setText("已找到 Clash Verge Rev。已有订阅会自动列出，导入后也可以点「重新读取」。" if self.paths.exe.is_file() and self.paths.core.is_file() else
                                    "请先安装 Clash Verge Rev。非默认安装目录可手动选择 clash-verge.exe。")
            for panel in (self.source_panel,self.ai_panel,self.day_panel):
                panel.setVisible(not blank)
            self.src_count.setText(f"可用来源  ·  {len(v.inputs)}")
            data=[]
            for s in v.inputs:
                it=v.cards.get(s.uid,{})
                quota="—"if s.remaining is None else f"{s.remaining:.2f} / {it['extra']['total']/2**30:.0f} GiB"
                data.append([s.name,s.kind,len(s.nodes),quota,fmt_time(it.get("updated"))])
            rows(self.sources,data)
            if data:self.sources.selectRow(0)
            self.source_actions()
            for target in (self.ai_source,self.back_source):
                target.clear();target.addItem("选择来源…","")
                for s in v.inputs:target.addItem(f"{s.name}  ·  {len(s.nodes)}",s.uid)
            setcombo(self.ai_source,r.ai_source);setcombo(self.back_source,r.spare_source)
            self.update_nodes(False,r.ai_node);self.update_nodes(True,r.spare_node)
            self.spare.setChecked(bool(r.spare_source));self.backrow.setVisible(bool(r.spare_source))
            for c in self.daily.values():
                self.daygrid.removeWidget(c);c.hide();c.deleteLater()
            self.daily={}
            for s in v.inputs:
                w=Check(short_name(s.name,21));w.setToolTip(s.name)
                w.setChecked(s.uid in r.daily);w.toggled.connect(self.changed)
                self.daily[s.uid]=w
            choices_grid(self.daygrid,list(self.daily.values()))
            self.skip_unsafe.setChecked(r.skip_unsafe);setcombo(self.freq,r.check_interval)
            self.region.clear();self.region.addItem(r.region,r.region)
            setcombo(self.dns_mode,r.dns_mode);setcombo(self.inherit,r.keep)
            self.inherit.model().item(0).setEnabled(bool(v.runtime.get("rules")))
            self.feed=r.feed.copy()
            self.feed_url.setText(getattr(r,"feed_url","")or DEFAULT_FEED)
            self.custom.setPlainText("\n".join(r.custom))
            for name,w in self.catchecks.items():w.setChecked(name in r.services)
            self.nickname.setText(r.name)
        finally:self.freeze=False
        self.history_values()
        self.dirty=False

    def change_source(self,back):
        if self.freeze:return
        self.freeze=True
        try:self.update_nodes(back,"",True)
        finally:self.freeze=False
        self.changed()

    def update_nodes(self,back,value="",pick_one=False):
        root,node=(self.back_source,self.back_node)if back else(self.ai_source,self.ai_node)
        s=self.view.find(root.currentData())
        node.clear();node.addItem("选择可信节点…","")
        if not s:return
        for p in s.nodes:
            if p.get("skip-cert-verify"):continue
            node.addItem(short_name(p["name"],48),p["name"])
            node.setItemData(node.count()-1,p["name"],Qt.ItemDataRole.ToolTipRole)
        if value:setcombo(node,value)
        elif pick_one and node.count()==2:node.setCurrentIndex(1)

    def changed(self,*args):
        if self.freeze or not self.view:return
        self.dirty=True
        self.delay.start()
        self.answer.setText("方案已变更，请重新匹配。")

    def inputs(self,allow_incomplete=False):
        r=Recipe(ai_source=self.ai_source.currentData()or"",ai_node=self.ai_node.currentData()or"",
                 daily=[k for k,v in self.daily.items()if v.isChecked()],region=self.region.currentData()or US,
                 strict=self.dns_mode.currentData()!="compat",split_cn=self.dns_mode.currentData()=="balanced",
                 inline_daily=bool(getattr(self.base,"inline_daily",False)),
                 keep=bool(self.inherit.currentData()),
                 services=[k for k,v in self.catchecks.items()if v.isChecked()],
                 skip_unsafe=self.skip_unsafe.isChecked(),check_interval=self.freq.currentData()or 900,
                 feed=self.feed.copy(),custom=targets_text(self.custom.toPlainText()),name=self.nickname.text().strip())
        if self.spare.isChecked():
            r.spare_source=self.back_source.currentData()or"";r.spare_node=self.back_node.currentData()or""
            if not allow_incomplete:
                require(r.spare_source and r.spare_node,"请选择可信备用节点，或取消启用备用。")
        return r

    def draft_or_none(self):
        try:return self.inputs(allow_incomplete=True)
        except Problem as e:self.show_error(e);return None

    def redraw(self):
        if not self.view:return
        v=self.view
        self.freeze=True
        self.plan=None
        problem=""
        try:
            source=v.find(self.ai_source.currentData())
            day=[v.find(k)for k,c in self.daily.items()if c.isChecked()and v.find(k)]
            nodes=[]
            protect=set()
            for src,name in ((source,self.ai_node.currentData()),(v.find(self.back_source.currentData())if self.spare.isChecked()else None,self.back_node.currentData())):
                n=src.node(name)if src else None
                if n:protect.add((n["server"],n["port"]))
            for s in day:
                nodes.extend(n["name"]for n in s.nodes if (n["server"],n["port"])not in protect and not(self.skip_unsafe.isChecked()and n.get("skip-cert-verify")))
            count=tally(nodes)
            prev=self.region.currentData()or self.base.region
            self.region.clear()
            for name,num in count.items():
                if num:self.region.addItem(f"{name}  ·  {num}",name)
            if self.region.count()==0:self.region.addItem("未选择日常来源",US)
            self.region.setEnabled(bool(nodes));self.freq.setEnabled(bool(nodes))
            setcombo(self.region,prev if prev in count and count[prev] else US if count[US] else ALL)
            self.day_tip.setText((" · ".join(f"{g.replace('自动','')} {n}"for g,n in count.items()if n)+"   |   自动分组与手选节点都保留。")if nodes else
                                  "未选日常来源时，非目标按基础规则直连或阻断，外部域名解析将使用专线。")
            self.ai_note.setText((f"已排除 {source.risky} 个跳过证书验证的候选。 "if source and source.risky else "")+
                                 ("只在已选的两个节点之间切换，均失效时阻断。"if self.spare.isChecked()else"专线失效将阻断目标请求，不转入日常线路。"))
            self.ai_note.setToolTip(self.ai_node.currentData()or"")
            self.inherit_tip.setText("沿用当前卡的规则和 AI 条目。若要从头选择服务，请改用内置分流。"if self.inherit.currentData()else
                                     "只使用勾选和新增的域名。局域网和国内地址直连，其他目标按日常来源处理。")
            self.dns_copy.setText(DNS_MODES[self.dns_mode.currentData()][1]+
                                  (" 未选日常时，默认解析走专线。" if not nodes else "")+" 新增卡不会更改全局设置。")
            self.feed_desc.setText(f"GitHub 地址表 · 已加入 {len(self.feed)} 条。重新读取时会展示差异。"if self.feed else"可选。读取公开地址表后核对域名，无需提供令牌。")
            self.feed_clear.setVisible(bool(self.feed))
            self.quota_value(source)
            try:
                r=self.inputs()
                self.plan=compile_plan(v,r,preview_only=True)
            except Problem as e:problem=str(e)
            self.rules_desc.setText(f"草稿共 {len(self.plan.labels)} 条 AI 域名条件。每条紧跟阻断后备。"if self.plan else problem)
            self.same_card=bool(self.current and self.plan and not self.dirty and
                                self.current.get("payload_hash")==fingerprint(self.plan.payload))
            self.preview_ai=self.ai_node.currentData() or "请选择可信节点"
            self.preview_day=("、".join(s.name for s in day)+"  /  "+str(self.region.currentData())) if day else "按基础规则直连或阻断"
            self.primary.setText("预检草稿" if self.plan else "完善配置" if v.inputs else "添加来源")
            self.primary.setToolTip(problem or "先在本机模拟并预览。已有主卡时只新增，切换由你操作。")
            self.problem=problem
            self.footer.setText(("草稿有改动 · " if self.dirty else"") +(("仅新增，不切换 · 在 Clash「订阅」中手动选卡" if v.current else "首次设置会单独确认") if self.plan else "请先完成来源与目标设置"))
            self.status()
        finally:self.freeze=False

    def quota_value(self,source):
        card=self.view.cards.get(source.uid,{})if source else {}
        if source and source.remaining is not None:
            self.quota.put(f"{source.name}  ·  剩余 {source.remaining:.2f} GiB")
            self.quota_time.setText("缓存于 "+fmt_time(card.get("updated"))+" · 非账单")
        elif source:
            self.quota.put(source.name);self.quota_time.setText("此来源没有提供可用的套餐计数。")
        else:self.quota.put("未选择来源");self.quota_time.setText("选择现有订阅或添加新来源。")

    def status(self):
        if not self.view:return
        self.side_card.put("已换卡，等待读取" if self.live and self.live.get("current")!=self.view.current else self.view.current_name)
        self.side_state.setText("●  Clash 已连接" if self.live else "○  内核未连接")
        self.side_state.setStyleSheet("font-size:13px;font-weight:600;color:"+(TEAL if self.live else MUTED)+";")
        self.clash_btn.setEnabled(bool(self.live))
        active=bool(self.live and self.live["current"]==self.view.current)
        verified=bool(active and self.current and self.verified)
        self.probe_btn.setEnabled(verified)
        if self.probe_context and (not verified or self.probe_context!=self.connection_key()):
            self.probe_context=None
            self.probe_result.hide();self.probe_result.setRowCount(0)
            self.probe_desc.setText(self.probe_hint)
        can_compare=verified and (self.dirty or not self.same_card)
        self.show_draft.setVisible(can_compare)
        if not can_compare:self.prefer_draft=False
        self.show_draft.setText("看当前分流" if self.prefer_draft else "看草稿")
        if verified and not self.prefer_draft:
            self.map_caption.setText("AI 专线")
            day_group=self.live.get("daily")==DAY
            recipe=self.current.get("recipe") or {}
            slot="spare_source" if self.live["node"].startswith("备用 · ") else "ai_source"
            src=self.view.find(recipe.get(slot))
            hint_text=(src.name+"   ·   " if src else "")+f"{len(self.active_labels)} 个域名"
            sources=[self.view.find(k) for k in recipe.get("daily",[])]
            daily="、".join(s.name for s in sources if s)
            route="  /  ".join(x for x in (daily,self.live.get("region")) if x)
            self.map.put(True,self.live["node"],route if day_group else "按基础规则直连或阻断",
                         hint_text,self.live.get("daily_node") or ("当前分组" if day_group else "未使用日常订阅"))
            badge_set(self.cardtag,"运行配置已核对",TEAL,"#DEF5EB")
            line=("规则模式" if self.live["mode"].lower()=="rule"else self.live["mode"])+"   ·   "+("TUN 开启" if self.live["tun"]else "TUN 关闭")
        else:
            self.map_caption.setText("AI 专线草稿")
            self.map.put(False,self.preview_ai,self.preview_day,
                         f"{len(self.plan.labels)} 个域名" if self.plan else "请补全配置",
                         "接续原分流" if self.inherit.currentData() else "内置分流")
            badge_set(self.cardtag,"未应用" if self.dirty or self.prefer_draft or not self.current else "运行情况待核实",
                      BLUE if self.plan else MUTED,"#E5EFFF")
            line="接续原分流" if self.inherit.currentData() else "内置分流"
        self.draft.setText(line)
        self.draft.setToolTip("当前 AI 出口  "+self.live["node"] if active and self.live.get("node") else "实际流量以当前 Clash 内核为准")
        latest=self.view.managed.get(self.last_added)
        if not latest and not self.current:
            latest=max(self.view.managed.values(),key=lambda rec:rec["at"],default=None)
        pending=bool(latest and latest["uid"]!=self.view.current)
        self.pending_box.setVisible(pending)
        if pending:
            self.pending_label.setText("未选中   "+latest["name"]+"     ·     去 Clash「订阅」点击卡片后生效")
        self.dns_short.setText((f"{sum(bool(b) for a,b,c in self.checks)} / {len(self.checks)} 项配置吻合")if self.checks else "当前内核未连接")
        missing=[a for a,b,c in self.checks if not b]
        self.dns_short.setStyleSheet("font-size:15px;font-weight:600;color:"+
                                     (AMBER if missing else TEAL if self.checks else MUTED)+";")
        self.dns_short.setToolTip("待核实  "+"、".join(missing) if missing else "")
        short={"Windows 严格路由":"严格路由","UDP 与 TCP 53":"DNS 接管","规则模式与虚拟网卡":"规则与 TUN"}
        todo="、".join(short.get(s,s) for s in missing[:2])+("等" if len(missing)>2 else "")
        needs_cn=bool(self.current and self.plan and self.plan.recipe.dns_mode=="balanced" and self.verified and
                      CN_POLICY not in ((self.view.runtime.get("dns") or {}).get("nameserver-policy") or {}))
        self.dns_tip.setText("当前卡未分区。预检草稿，再到 Clash 选中它。" if needs_cn else
                             "待核实  "+todo if missing else
                             "还可检测实际 DNS 出口" if self.checks else "请打开 Clash 后重新检查")
        items=[[a,"符合"if b else"待核实",c]for a,b,c in self.checks]
        rows(self.dns_table,items,{(i,1):TEAL if b else AMBER for i,(a,b,c)in enumerate(self.checks)})
        self.advanced.setText("检查的是当前运行配置，未启用的新卡不会改变这里的数值。仅凭配置无法证明实际请求没有旁路。"if self.live else
                              "正在使用的内核不可见。请打开 Clash Verge 后重读。")
        self.options_btn.setText("恢复全局选项" if self.extra_settings else "查看建议")
        self.options_tip.setText("已单独调整全局选项。手动切卡不会还原，可在这里恢复。" if self.extra_settings else
                                 "仅新增不会更改全局设置。手动选中澄路卡后，可另行确认是否调整 TUN 和 DNS。")

    def history_values(self):
        cards=[]
        colors={}
        for k,x in self.view.cards.items():
            if x.get("type") not in("remote","local"):continue
            rec=self.view.managed.get(k)
            kind=("澄路快照" if x["type"]=="remote" else "澄路本地卡") if rec else "原始订阅" if x["type"]=="remote" else "本地卡"
            if rec and rec.get("mode")=="web":kind="网页导入卡"
            selected=k==self.view.current
            status="已选中" if selected else "未选中" if rec else "可切换"
            if k in self.view.changed_cards:kind="待核实卡片"
            colors[(len(cards),3)]=TEAL if selected else BLUE if rec else MUTED
            cards.append([title(x.get("name"))or"未命名",kind,fmt_time(x.get("updated")),status])
        rows(self.history,cards,colors)
        self.recover_title.setText("当前选中   "+self.view.current_name)
        legacy=bool(self.current and self.current.get("mode","setup")=="setup")
        self.restore_btn.setVisible(legacy)
        self.restore_btn.setEnabled(legacy and not self.extra_settings)
        self.clash_btn.setEnabled(bool(self.live))
        self.backup_note.setText(("原配置 · "+self.current["previous_name"]+f"    /    旧版写入 {len(self.current['changes'])} 个全局选项。") if legacy else
                                 "网页导入卡已核对。回退时请在 Clash「订阅」中选回原卡。" if self.current and self.current.get("mode")=="web" else
                                 "回退请在 Clash「订阅」里点回 "+self.current["previous_name"]+"。新增时未改全局设置。" if self.current else
                                 "这里列出 Clash 的实际订阅。点击「查看 Clash」仅显示已运行的程序，不替你选卡。")
        self.crash_btn.setVisible(journal(self.paths).is_file())

    def source_actions(self):
        if not self.view:return
        idx=self.sources.currentRow()
        s=self.view.inputs[idx]if 0<=idx<len(self.view.inputs)else None
        self.remove_btn.setEnabled(bool(s and s.uid.startswith("local_")))
        self.source_sync.setEnabled(bool(s and s.uid.startswith("local_")and s.kind=="HTTPS 订阅"))
        self.source_note.setText("已从 Clash 读取，原卡由 Clash 更新。此处只管理澄路导入的来源。"if s and not s.uid.startswith("local_")else
                                 "导入和更新只影响草稿。请生成新卡，再到 Clash 手动选中。")
        if s and s.skipped:self.source_note.setText(f"已跳过 {s.skipped} 个不支持或重名的节点。")

    def save_source(self,alias,val,uid=""):
        r=self.draft_or_none()
        if r is None:return
        def done(s):
            self.reload(True,f"已读取 {s.name} · {len(s.nodes)} 个节点，跳过 {s.skipped} 个。原订阅未改变。",r,s.uid)
        self.task("正在读取节点，原配置保持不变…",lambda tell:import_nodes(self.paths,alias,val,uid),done)

    def add_source(self,method=0):
        d=ImportDialog(self)
        d.method.setCurrentIndex(method)
        if d.exec()==QDialog.DialogCode.Accepted:self.save_source(*d.result_pair)

    def refresh_import(self):
        s=self.view.inputs[self.sources.currentRow()]
        if s.kind=="HTTPS 订阅":self.save_source(s.name,None,s.uid)

    def remove_source(self):
        s=self.view.inputs[self.sources.currentRow()]
        if s.uid.startswith("local_")and confirm(self,"从澄路移除 "+s.name,"移除本地保管的来源。已生成的独立卡不会被删除。","移除",True):
            try:
                r=self.inputs(allow_incomplete=True);remove_import(self.paths,s.uid)
                if r.spare_source==s.uid:r.spare_source="";r.spare_node=""
                self.reload(True,"已移除该导入来源。",r)
            except Exception as e:self.show_error(e)

    def lookup(self):
        try:
            rules,labels,_=build_rules(self.view,self.inputs())
            val=self.query.text().strip()
            require(val,"请输入一个域名或网址。")
            key=find_match(val,labels)
            self.answer.setText(("专线条件  ·  "+key+"   /   "+labels[key]) if key else "未命中专线域名。后续仍按 IP、关键词及其他规则判断，实际路径看实时连接。")
        except Exception as e:self.answer.setText(display_error(e))

    def show_rules(self):
        try:
            rules,labels,_=build_rules(self.view,self.inputs())
            text_view(self,f"专线匹配清单 · {len(labels)} 条","默认包含子域名，前缀 = 仅匹配指定主机。按来源与域名排列。",
                      "\n".join(f"{v}    {k}"for k,v in sorted(labels.items(),key=lambda t:(t[1],t[0]))))
        except Exception as ex:self.show_error(ex)

    def fetch(self):
        uri=self.feed_url.text().strip()
        def done(pair):
            vals,n=pair
            add=sorted(set(vals)-set(self.feed));rem=sorted(set(self.feed)-set(vals))
            if text_view(self,"确认 GitHub 域名清单",f"新增 {len(add)}   移除 {len(rem)}   忽略 {n}   ·   只替换远程部分，仍需预检。",
                         "\n".join(["+ "+z for z in add]+["− "+z for z in rem]+["  "+z for z in vals if z not in add]),True):
                self.feed=vals;self.changed()
        self.task("读取 GitHub Raw 域名…",lambda tell:fetch_feed(uri),done)

    def clear_feed(self):
        self.feed=[];self.changed()

    def usage_clear(self):
        self.motion+=1;self.reader_busy=False
        self.meter=Meter();self.last_meter=None
        self.render_sample(None,"等待读取新样本…" if self.live else "当前内核不可用。仍可离线编辑草稿。")
        self.warned=False
        if self.run_meter:self.tick()

    def reset_meter(self):
        if confirm(self,"从现在重新计数","只清除澄路窗口里的图表和累计值，Clash 和套餐的计数不变。","重新计数"):self.usage_clear()

    @staticmethod
    def stamp(paths):
        def mark(p):
            try:return p.stat().st_mtime_ns
            except OSError:return None
        return tuple(mark(p) for p in (paths.index,paths.runtime,paths.settings,paths.config))

    def render_sample(self,data=None,empty="暂时无法读取 Clash，稍后自动重试。"):
        history=data["history"] if data else []
        for graph in (self.graph,self.graph2,self.side_graph):
            graph.update_data(history,"等待下一次采样…" if data else empty)
        up,down=human(data["up_rate"],True) if data else "—",human(data["down_rate"],True) if data else "—"
        self.side_up.setText(up);self.side_down.setText(down)
        for w,val in zip(self.kpi_tiles,(up,down,str(data["count"]) if data else "—",
                                       human(data["up"]+data["down"]) if data else "—")):
            w.put(val)
        recent=data["rows"][:3] if data else []
        self.recent_items=recent
        self.recent.setVisible(bool(recent))
        self.recent_note.setVisible(not recent)
        self.live_count.setText("目标连接"+("   ·   "+str(len(data["rows"])) if data else ""))
        if recent:
            items=[[r["process"],r["host"],r["route"],human(r["rate"],True)] for r in recent]
            rows(self.recent,items,{(i,2):TEAL if r[2]==AI else AMBER for i,r in enumerate(items)})
        else:
            self.recent_note.setText("未观察到匹配的连接。打开目标网站或客户端后，这里会显示实际路径。" if data else empty)
            self.recent.setRowCount(0)
            if not data:
                self.conn.setRowCount(0);self.rank.setRowCount(0)
                self.visible_connections=[];self.active_caption.setText("等待采样")
                self.row_note.setText("采样恢复后将显示最新连接。")
                self.usage_caption.setText("本次统计")
                self.usage_kpis.setText("—")
                self.usage_desc.setText(empty)
                self.traffic_note.setText("专线统计只包含此窗口打开后的采样。")

    def recent_detail(self,item):
        if 0<=item.row()<len(self.recent_items):self.describe_connection(self.recent_items[item.row()])

    def tick(self):
        if not self.view or self.reader_busy or self.blocked:return
        self.reader_busy=True
        meter,paths,bus,generation=self.meter,self.paths,self.bus,self.motion
        keys=self.active_labels or {h for x in CATALOG.values()for h in x}
        snapshot,record,prior=self.view,self.current,self.monitor_stamp
        def read():
            try:
                data=meter.read(paths,keys)
                data["stamp"]=self.stamp(paths)
                if data["stamp"]!=prior or data["samples"]%8==1:
                    state,checks=dns_state(paths,live_labels(snapshot.runtime) or None)
                    data["checks"]=checks
                    state["verified"]=bool(record and data["stamp"]==prior and matches_runtime(snapshot,record,state))
                    data["status"]=state
                bus.frame.emit(generation,data,None)
            except Exception as e:
                try:bus.frame.emit(generation,None,e)
                except RuntimeError:pass
        self.reader_started=time.monotonic()
        threading.Thread(target=read,name="routefold-sample",daemon=True).start()

    def frame(self,epoch,data,error):
        if self.motion!=epoch:return
        self.reader_busy=False
        if error:
            self.clock.setText("采样暂停")
            self.live=None;self.verified=False;self.checks=[];self.status()
            self.last_meter=None
            self.render_sample()
            return
        self.last_meter=data
        if "status"in data:
            self.live=data["status"]
            self.checks=data.get("checks",self.checks)
            self.verified=self.live.get("verified",False)
            changed=self.live["current"]!=self.view.current
            if changed or data["stamp"]!=self.monitor_stamp:
                if not self.dirty and not self.job and not QApplication.activeModalWidget():
                    self.reload(True);return
                if not self.job and not QApplication.activeModalWidget() and changed:
                    self.notice("Clash 选择已改变。请先重读来源，当前编辑尚未写入。",True)
            self.status()
        self.clock.setText("更新于  "+data["updated"])
        sec=data["elapsed"]
        duration=f"{sec//3600:02d}:{sec//60%60:02d}:{sec%60:02d}"
        self.render_sample(data)
        txt=f"已观察 {duration}"
        if data["leaders"]:
            (proc,host),n=data["leaders"][0]
            txt+=f"    ·    用量最多  {proc}  /  {host}    {human(n)}"
        else:txt+="    ·    按窗口打开后的连接增量统计"
        if data["leak"]:txt=f"观察到 {data['leak']} 条目标连接走了其他路径，请到「实时连接」核对。"
        self.traffic_note.setStyleSheet("font-size:12px;color:"+(AMBER if data["leak"] else MUTED)+";")
        self.traffic_note.setText(txt)
        self.usage_caption.setText("本次观察   "+duration)
        self.usage_kpis.setText(f"↑  上传 {human(data['up'])}       ↓  下载 {human(data['down'])}       近 10 分钟 {human(data['peak'])}")
        self.usage_desc.setText("按打开后的活跃连接采样，短连接和采样间隙可能漏记。仅窗口内提醒，不阻断、不改节点。"+
                                (f"  采样中断 {data['gaps']} 次。"if data["gaps"]else""))
        limit=(self.warn.currentData()or 0)*1e6
        if limit and data["peak"]>=limit and not self.warned and not self.job:
            self.warned=True
            self.notice(f"用量提醒  ·  最近 10 分钟专线已收发 {human(data['peak'])}。在「实时连接」查看排行。",True)
            QApplication.alert(self,4000)
        if data["peak"]<limit*.8:self.warned=False
        if self.stack.currentIndex()==3:self.render_rows()

    def render_rows(self,*args):
        if not self.last_meter:return
        d=self.last_meter;query=self.filter.text().lower().strip()
        rank=self.kind.currentIndex()==1
        self.conn.setVisible(not rank);self.rank.setVisible(rank)
        if rank:
            data=[[a,b,human(n)]for (a,b),n in d["leaders"]if query in (a+" "+b).lower()]
            rows(self.rank,data)
            self.active_caption.setText("用量前八")
            self.row_note.setText("从本次打开或重新计数起，按应用与主机统计观察到的专线收发总量。")
        else:
            self.visible_connections=[r for r in d["rows"]if query in (r["process"]+" "+r["host"]).lower()][:500]
            content=[[r["process"],r["host"],r["route"],human(r["up"]),human(r["down"]),human(r["rate"],True)]for r in self.visible_connections]
            rows(self.conn,content,{(i,2):TEAL if row[2]==AI else AMBER for i,row in enumerate(content)})
            self.active_caption.setText(f"当前目标   {len(content)}")
            self.row_note.setText("双击查看内核链路。单条连接显示建立以来的总量。未走专线的条目按当前规则或内置目标提示。")

    def path_detail(self,item):
        if item.row()>=len(self.visible_connections):return
        self.describe_connection(self.visible_connections[item.row()])

    def describe_connection(self,r):
        msg=QMessageBox(self);msg.setWindowTitle("实际路径")
        msg.setTextFormat(Qt.TextFormat.PlainText)
        msg.setText(r["process"]+"  →  "+r["host"])
        msg.setInformativeText(f"策略   {r['route']}\n出口   {r['node']}\n入口   {r['inbound']}\n规则   {r['rule']}\n上传   {human(r['up'])}\n下载   {human(r['down'])}")
        msg.exec()

    def report_local(self):
        self.task("汇总本机状态，未发起外部探测…",lambda t:snapshot(self.paths),
                  lambda value:text_view(self,"本机诊断报告","仅含检查结论和计数。不会显示 IP、节点名、订阅地址或浏览记录。",value,copyable=True))

    def check_dns(self):
        keys=live_labels(self.view.runtime) or None
        def done(x):
            self.live,self.checks=x
            self.verified=bool(self.current and self.stamp(self.paths)==self.monitor_stamp and
                               matches_runtime(self.view,self.current,self.live))
            self.status()
            self.notice("已读取运行中的 Clash 和生成配置，未发送网络探测。")
        self.task("读取当前 DNS 设置…",lambda t:dns_state(self.paths,keys),done)

    def connection_key(self):
        state=self.live or {}
        return tuple(state.get(k) for k in ("current","pid","node","mode","tun"))+(self.monitor_stamp,)

    def show_probe(self,context,results):
        if not (self.verified and self.connection_key()==context and self.stamp(self.paths)==self.monitor_stamp):
            self.notice("检测期间选卡、线路或内核发生变化，请重新核对。",True)
            return
        items=[];colors={};passed=0
        for i,row in enumerate(results):
            if row.get("error"):
                items.append([row["host"],"未核实",row["error"]]);colors[(i,1)]=AMBER
            else:
                items.append([row["host"],f"{row['tls']}  ·  {row['ms']} ms",row["chain"][0]])
                colors[(i,1)]=TEAL;passed+=1
        self.probe_context=context
        rows(self.probe_result,items,colors)
        self.probe_result.setFixedHeight(40+34*len(items));self.probe_result.show()
        self.probe_desc.setText(time.strftime("%H:%M:%S")+"   ·   本次验证经 Clash 混合端口，只检查握手与出口。应用实际路径见「实时连接」。")
        self.notice(f"已核对 {passed} / {len(items)} 个服务地址的专线路径。结果在「DNS 检查」下方。",passed<len(items))
        def reveal():
            if self.stack.currentIndex()==4 and self.probe_result.isVisible():
                self.stack.widget(4).ensureWidgetVisible(self.probe_result,0,15)
        QTimer.singleShot(0,reveal)

    def test_route(self):
        if not confirm(self,"验证当前 AI 路径","最多与四个已纳入专线的服务地址建立 TLS 连接，不登录、不发提示词。会使用少量专线流量。","开始验证"):return
        context=self.connection_key()
        self.probe_context=None;self.probe_result.hide();self.probe_desc.setText(self.probe_hint)
        self.task("验证已选的 AI 服务…",lambda t:probe(self.paths,t),lambda r:self.show_probe(context,r))

    def public_dns(self):
        QDesktopServices.openUrl(QUrl("https://ippure.com/DNS-Leak-Detect.html"))

    def show_clash(self):
        try:
            client=native_process(self.paths)
            require(client.is_running(),"请先打开 Clash Verge。")
            subprocess.Popen([str(self.paths.exe)],cwd=self.paths.install,close_fds=True,
                             creationflags=HIDDEN,stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        except Exception as e:self.show_error(e)

    def open_state(self):
        self.paths.state.mkdir(exist_ok=True,parents=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.paths.state)))

    def pick_install(self):
        f,_=QFileDialog.getOpenFileName(self,"选择 Clash Verge 主程序",str(self.paths.install),"Clash Verge (clash-verge.exe)")
        if not f:return
        if Path(f).name.lower()!="clash-verge.exe"or not (Path(f).parent/"verge-mihomo.exe").is_file():
            self.notice("目录中需要同时存在 clash-verge.exe 与 verge-mihomo.exe。",True);return
        self.paths=discover(Path(f).parent);self.save_options();self.reload(True)

    def preview(self):
        if self.job or not self.view:return
        if not self.view.inputs:
            self.go(1)
            self.add_source()
            return
        self.delay.stop()
        try:self.redraw()
        except Exception as ex:self.show_error(ex);return
        if not self.plan:
            self.notice(self.problem or"需要先选择专线节点。",True)
            self.go(2 if any(x in self.problem for x in ("域名","规则","地址","分流依赖"))else 1)
            return
        if not self.paths.exe.is_file():self.go(1);self.notice("请选择 Clash Verge 安装目录。",True);return
        r=self.plan.recipe
        expected=self.plan.previous
        def finish(x):
            view,q,meta=x
            require(view.current==expected,"当前主卡已经变更，请重读后再预检。")
            dialog=ReviewDialog(self,view,q,meta)
            if dialog.exec()!=QDialog.DialogCode.Accepted:
                self.notice("已通过离线预检。未写入 Clash，当前网络不变。")
                return
            if dialog.action=="existing":
                self.last_added=meta["duplicate"]["uid"]
                self.go(5);self.reload(True,"已有相同卡片，未重复添加。",q.recipe,saved=True)
            elif dialog.action=="export":
                self.export_yaml(q)
            elif dialog.action=="first":
                require(not view.current and meta["delivery"]=="first","请重新预检。")
                msg="当前没有已选订阅。首次设置会新建并启用第一张卡、启动 Clash，并调整以下全局选项。\n\n"
                msg+=("\n".join(describe(c) for c in q.changes) or "无需调整")+"\n\n若 Clash 正在运行，确认后需等提示再从托盘退出。可能短暂断网。"
                if confirm(self,"首次启用",msg,"确认首次启用",True):self.activate(q)
            elif dialog.action in ("live","local"):
                self.register(q,dialog.action)
        self.task("准备独立的新卡…",lambda t:review(self.paths,r,t),finish)

    def register(self,q,method):
        def done(rec):
            self.last_added=rec["uid"]
            text=("已存在相同方案，未重复新增。" if rec.get("duplicate") else
                  "已核对新卡「"+rec["name"]+"」，原卡仍选中。")
            self.go(5)
            self.reload(True,text+"需要切换时，请打开 Clash → 订阅 → 点击新卡。",q.recipe,saved=True)
        self.task("核对当前订阅，仅新增新卡…",
                  lambda tell:add_card(self.paths,q,method,self.cancel,tell),done,True)

    def export_yaml(self,q):
        if not confirm(self,"导出独立 YAML","专线和日常节点都会写入同一文件，换机无需复制原订阅缓存。文件含明文凭据，请妥善保管，不会自动更新。"
                       "在 Clash 的「订阅 → 新建 → 本地」选择该文件，不要直接拖入窗口。"
                       "没有已选订阅时，Clash 可能启用第一张卡。","选择位置"):return
        f,_=QFileDialog.getSaveFileName(self,"导出到私有目录",str(Path.home()/("RouteFold-"+q.uid[-6:]+".yaml")),
                                         "Clash YAML (*.yaml *.yml)")
        if not f:return
        self.task("正在验证并导出独立配置…",lambda tell:export_card(self.paths,q,f,portable=True),
                  lambda _:self.notice("已导出，尚未添加到 Clash。请用「订阅 → 新建 → 本地」选择文件，保存后手动切换。"),True)

    def global_options(self):
        if self.job or not self.view:return
        try:
            old=self.extra_settings
            if not self.current and not old:
                details="\n".join(describe(c) for c in self.plan.changes) if self.plan else ""
                text_view(self,"全局网络建议","当前只读。请先在 Clash 的订阅页选中澄路卡，再单独决定是否调整。",
                          details or "暂时没有调整建议。")
                return
            changes=old["changes"] if old else net_changes(self.view,Recipe.restore(self.current["recipe"]))
            require(changes,"当前全局设置已符合建议，无需修改。")
            items=[dict(c,old=c["new"],new=c.get("old")) if old else c for c in changes]
            msg="\n".join(describe(c) for c in items)
            msg+="\n\n本次不切换订阅。全局设置会影响所有卡片、局域网或其他 VPN。确认后请按提示退出 Clash，重启期间连接会中断。"
            if old:msg+=" 已被你改动的字段保持原样。"
            if confirm(self,"恢复全局网络选项" if old else "单独调整全局网络选项",msg,
                       "等待退出并恢复" if old else "等待退出并调整",True):
                self.activate(dict(uid=self.view.current,changes=changes),undo=bool(old),network=True)
        except Exception as e:self.show_error(e)

    def activate(self,item,undo=False,repair=False,network=False):
        paths=self.paths
        def finish(out):
            msg="已恢复并重新打开 Clash。"if undo or repair else "新卡已启用，内核选组、规则和 TUN 已核对。请在 DNS 检查中验证实际路径。"
            if network:msg="全局调整已处理，原选卡保持不变。请检查实际 DNS 出口。"
            if not out["loaded"]:msg="需检查启动状态。"+out.get("detail","")
            if out.get("skip"):msg+="  已保留用户后续改动。"
            if out.get("originals_ok")is False:msg+="  原订阅文件有变化，请检查是否自动更新。"
            self.go(0 if out["loaded"]else 5)
            self.reload(True,msg)
        self.task("正在准备单独操作…",lambda t:handover(paths,item,self.cancel,t,undo,repair,network),finish,True)

    def restore_previous(self):
        if not self.current:return
        name=self.current["previous_name"]
        if confirm(self,"恢复到 "+name,"确认后请从托盘退出 Clash。澄路会切回之前的卡片，撤回仍由本次操作控制的全局设置，再启动 Clash。新卡保留。","等待退出并恢复",True):
            self.activate(self.current,True)

    def repair_journal(self):
        if confirm(self,"撤回中断的写入","确认后请从托盘退出 Clash。只撤回能校验来源的本次写入，遇到外部改动将停止。","恢复",True):
            self.activate(None,False,True)

    def about(self):
        text_view(self,"认识澄路","RouteFold   "+VERSION+"   /   Windows · Clash Verge Rev 2.6",
            "1  在「线路选择」读入已有订阅，或添加可信的 HTTPS 订阅、节点链接和文件。\n\n"
            "2  选择专线和日常来源。没有日常来源时，非目标按基础规则直连或拦截。只选择信任的备用节点。\n\n"
            "3  「预检草稿」会先在本机模拟。有原卡时点「仅新增到 Clash」，无需退出。打开 Clash 的「订阅」，点击新卡才会切换。回退时点回原卡。\n\n"
            "4  快照用本机一次性地址交付，不可用 Clash 的更新按钮刷新。要真正的本地卡请导出 YAML 并在 Clash 中点「新建 → 本地」。全局调整在「DNS 检查」中单独确认。首次设置无原卡时需确认启用。\n\n"
            "5  网络转发由 Clash 执行。澄路不替你启动 Codex、CC Switch 或浏览器。窗口关闭后不再采样，不会改回原卡。\n\n"
            "6  「实时连接」用于定位上行大户。AI 请求中的图片可能被反复发送，DNS 修改无法缩小请求体。\n\n"
            "支持范围  默认 Windows 用户目录、稳定版内核、本地命名管道。路径仅说明已观察的连接，无法保证全部软件都遵从分流或第三方平台的账号状态。")

    def closeEvent(self,event):
        if self.blocked:
            if self.cancel_btn.isVisible():self.cancel_wait()
            self.notice("请等本次切换或取消操作完成，再退出澄路。")
            event.ignore();return
        if self.job:
            self.notice("本机操作正在收尾，请完成后退出。");event.ignore();return
        self.timer.stop();event.accept()


def main():
    app=QApplication(sys.argv)
    app.setApplicationName("RouteFold")
    app.setOrganizationName("RouteFold")
    app.setStyle("Fusion");app.setFont(font());app.setStyleSheet(STYLE);app.setWindowIcon(QIcon(brand()))
    paths=discover()
    paths.state.mkdir(exist_ok=True,parents=True)
    lock=QLockFile(str(paths.state/"desktop.lock"))
    if not lock.tryLock(80):
        QMessageBox.information(None,"澄路","澄路已经打开。请从任务栏切换回来，关闭窗口即可退出。")
        return 1
    try:
        win=Window();win.show()
        return app.exec()
    finally:lock.unlock()


if __name__=="__main__":sys.exit(main())
