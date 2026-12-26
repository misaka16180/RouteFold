"""Small, explicit choices. No apply without a preview."""
from __future__ import annotations
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QDialog,QMessageBox,QFileDialog,QPlainTextEdit,QDialogButtonBox,
                               QTableWidget,QHeaderView,QAbstractItemView,QTableWidgetItem,QApplication)
from design import *
from base import require, read_bytes, display_error
from routing import ALL, DNS_MODES
from pathlib import Path


def table(heads,flex=0,height=210):
    t=QTableWidget(0,len(heads))
    t.setHorizontalHeaderLabels(heads)
    t.setMinimumHeight(height)
    t.setShowGrid(False)
    t.setWordWrap(False)
    t.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
    t.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
    t.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
    t.verticalHeader().hide();t.verticalHeader().setDefaultSectionSize(37)
    hd=t.horizontalHeader()
    hd.setDefaultAlignment(Qt.AlignmentFlag.AlignLeft|Qt.AlignmentFlag.AlignVCenter)
    hd.setSectionResizeMode(QHeaderView.ResizeMode.Interactive)
    hd.setMinimumSectionSize(62)
    hd.setSectionResizeMode(flex,QHeaderView.ResizeMode.Stretch)
    return t


def rows(t,items,colors=None):
    key=t.currentRow();scroll=t.verticalScrollBar().value()
    t.setUpdatesEnabled(False)
    try:
        if t.rowCount()!=len(items):t.setRowCount(len(items))
        for j,row in enumerate(items):
            for k,text in enumerate(row):
                i=t.item(j,k)
                if i is None:
                    i=QTableWidgetItem()
                    t.setItem(j,k,i)
                if i.text()!=str(text):
                    i.setText(str(text));i.setToolTip(str(text))
                if colors is not None:i.setForeground(QColor(colors.get((j,k),TEXT)))
        if 0<=key<len(items) and not t.selectedItems():t.selectRow(key)
        t.verticalScrollBar().setValue(scroll)
    finally:t.setUpdatesEnabled(True)


def confirm(parent,title_,message,confirm_text,alert=False,extra=""):
    q=QMessageBox(parent)
    q.setWindowTitle("澄路 · "+title_)
    q.setTextFormat(Qt.TextFormat.PlainText);q.setText(title_);q.setInformativeText(message)
    q.setIcon(QMessageBox.Icon.Warning if alert else QMessageBox.Icon.Question)
    ok=q.addButton(confirm_text,QMessageBox.ButtonRole.AcceptRole)
    no=q.addButton("取消",QMessageBox.ButtonRole.RejectRole);q.setDefaultButton(no)
    if extra:q.setDetailedText(extra)
    q.exec()
    return q.clickedButton()is ok


class ImportDialog(QDialog):
    def __init__(self,parent):
        super().__init__(parent)
        self.setWindowTitle("添加来源 · 澄路")
        self.setMinimumWidth(495)
        self.resize(535,433)
        v=layout(self,pad=23,gap=12)
        v.addWidget(label("添加线路来源",19,TEXT,True))
        v.addWidget(hint("只读取代理节点。不会运行传入的脚本，也不会将订阅交给在线转换站。"))
        self.alias=QLineEdit();self.alias.setPlaceholderText("来源名称（选填），如「家庭专线」");self.alias.setMaxLength(32)
        v.addWidget(self.alias)
        self.method=combo()
        for item in ("HTTPS 订阅","节点链接或 YAML 文本","本地 YAML / TXT 文件"):self.method.addItem(item)
        v.addWidget(self.method)
        self.url=QLineEdit();self.url.setPlaceholderText("粘贴服务商的 HTTPS 链接")
        self.url.setEchoMode(QLineEdit.EchoMode.Password)
        self.url.setMaxLength(10000)
        self.manual=QPlainTextEdit();self.manual.setPlaceholderText("一行一个分享链接，或包含 proxies 的 YAML")
        self.manual.setMaximumHeight(116)
        self.file=button("选择本机文件",self.browse,"","document")
        self.fname=label("",12,MUTED,word=True)
        self.mode(0)
        self.method.currentIndexChanged.connect(self.mode)
        for widget in (self.url,self.manual,self.file,self.fname):v.addWidget(widget)
        v.addWidget(hint("请仅使用可信来源。订阅链接与原始节点在本机用 Windows 账户加密保存。写入 Clash 的新卡含明文节点参数，请勿分享。"))
        self.msg=label("",12,RED,word=True);v.addWidget(self.msg);v.addStretch()
        v.addLayout(hbox(None,button("取消",self.reject),button("读取节点",self.finish,"primary")))
        self.filepath=None

    def mode(self,n):
        for i,x in enumerate((self.url,self.manual,self.file)):x.setVisible(i==n)
        self.fname.setVisible(n==2)

    def browse(self):
        s,_=QFileDialog.getOpenFileName(self,"选择节点文件","","配置文件 (*.yaml *.yml *.txt *.json)")
        if s:self.filepath=Path(s);self.fname.setText(Path(s).name)

    def finish(self):
        try:
            m=self.method.currentIndex()
            if m==0:
                val=self.url.text().strip()
                require(val.startswith("https://"),"请提供受信任的 HTTPS 地址。")
            elif m==1:
                val=self.manual.toPlainText().strip()
                require(val and not val.startswith("https://"),"请粘贴节点链接或配置文本。")
                val=val.encode()
            else:
                require(self.filepath is not None,"请先选择文件。")
                val=read_bytes(self.filepath)
            require("://"not in self.alias.text()and "@"not in self.alias.text(),"名称中请勿包含密钥或链接。")
            self.result_pair=(self.alias.text().strip(),val)
            self.accept()
        except Exception as e:self.msg.setText(display_error(e))


def describe(change):
    names={"tun.strict-route":"Windows 严格路由","tun.dns-hijack":"接管 DNS",
           "tun.auto-detect-interface":"自动检测网卡","tun.auto-route":"自动路由","enable_tun_mode":"虚拟网卡",
           "enable_dns_settings":"全局 DNS 覆写","mode":"Clash 模式"}
    def show(v):
        if v is None:return "默认"
        if type(v)is bool:return "开启" if v else "关闭"
        if isinstance(v,list):return "、".join(str(z)for z in v)
        return str(v)
    return names.get(change["key"],change["key"])+"    "+show(change.get("old"))+"  →  "+show(change["new"])


class ReviewDialog(QDialog):
    """A card can be delivered or exported. Activation is never a side effect of an add."""
    def __init__(self,parent,view,plan,meta,is_active=None):
        super().__init__(parent)
        self.setWindowTitle("新卡预览 · 澄路")
        self.action=None
        self.how=how=meta.get("delivery","file")
        existing=meta.get("duplicate")
        first=how=="first"
        selected=bool(existing and existing["uid"]==view.current)
        name=existing["name"] if existing else plan.name
        h=min(746,max(450,QApplication.primaryScreen().availableGeometry().height()-80))
        self.resize(704,h)
        self.setMinimumSize(586,415)
        b=layout(self,pad=(22,19,22,18),gap=12)
        b.addLayout(hbox(label("新卡预览",21,TEXT,True),None,badge("离线预检通过")))
        status="内容相同，已存在" if existing else "首次配置" if first else "待手动切换"
        a,va=card(15,8)
        if selected:
            va.addLayout(hbox(badge("当前选中"),(label(name,15,NAVY,True,True),1),
                              label("与草稿一致",13,TEAL,True)))
        else:
            va.addLayout(hbox(badge("当前选中"),(label(view.current_name,14,TEXT,True,True),1)))
            va.addWidget(hair())
            va.addLayout(hbox(badge("已有卡片" if existing else "新卡",BLUE,"#E8F2FF"),
                              (label(name,14,NAVY,True,True),1),label(status,12,BLUE,True)))
        b.addWidget(a)
        panel=QScrollArea();panel.setWidgetResizable(True);panel.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        page=QWidget();page.setObjectName("canvas");v=layout(page,pad=(1,1,9,1),gap=11)
        panel.setWidget(page);b.addWidget(panel,1)
        r=plan.recipe
        a,va=card(15,7)
        va.addLayout(hbox(heading("source","这张卡的线路" if selected else "切换后使用的线路"),None,
                          label(f"{len(plan.labels)} 个 AI 域名条件",12,MUTED)))
        for k,s in [
            ("AI 专线",view.find(r.ai_source).name+"  /  "+r.ai_node),
            ("专线故障",("仅切备用 · "+r.spare_node)if r.spare_node else"阻断匹配请求，不转日常或直连"),
            ("日常流量",("、".join(view.find(x).name for x in r.daily)+"  /  "+r.region)if r.daily else"依规则直连或阻断"),
            ("规则来源",("接续当前规则" if r.keep else "内置分流")+f"  ·  共 {len(plan.data['rules']):,} 条规则"),
            ("卡内 DNS",DNS_MODES[r.dns_mode][0]+(" · 无日常时默认查询经专线" if not r.daily else "")),
            ("本机模拟",f"{meta['targets']} 个目标、专线故障、{meta.get('policy_checks',0)} 次 DNS 分区、TCP / UDP 通过")]:
            cap=label(k,12,MUTED);cap.setFixedWidth(68)
            va.addLayout(hbox(cap,(label(s,13,TEXT,False,True),1)))
        v.addWidget(a)
        a,va=card(15,7)
        va.addLayout(hbox(heading("dns","全局网络选项"),None,
                          badge("另行确认" if first else "本次不修改",BLUE,"#E8F2FF")))
        if not plan.changes:
            va.addWidget(hint("当前配置已符合建议。实际 DNS 出口仍需在切换后检查。"))
        else:
            va.addWidget(hint("首次启用将同时调整以下选项，导出文件不会调整。" if first else
                              "下列是与建议值的差异。切卡不会自动补齐，可稍后到「DNS 检查」处理。"))
            for f in plan.changes:va.addWidget(label(describe(f),13,AMBER,word=True))
        v.addWidget(a)
        if plan.warnings:
            for txt in plan.warnings[:8]:v.addWidget(label("•  "+txt,12,AMBER,word=True))
        if any(z.get("type")=="file"for z in plan.data.get("proxy-providers",{}).values()):
            v.addWidget(hint("日常分组读取 Clash 现有缓存，请保留对应来源卡。AI 节点使用快照。"))
        v.addWidget(hint("卡片含节点凭据，请勿分享。预检只模拟本机分流，无法确认真实网络出口。"))
        v.addStretch()
        if selected:
            info="草稿与当前卡内容一致，无需重复添加。查看已连接应用请到「实时连接」。"
        elif existing:
            info="已找到相同配置，不会重复新增。需要切换时，在 Clash 的「订阅」页点击卡片。"
        elif how=="live":
            info="无需退出。Clash 用本机一次性地址接收快照，显示为远程卡。后续请在澄路重新生成，不要点该卡的更新。"
        elif first:
            info="Clash 尚无选中卡片。首次启用可能改变网络，下一步需单独确认。只想保存时请选择导出。"
        else:
            info=meta.get("reason","请导出 YAML，在 Clash 中新建本地卡。")
        b.addWidget(label(info,13,BLUE,True,True))
        cancel=button("返回编辑",self.reject)
        self.export=button("导出 YAML",lambda:self.choose("export"),"primary" if how=="file" and not existing else "")
        mode="existing" if existing else how
        text={"existing":"查看已有卡","live":"仅新增到 Clash","local":"仅新增本地卡","first":"首次设置…","file":"仅新增"}
        self.apply=button(text[mode],lambda:self.choose(mode),"primary","next" if first or existing else "plus")
        self.apply.setVisible(mode!="file")
        self.apply.setEnabled(mode!="file")
        b.addLayout(hbox(cancel,None,self.export,self.apply))
        cancel.setFocus()

    def choose(self,key):
        self.action=key
        self.accept()
