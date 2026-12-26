"""RouteFold desktop visual system. Native Qt, no CDN, embedded web view or local web server."""
from __future__ import annotations

from pathlib import Path
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtCore import Qt, QPointF, QRectF, QSize, QTimer
from PySide6.QtGui import (QColor, QFont, QIcon, QPainter, QPainterPath,
                           QPen, QPixmap, QLinearGradient)
from PySide6.QtWidgets import (QApplication, QWidget, QFrame, QVBoxLayout, QHBoxLayout, QLabel, QPushButton,
                               QCheckBox, QSizePolicy, QScrollArea, QComboBox, QLineEdit)
from engine import human

BLUE="#2356E7"
NAVY="#132647"
TEXT="#15243E"
MUTED="#5C6E88"
TEAL="#097753"
RED="#A33023"
AMBER="#964813"
PAPER="#F4F7FB"
UP="#E85A2E"
DOWN="#215EF2"
FONT="Microsoft YaHei UI"
NUM="Segoe UI"


def font(size=13,heavy=False,digits=False):
    f=QFont(NUM if digits else FONT)
    f.setPixelSize(size)
    f.setWeight(QFont.Weight.DemiBold if heavy else QFont.Weight.Normal)
    return f


def path(values):
    p=QPainterPath()
    for x in values:
        if len(x)==2:
            if p.elementCount():p.lineTo(*x)
            else:p.moveTo(*x)
        else:p.cubicTo(*x)
    return p


def roundpen(c,w):
    return QPen(QColor(c),w,Qt.PenStyle.SolidLine,Qt.PenCapStyle.RoundCap,Qt.PenJoinStyle.RoundJoin)


def brand(size=128):
    """Use the same vector mark for the application, taskbar and desktop shortcut."""
    m=QPixmap(size,size);m.fill(Qt.GlobalColor.transparent)
    p=QPainter(m);p.setRenderHint(QPainter.RenderHint.Antialiasing)
    QSvgRenderer(str(Path(__file__).parent/"docs"/"mark.svg")).render(p,QRectF(0,0,size,size))
    p.end()
    return m


class Flight(QFrame):
    """The illustration scales with the header; all text is rendered by native controls."""
    def __init__(self):
        super().__init__()
        self.scene=QSvgRenderer(str(Path(__file__).parent/"assets"/"flight.svg"),self)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)

    def paintEvent(self,event):
        p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing)
        try:
            w,h=self.width(),self.height()
            r=QRectF(.5,.5,w-1,h-1)
            frame=QPainterPath();frame.addRoundedRect(r,16,16)
            p.setClipPath(frame)
            base=QLinearGradient(0,0,w,0)
            base.setColorAt(0,QColor("#FCFDFF"));base.setColorAt(.5,QColor("#EFF6FF"))
            base.setColorAt(1,QColor("#E1EFFF"))
            p.fillPath(frame,base)
            width=round(min(w*.48,h*2.5))
            left=w-width
            p.setClipRect(QRectF(left,0,width,h),Qt.ClipOperation.IntersectClip)
            self.scene.render(p,QRectF(left,0,width,h))
            fade=QLinearGradient(left,0,w,0)
            for t,alpha in ((0,255),(.17,239),(.46,94),(.68,0)):
                c=QColor("#EFF6FF");c.setAlpha(alpha);fade.setColorAt(t,c)
            p.fillRect(QRectF(left,0,width,h),fade)
            p.setClipping(False);p.setPen(roundpen("#DCE7F9",1))
            p.setBrush(Qt.BrushStyle.NoBrush);p.drawPath(frame)
        finally:p.end()


class ImportChoice(QPushButton):
    """Keyboard- and mouse-accessible one-step entry for each source format."""
    def __init__(self,title,detail,icon,action):
        super().__init__()
        self.setObjectName("choice")
        self.setAccessibleName(title);self.setAccessibleDescription(detail)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
        self.setMinimumHeight(115)
        self.setMinimumWidth(155)
        self.clicked.connect(lambda _:action())
        v=layout(self,pad=(17,14,15,13),gap=5)
        mark=label();mark.setPixmap(glyph(icon,BLUE,22).pixmap(22,22))
        arrow=label();arrow.setPixmap(glyph("next",MUTED,19).pixmap(19,19))
        v.addLayout(hbox(mark,None,arrow))
        v.addSpacing(2)
        v.addWidget(label(title,16,TEXT,True))
        v.addWidget(label(detail,13,MUTED))
        for child in self.findChildren(QLabel):
            child.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)


def glyph(kind,color=MUTED,size=20):
    m=QPixmap(size*3,size*3);m.fill(Qt.GlobalColor.transparent)
    p=QPainter(m);p.setRenderHint(QPainter.RenderHint.Antialiasing)
    p.scale(m.width()/24,m.height()/24)
    p.setPen(roundpen(color,1.85))
    def line(*a):p.drawPath(path(a))
    def rect(x,y,w,h,r=2):p.drawRoundedRect(QRectF(x,y,w,h),r,r)
    def circle(x,y,r=2.4):p.drawEllipse(QPointF(x,y),r,r)
    if kind=="home":
        for x,y,w,h in [(3,3,7,10),(14,3,7,6),(3,17,7,4),(14,13,7,8)]:rect(x,y,w,h,1.35)
    elif kind=="source":
        circle(5,6);circle(19,6);circle(5,18)
        line((7.4,6),(16.6,6));line((7.4,18),(13,18),(17,18,18.8,16,18.8,11))
    elif kind=="rule":
        line((4,6),(20,6));line((4,12),(20,12));line((4,18),(20,18))
        p.setBrush(QColor("white"));circle(15,6,2.3);circle(9,12,2.3);circle(16,18,2.3)
    elif kind=="chart":line((2.5,13),(7,13),(10.2,4),(14.2,20),(17.2,10),(19,13),(22,13))
    elif kind=="history":
        line((3,4),(3,10),(9,10))
        p.drawArc(QRectF(3.1,3.1,17.8,17.8),167*16,-287*16)
        line((12,7),(12,12),(15,14))
    elif kind=="dns":
        line((12,2.6),(20,6),(20,11),(20,16,16.5,19.6,12,21.5),(7.5,19.6,4,16,4,11),(4,6),(12,2.6))
        line((8.5,12),(11,14.5),(15.4,9.4))
    elif kind=="refresh":
        p.drawArc(QRectF(3.5,3.5,17,17),47*16,270*16)
        line((20,3.4),(20,9),(14.5,9))
    elif kind=="next":
        line((4,12),(20,12));line((14,6),(20,12),(14,18))
    elif kind=="back":
        line((20,12),(4,12));line((10,6),(4,12),(10,18))
    elif kind=="up":line((12,20),(12,4));line((6,10),(12,4),(18,10))
    elif kind=="down":line((12,4),(12,20));line((6,14),(12,20),(18,14))
    elif kind=="plus":line((12,4),(12,20));line((4,12),(20,12))
    elif kind=="ok":line((4,12),(9,17),(20,6))
    elif kind=="info":circle(12,12,9);line((12,11),(12,16));line((12,7.6),(12,7.8))
    elif kind=="switch":line((4,8),(20,8),(16,4));line((20,16),(4,16),(8,20))
    elif kind=="document":
        line((6,3),(15,3),(20,8),(20,21),(5,21),(5,3),(6,3));line((14,3),(14,9),(20,9))
        line((9,13),(16,13));line((9,17),(14,17))
    elif kind=="search":circle(10,10,6.6);line((15.5,15.5),(21,21))
    elif kind=="launch":
        line((14,4),(20,4),(20,10));line((20,4),(11,13));line((9,5),(4,5),(4,20),(19,20),(19,15))
    else:circle(12,12,8)
    p.end();m.setDevicePixelRatio(3)
    return QIcon(m)


STYLE="""
QWidget{color:#15243E;font-family:"Microsoft YaHei UI","Segoe UI";font-size:14px;}
QWidget#shell,QWidget#canvas,QWidget#page,QScrollArea,QStackedWidget{background:#F4F7FB;border:none;}
QFrame#side{background:white;border-right:1px solid #E3EAF3;}
QLabel{background:transparent;border:none;}
QFrame#card{background:white;border:1px solid #E0E8F3;border-radius:15px;}
QFrame#tint{background:#E8F1FF;border:1px solid #D3E4FF;border-radius:10px;}
QFrame#hair{background:#E6ECF4;border:none;}
QFrame#band{background:#F5F8FE;border:none;border-radius:10px;}
QPushButton{min-height:36px;padding:0 14px;background:white;border-radius:9px;border:1px solid #D2DEED;color:#233C60;}
QPushButton:hover{background:#F8FBFF;color:#2356E7;border-color:#93B3F6;}
QPushButton:focus{border:1px solid #5C89F1;}
QPushButton:pressed{background:#E5EEFF;}
QPushButton:disabled{color:#8494A8;background:#F1F4F9;border-color:#E1E8F1;}
QPushButton#primary{background:#265AFF;color:white;border-color:#265AFF;font-weight:600;}
QPushButton#primary:hover{background:#194ADA;}
QPushButton#primary:pressed{background:#0F3BBD;}
QPushButton#primary:focus{border-color:#102F81;}
QPushButton#primary:disabled{background:#C1CFE4;border-color:#C1CFE4;color:white;}
QPushButton#nav{background:transparent;border:1px solid transparent;text-align:left;border-radius:10px;min-height:43px;font-size:15px;padding-left:15px;color:#425573;}
QPushButton#nav:hover{background:#F3F7FD;}
QPushButton#nav:checked{background:#EAF1FF;color:#2356E7;font-weight:600;}
QPushButton#nav:focus{border-color:#A6C2FF;}
QPushButton#choice{min-height:115px;min-width:155px;border-radius:14px;background:white;border-color:#DFE8F6;padding:0;}
QPushButton#choice:hover,QPushButton#choice:focus{background:#F9FBFF;border-color:#7FA4FB;}
QPushButton#choice:pressed{background:#E4EEFF;}
QPushButton#quiet,QPushButton#flat{border:1px solid transparent;background:transparent;min-height:27px;padding:0 6px;color:#2356E7;font-size:13px;border-radius:7px;}
QPushButton#quiet:hover,QPushButton#flat:hover,QPushButton#quiet:focus,QPushButton#flat:focus{background:#EAF1FF;}
QPushButton#flat{color:#4A617E;}
QPushButton#quiet:disabled,QPushButton#flat:disabled{color:#91A0B8;}
QPushButton#danger{color:#A33023;border-color:#E8C5C0;}
QPushButton#danger:hover{background:#FFF6F4;}
QLineEdit,QComboBox,QPlainTextEdit{border:1px solid #D0DBEA;background:white;border-radius:9px;padding:6px 11px;min-height:24px;selection-background-color:#2356E7;}
QComboBox{padding-right:10px;}
QComboBox QAbstractItemView{background:white;border:1px solid #C6D5E9;selection-background-color:#EAF1FF;selection-color:#1848CD;outline:none;padding:4px;}
QComboBox QAbstractItemView::item{min-height:32px;}
QComboBox::drop-down{border:none;width:22px;margin-right:2px;}
QComboBox::down-arrow{image:none;width:0;height:0;}
QCheckBox::indicator{width:17px;height:17px;background:transparent;border:none;}
QComboBox:disabled,QLineEdit:disabled{background:#F3F6FA;color:#78879C;}
QLineEdit:focus,QComboBox:focus,QPlainTextEdit:focus{border:1px solid #4A7CF2;}
QLineEdit:hover,QComboBox:hover{border-color:#86A9F5;}
QCheckBox{spacing:8px;min-height:26px;background:transparent;}
QCheckBox:disabled{color:#96A2B7;}
QCheckBox:focus{color:#174BDA;}
QTableWidget{border:none;background:white;alternate-background-color:#FAFCFF;selection-background-color:#EAF1FF;selection-color:#15409F;outline:none;gridline-color:#EFF3F9;font-size:13px;}
QTableWidget::item{padding:2px 5px;border-bottom:1px solid #EEF2F8;}
QTableWidget::item:hover{background:#F2F7FF;}
QHeaderView::section{background:#F5F8FC;color:#61728F;font-size:12px;text-align:left;border:none;padding:7px 6px;}
QHeaderView{background:#F5F8FC;border:none;}
QScrollBar:vertical{background:transparent;width:9px;margin:0 1px;}
QScrollBar::handle:vertical{background:#BDCBDF;border-radius:3px;min-height:32px;}
QScrollBar:horizontal{background:transparent;height:9px;}
QScrollBar::handle:horizontal{background:#BDCBDF;border-radius:3px;min-width:26px;}
QScrollBar::add-line,QScrollBar::sub-line{height:0;width:0;}
QScrollBar::add-page,QScrollBar::sub-page{background:transparent;}
QDialog{background:white;}
QToolTip{background:#1C3556;color:white;border:none;padding:7px;}
QProgressBar{min-height:4px;max-height:4px;border-radius:2px;background:#D4E3F8;border:none;}
QProgressBar::chunk{background:#265AFF;border-radius:2px;}
"""


def layout(parent=None,direction="v",pad=0,gap=10):
    b=(QHBoxLayout if direction=="h"else QVBoxLayout)(parent)
    if isinstance(pad,int):pad=(pad,)*4
    b.setContentsMargins(*pad);b.setSpacing(gap)
    return b


def hbox(*items,gap=10):
    h=layout(direction="h",gap=gap)
    for x in items:
        if x is None:h.addStretch(1)
        elif isinstance(x,tuple):h.addWidget(*x)
        elif isinstance(x,int):h.addSpacing(x)
        elif isinstance(x,(QHBoxLayout,QVBoxLayout)):h.addLayout(x)
        else:h.addWidget(x)
    return h


def wrap(b,style=""):
    w=QFrame();w.setObjectName(style);w.setLayout(b)
    return w


def card(pad=19,gap=10,style="card"):
    w=QFrame();w.setObjectName(style)
    return w,layout(w,pad=pad,gap=gap)


def hair():
    t=QFrame();t.setObjectName("hair");t.setFixedHeight(1)
    return t


def label(value="",size=13,color=TEXT,bold=False,word=False,num=False):
    l=QLabel(str(value));l.setTextFormat(Qt.TextFormat.PlainText)
    l.setStyleSheet(f"font-size:{size}px;color:{color};font-weight:{'600' if bold else '400'};font-family:'{NUM if num else FONT}';")
    if word:
        l.setWordWrap(True)
        l.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        l.setMinimumWidth(55)
    return l


def hint(s=""):return label(s,13,MUTED,word=True)


def badge(value,color=TEAL,bg="#E4F5EF"):
    w=label()
    badge_set(w,value,color,bg)
    return w


def badge_set(widget,value,color=TEAL,bg="#E4F5EF"):
    widget.setText(value)
    widget.setStyleSheet(f"font-size:12px;border-radius:7px;padding:4px 9px;background-color:{bg};color:{color};font-weight:600;")


def button(s,fn=None,style="",icon=None):
    w=QPushButton(s)
    w.setObjectName(style)
    w.setCursor(Qt.CursorShape.PointingHandCursor);w.setAutoDefault(False)
    if icon:
        w.setIcon(glyph(icon,"#FFF"if style=="primary"else BLUE if style=="quiet"else MUTED,17))
        w.setIconSize(QSize(17,17))
    if fn:w.clicked.connect(lambda checked=False:fn())
    return w


class SelectBox(QComboBox):
    def __init__(self):
        super().__init__()
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.currentTextChanged.connect(self.setToolTip)
    def paintEvent(self,event):
        super().paintEvent(event)
        p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing)
        c=BLUE if self.hasFocus()else MUTED if self.isEnabled()else "#B0B9C8"
        x=self.width()-18;y=self.height()/2
        p.setPen(roundpen(c,1.7))
        p.drawPath(path([(x-4,y-2),(x,y+2),(x+4,y-2)]))
        p.end()
    def wheelEvent(self,e):
        if self.view().isVisible():return super().wheelEvent(e)
        e.ignore()
    def showPopup(self):
        width=max([self.fontMetrics().horizontalAdvance(self.itemText(i)) for i in range(self.count())]or[80])
        self.view().setMinimumWidth(min(550,max(self.width(),width+48)))
        super().showPopup()


class Check(QCheckBox):
    def __init__(self,*args):
        super().__init__(*args)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
    def paintEvent(self,event):
        super().paintEvent(event)
        p=QPainter(self);p.setRenderHint(QPainter.RenderHint.Antialiasing)
        y=(self.height()-15)/2
        p.setPen(roundpen(BLUE if self.isChecked()or self.hasFocus() else "#ABB5CA",1.35))
        p.setBrush(QColor(BLUE if self.isChecked() else "#FFFFFF"))
        p.drawRoundedRect(QRectF(1,y,14.5,14.5),2.5,2.5)
        if self.isChecked():
            p.setPen(roundpen("#FFFFFF",1.8))
            p.drawPath(path([(4.5,y+7.5),(7.2,y+10.1),(12,y+4.5)]))
        p.end()


def choices_grid(grid,choices,limit=600):
    """Fit labels at the narrowest supported window, including fallback fonts."""
    if not choices:return
    widths=[]
    for box in choices:
        box.ensurePolished()
        widths.append(box.sizeHint().width())
    columns=1
    for n in (3,2):
        if sum(max(widths[i::n],default=0) for i in range(n))+(n-1)*12<=limit:
            columns=n;break
    for index,box in enumerate(choices):
        grid.addWidget(box,index//columns,index%columns)


def combo():
    b=SelectBox();b.setMinimumWidth(100)
    b.setSizeAdjustPolicy(QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon)
    b.setMaxVisibleItems(13);b.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Fixed)
    return b


def heading(icon,s):
    i=label();i.setPixmap(glyph(icon,BLUE).pixmap(20,20))
    return hbox(i,label(s,17,TEXT,True),gap=8)


class Elided(QLabel):
    """One line that never forces a wider window. Full content stays accessible."""
    def __init__(self,size=14,bold=False,color=TEXT):
        super().__init__()
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setFont(font(size,bold))
        self.setStyleSheet(f"color:{color};font-size:{size}px;font-weight:{600 if bold else 400};")
        self.setMinimumHeight(size+8)
        self.setSizePolicy(QSizePolicy.Policy.Ignored,QSizePolicy.Policy.Preferred)
        self.full=""
    def put(self,value):
        self.full=str(value or "—")
        self.setToolTip(self.full);self.setAccessibleName(self.full)
        self.cut()
    def cut(self):
        self.setText(self.fontMetrics().elidedText(self.full,Qt.TextElideMode.ElideRight,max(1,self.width()-1)))
    def resizeEvent(self,event):
        super().resizeEvent(event);self.cut()


class Routes(Flight):
    """The displayed node belongs to the live route or a clearly marked draft."""
    def __init__(self,configure,toggle):
        super().__init__()
        self.active=False
        v=layout(self,pad=(23,13,14,16),gap=6)
        self.caption=label("AI 专线",15,TEXT,True)
        self.tag=badge("读取中")
        self.note=Elided(13,False,MUTED)
        self.compare=button("看草稿",toggle,"quiet","switch")
        self.compare.hide()
        self.edit=button("编辑线路",configure,"quiet","rule")
        v.addLayout(hbox(self.caption,self.tag,(self.note,1),self.compare,self.edit,gap=9))
        self.node=Elided(23,True,NAVY)
        self.node.setMinimumHeight(35)
        v.addWidget(self.node)
        self.day=Elided(14,True)
        self.mode=label("",13,MUTED)
        v.addLayout(hbox(label("日常",13,MUTED),(self.day,1),self.mode,gap=11))
        self.setMinimumHeight(132)

    def resizeEvent(self,event):
        super().resizeEvent(event)
        # Preserve a text-only area on narrower displays.
        self.layout().setContentsMargins(23,13,int(self.width()*.33),16)

    def put(self,active,ai,day,count,policy):
        self.active=active
        self.node.put(ai);self.day.put(day);self.note.put(count)
        self.day.setToolTip(self.day.full+" · "+policy)


class Traffic(QWidget):
    """Rolling samples from the AI group only. Never synthesize missing points."""
    def __init__(self,small=False):
        super().__init__()
        self.values=[];self.small=small
        self.setAccessibleName("专线上传和下载速度")
        self.setMinimumHeight(35 if small else 98)
        self.setSizePolicy(QSizePolicy.Policy.Expanding,QSizePolicy.Policy.Expanding)
        self.setMouseTracking(not small);self.hover=-1
        self.empty="等待首次采样…"

    def update_data(self,series,empty="等待首次采样…"):
        self.values=series;self.empty=empty;self.update()

    def leaveEvent(self,e):self.hover=-1;self.update()
    def mouseMoveEvent(self,e):self.hover=e.position().x();self.update()

    def paintEvent(self,e):
        p=QPainter(self)
        try:self.draw_chart(p)
        finally:p.end()

    def draw_chart(self,p):
        w,h=self.width(),self.height()
        if w<20 or h<24:return
        small=self.small
        live=self.values[-42:] if small else self.values
        top,bottom=(3,h-3) if small else (10,h-21)
        span=bottom-top
        peak=max((max(pt) for pt in live),default=0)
        limit=max(1024,peak*1.10)
        p.setFont(font(12,False,True))
        left=2 if small else max(p.fontMetrics().horizontalAdvance(human(limit*n,True)) for n in (.5,1))+9
        right=w-3
        if right<=left+4:return
        for fraction in ((0,) if small else (0,.25,.5,.75,1)):
            y=round(bottom-span*fraction)
            p.setPen(QPen(QColor("#E3EBF6" if not fraction else "#E6EDF7"),1,Qt.PenStyle.DashLine if fraction else Qt.PenStyle.SolidLine))
            p.drawLine(left,y,right,y)
            if not small and fraction in (0,.5,1):
                p.setPen(QColor(MUTED))
                p.drawText(QPointF(0,y+4),human(limit*fraction,True) if fraction else "0")
        if len(live)<2:
            if not small:
                p.setFont(font(13));p.setPen(QColor(MUTED))
                p.drawText(self.rect(),Qt.AlignmentFlag.AlignCenter,self.empty)
            return
        step=(right-left)/max(11 if small else 29,len(live)-1)
        start=right-(len(live)-1)*step
        if not small:
            p.setPen(QColor(MUTED));p.setFont(font(11))
            p.drawText(QPointF(left,h-4),f"最近 {len(live)} 次采样")
            p.drawText(QRectF(w-58,h-19,55,18),Qt.AlignmentFlag.AlignRight|Qt.AlignmentFlag.AlignVCenter,"现在")
        idx=None
        if not small and start-3<=self.hover<=right+3:
            idx=max(0,min(len(live)-1,round((self.hover-start)/step)))
            x=start+idx*step
            p.setPen(QPen(QColor("#92A5B7"),1,Qt.PenStyle.DashLine))
            p.drawLine(QPointF(x,top),QPointF(x,bottom))
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        for i,color in enumerate((UP,DOWN)):
            pts=[(start+j*step,bottom-span*v[i]/limit)for j,v in enumerate(live)]
            stroke=path(pts)
            fill=QPainterPath(stroke);fill.lineTo(right,bottom);fill.lineTo(start,bottom);fill.closeSubpath()
            wash=QLinearGradient(0,top,0,bottom)
            c=QColor(color);c.setAlpha(49 if not small else 39);wash.setColorAt(0,c)
            c.setAlpha(4);wash.setColorAt(1,c)
            p.fillPath(fill,wash);p.setPen(roundpen(color,1.6 if small else 2))
            p.setBrush(Qt.BrushStyle.NoBrush);p.drawPath(stroke)
            if idx is not None:
                p.setPen(roundpen("#FFFFFF",1));p.setBrush(QColor(color))
                p.drawEllipse(QPointF(*pts[idx]),3.7,3.7)
        if idx is not None:
            info="↑ "+human(live[idx][0],True)+"     ↓ "+human(live[idx][1],True)
            p.setFont(font(12,True,True))
            dx=p.fontMetrics().horizontalAdvance(info)+20;x=max(0,min(w-dx,self.hover-dx/2))
            p.setBrush(QColor(NAVY));p.setPen(Qt.PenStyle.NoPen)
            p.drawRoundedRect(QRectF(x,2,dx,25),4,4)
            p.setPen(QColor("white"));p.drawText(QPointF(x+10,19),info)


class Metric(QFrame):
    def __init__(self,name,icon,color):
        super().__init__()
        v=layout(self,pad=(1,0,0,0),gap=3)
        m=label();m.setPixmap(glyph(icon,color,16).pixmap(16,16))
        v.addLayout(hbox(m,label(name,13,MUTED),None,gap=5))
        self.val=label("—",25,color,True,num=True)
        self.unit=label("",13,color,True,num=True)
        self.val.setMinimumHeight(32)
        v.addLayout(hbox(self.val,self.unit,None,gap=6))
        self.setMinimumWidth(115)
    def put(self,val):
        number,_,unit=val.partition(" ")
        self.val.setText(number);self.unit.setText(unit)
