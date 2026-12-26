"""Offscreen desktop journeys against isolated fixtures only. No system network changes."""
import os
import sys
import time
import unittest
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QApplication, QLabel
from PySide6.QtTest import QTest

import app
import rf_tasks
import test_routefold as fixtures
from design import STYLE, ImportChoice, font
from dialogs import ImportDialog, ReviewDialog
from base import Paths, Problem, dump_yaml, read_bytes, read_doc
from routing import AI, DAY, US
from sources import scan


class Desktop(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.ui=QApplication.instance() or QApplication([])
        cls.ui.setStyle("Fusion")
        cls.ui.setFont(font());cls.ui.setStyleSheet(STYLE)

    def setUp(self):
        f=fixtures.Examples();f.setUp()
        self.addCleanup(f.doCleanups)
        f.p.install.mkdir();f.p.exe.touch();f.p.core.touch()
        self.f=f
        self.clean=Paths(f.root/"fresh",f.root/"empty",f.p.install)
        self.errors=[]
        hook=patch.object(sys,"excepthook",lambda kind,e,tb:self.errors.append(str(e)))
        hook.start();self.addCleanup(hook.stop)
        offline=patch.object(rf_tasks,"dns_state",side_effect=Problem("offline"))
        offline.start();self.addCleanup(offline.stop)

    def tearDown(self):
        self.assertEqual(self.errors,[])

    def open_window(self,paths):
        w=app.Window(paths,run_meter=False)
        def clean():
            w.dirty=False;w.close();w.deleteLater();self.ui.processEvents()
        self.addCleanup(clean)
        self.w=w;w.resize(930,610);w.show();self.settle()
        self.assertIsNotNone(w.view)
        return w

    def settle(self):
        deadline=time.monotonic()+8
        while self.w.job:
            self.ui.processEvents()
            self.assertLess(time.monotonic(),deadline)
            QTest.qWait(10)
        self.ui.processEvents();QTest.qWait(20)

    def click(self,widget):
        self.assertTrue(widget.isVisible() and widget.isEnabled(),widget.accessibleName())
        QTest.mouseClick(widget,Qt.MouseButton.LeftButton);self.settle()

    def test_three_onboarding_buttons_open_the_right_form(self):
        w=self.open_window(self.clean)
        choices=w.first_panel.findChildren(ImportChoice)
        self.assertEqual(len(choices),3)
        self.assertEqual(w.stack.currentIndex(),1)
        observed=[]
        def inspect():
            form=QApplication.activeModalWidget()
            try:
                if isinstance(form,ImportDialog):
                    observed.append((form.method.currentIndex(),form.url.isVisible(),
                                     form.manual.isVisible(),form.file.isVisible()))
            finally:
                if form:form.reject()
        for choice in choices:
            self.assertGreaterEqual(choice.height(),106)
            for child in choice.findChildren(QLabel):
                self.assertTrue(choice.rect().contains(child.geometry()))
                self.assertGreaterEqual(child.height(),15)
            QTimer.singleShot(20,inspect)
            self.click(choice)
        self.assertEqual(observed,[(0,True,False,False),(1,False,True,False),(2,False,False,True)])
        self.assertFalse(w.paths.index.exists())
        self.assertFalse(w.paths.profile_source.exists())

    def test_edit_and_add_backup_while_incomplete(self):
        w=self.open_window(self.f.p)
        self.click(w.nav[1])
        self.assertEqual(w.ai_node.currentData(),self.f.a["name"])
        self.click(w.spare)
        with self.assertRaises(Problem):w.inputs()
        self.assertTrue(w.backrow.isVisible())
        w.save_source("Other",dump_yaml({"proxies":[fixtures.fake("Alternative",31)]}))
        self.settle()
        self.assertEqual(w.inputs().spare_node,"Alternative")
        self.assertEqual(w.inputs().ai_node,self.f.a["name"])
        self.assertTrue(w.dirty)
        self.assertEqual(read_doc(self.f.p.index),self.f.data)
        self.assertTrue(w.paths.profile_source.exists())
        self.assertNotIn(b"Alternative",read_bytes(w.paths.profile_source))

    def test_smaller_window_keyboard_and_no_side_effect(self):
        f=self.f
        w=self.open_window(f.p)
        original=read_bytes(f.p.index)
        for width,height in ((930,610),(1160,844)):
            w.resize(width,height);self.settle()
            for i,b in enumerate(w.nav):
                self.click(b)
                self.assertEqual(w.stack.currentIndex(),i)
                self.assertFalse(w.stack.widget(i).horizontalScrollBar().maximum(),(width,i,
                    w.boxes[i].minimumSizeHint().width(),w.stack.widget(i).viewport().width()))
            self.assertFalse(w.side_up.isVisible() and w.side_graph.isVisible() and
                             w.side_up.geometry().intersects(w.side_graph.geometry()))
            self.assertTrue(w.side_up.parentWidget().rect().contains(w.side_down.geometry()))
        self.click(w.nav[1])
        old=w.region.currentData()
        self.click(w.region)
        self.assertTrue(w.region.view().isVisible())
        QTest.keyClick(w.region,Qt.Key.Key_Down)
        QTest.keyClick(w.region,Qt.Key.Key_Return)
        self.assertNotEqual(old,w.region.currentData())
        self.click(w.nav[2])
        w.query.setText("https://chatgpt.com/example")
        QTest.keyClick(w.query,Qt.Key.Key_Return)
        self.assertIn("chatgpt.com",w.answer.text())
        self.click(w.nav[4]);self.click(w.dns_mode)
        self.assertTrue(w.dns_mode.view().isVisible())
        QTest.keyClick(w.dns_mode,Qt.Key.Key_Down)
        QTest.keyClick(w.dns_mode,Qt.Key.Key_Return);QTest.qWait(300)
        self.assertTrue(w.dirty)
        self.assertEqual(w.inputs().dns_mode,"private")
        self.assertEqual(read_bytes(f.p.index),original)

    def test_review_controls_and_close_are_side_effect_free(self):
        f=self.f
        w=self.open_window(f.p);q=f.plan()
        for delivery in ("local","file","first","live"):
            d=ReviewDialog(w,scan(f.p),q,{"delivery":delivery,"targets":6})
            d.show();self.settle()
            self.assertEqual(d.apply.isVisible(),delivery!="file")
            self.assertTrue(d.export.isVisible())
            QTest.keyClick(d,Qt.Key.Key_Escape);self.settle()
            self.assertIsNone(d.action)
            d.deleteLater()
        self.assertEqual(read_doc(f.p.index),f.data)
        self.assertEqual(read_doc(f.p.config),f.cfg)

    def test_live_readout_clears_when_sample_is_lost(self):
        f=self.f
        w=self.open_window(f.p)
        w.live=dict(current="Rabc",ai=AI,daily=DAY,region=US,
                    members=["Example"],node="Example",tun=True,mode="rule",pid=101)
        w.current={"uid":"Rabc","name":"Fixture"}
        w.verified=True;w.dirty=True;w.status()
        self.assertTrue(w.map.active)
        self.assertEqual(w.map.node.full,"Example")
        self.click(w.show_draft);self.assertFalse(w.map.active)
        self.click(w.show_draft);self.assertTrue(w.map.active)
        data=w.meter.feed(101,{"connections":[fixtures.conn("id",12,20)]},{"chatgpt.com"},1)
        data["updated"]="12:00:00"
        w.frame(w.motion,data,None)
        self.assertTrue(w.recent.isVisible())
        self.click(w.view_connections)
        self.assertEqual(w.stack.currentIndex(),3)
        w.frame(w.motion,None,Problem("offline"))
        self.assertFalse(w.map.active or w.recent.isVisible())
        self.assertEqual(w.conn.rowCount(),0)
        self.assertEqual(w.side_up.text(),"—")
        self.assertFalse(w.probe_btn.isEnabled())

    def test_verified_sources_and_results_follow_the_live_card(self):
        w=self.open_window(self.f.p)
        w.live=dict(current="Rabc",ai=AI,daily=DAY,region=US,daily_node="A",
                    members=["Primary","Backup"],node="Primary",tun=True,mode="rule",pid=101)
        w.current={"uid":"Rabc","name":"Fixture","recipe":{"ai_source":"Rabc","daily":["Rdef"]}}
        w.verified=True;w.status()
        self.assertIn("Premium",w.map.note.full)
        self.assertIn("Regular",w.map.day.full)
        self.click(w.nav[4])
        result=[{"host":"example.org","tls":"TLSv1.3","ms":12,"chain":["Primary"]}]*3
        result.append({"host":"example.net","error":"example error"})
        w.show_probe(w.connection_key(),result);self.settle()
        self.assertEqual(w.probe_result.rowCount(),4)
        self.assertIn("3 / 4",w.alert_msg.text())
        self.assertTrue(w.probe_result.isVisible())
        self.assertGreater(w.stack.widget(4).verticalScrollBar().value(),0)
        w.live["node"]="Backup";w.status()
        self.assertFalse(w.probe_result.isVisible())
        self.assertEqual(w.probe_result.rowCount(),0)


if __name__=="__main__":unittest.main()
