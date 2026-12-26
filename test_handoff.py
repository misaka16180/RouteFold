"""Tests use temporary profiles and local sockets. Never dispatch to the installed Clash."""
from __future__ import annotations

import http.client
import socket
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from urllib.parse import urlsplit, parse_qs

import psutil
import handoff
import native
import rf_tasks
import test_routefold as fixtures
from base import (Problem, Paths, read_doc, read_bytes, dump_yaml, atomic, recover)
from handoff import (exchange, add_card, export_card, install_link, delivery, wait_card)
from records import duplicate, fingerprint, evidence
from routing import defaults, compile_plan
from sources import scan


def request(uri, method="GET", extra=None):
    url=urlsplit(uri)
    if url.hostname!="127.0.0.1":
        raise RuntimeError("non-local test request")
    with socket.create_connection((url.hostname,url.port),timeout=3) as sock:
        host=url.netloc
        sock.sendall((method+" "+url.path+" HTTP/1.1\r\nHost: "+host+"\r\n"+(extra or "")+"\r\n").encode())
        resp=http.client.HTTPResponse(sock)
        resp.begin()
        return resp.status,resp.read(),resp.getheader("profile-update-interval")


def parse_link(link):
    parsed=urlsplit(link)
    if parsed.scheme!="clash" or parsed.netloc!="install-config" or not parsed.query.startswith("name="):
        raise ValueError("unexpected link type")
    data=parse_qs(parsed.query,strict_parsing=True)
    if not set(data)=={"url","name"}:raise ValueError("unexpected keys")
    return data["url"][0],data["name"][0]


class Transfer(unittest.TestCase):
    setUp=fixtures.Examples.setUp
    write=fixtures.Examples.write
    plan=fixtures.Examples.plan

    def snap(self):
        return {p:read_bytes(p) for p in self.p.home.rglob("*") if p.is_file()}

    def register(self,q,body=None,change=None):
        """Only the mock recipient touches its own disposable profile directory."""
        requests=[]
        def receive(link):
            url,name=parse_link(link)
            self.assertEqual(name,q.name)
            self.assertNotIn("DO-NOT-EXPOSE",link)
            self.assertNotIn(q.recipe.ai_node,link)
            code,data,interval=request(url)
            self.assertEqual(code,200)
            self.assertIsNone(interval)
            self.assertEqual(data,q.payload)
            requests.append(url)
            c=dict(uid="Rnative",name=name,url=url,type="remote",file="Rnative.yaml",option={})
            atomic(self.p.profiles/c["file"],body if body is not None else data)
            index=read_doc(self.p.index)
            index["items"].append(c)
            if change:change(index)
            self.write(self.p.index,index)
        with ThreadPoolExecutor(max_workers=1) as pool:
            pending=[]
            def send(p,client,link):
                pending.append(pool.submit(receive,link))
            with (patch.object(handoff,"native_process",return_value=psutil.Process()),
                  patch.object(handoff,"dispatch",side_effect=send),
                  patch.object(native,"commit",side_effect=AssertionError("no cold write")),
                  patch.object(native,"launch",side_effect=AssertionError("no launch"))):
                try:
                    rec=add_card(self.p,q,"live",threading.Event(),lambda _:None)
                finally:
                    for fut in pending:fut.result(timeout=4)
            self.assertEqual(len(pending),1)
            with self.assertRaises(OSError):request(requests[0])
            return rec

    def test_live_round_trip(self):
        q=self.plan();prior=self.snap()
        rec=self.register(q)
        self.assertEqual(rec["changes"],[])
        self.assertEqual(rec["uid"],"Rnative")
        self.assertEqual(read_doc(self.p.index)["items"][:2],self.data["items"])
        for p,b in prior.items():
            if p!=self.p.index:self.assertEqual(read_bytes(p),b)
        v=scan(self.p)
        self.assertEqual(v.current,"Rabc")
        self.assertEqual([s.uid for s in v.inputs],["Rabc","Rdef"])
        self.assertEqual(v.managed["Rnative"]["mode"],"snapshot")
        self.assertTrue(duplicate(v,self.plan()))
        with patch.object(handoff,"dispatch",side_effect=AssertionError("duplicate dispatch")):
            self.assertTrue(add_card(self.p,self.plan(),"live",threading.Event(),print)["duplicate"])
        self.assertNotIn(b"DO-NOT-EXPOSE",self.p.captures.read_bytes())
        self.assertNotIn(self.a["name"].encode(),self.p.captures.read_bytes())
        self.assertNotIn("url",recover(self.p.captures)[q.uid])
        self.assertFalse(native.journal(self.p).exists())
        self.assertFalse(self.p.global_receipt.exists())

    def test_manual_selection_and_switch_back(self):
        q=self.plan();self.register(q)
        old=read_doc(self.p.index)
        self.write(self.p.index,dict(old,current="Rnative"))
        self.write(self.p.runtime,q.data)
        v=scan(self.p);rec=v.managed[v.current]
        self.assertEqual(native.revision(self.p,v.current)["previous_name"],"Premium")
        self.assertEqual(compile_plan(v,defaults(v,rec["recipe"])).data["rules"],q.data["rules"])
        members=q.data["proxy-groups"][0]["proxies"]
        state=dict(current=v.current,ai="AI 专线",mode="rule",members=members,node=members[0],
                   tun=True,daily=rf_tasks.DAY,region=q.recipe.region)
        self.assertTrue(rf_tasks.matches_runtime(v,rec,state))
        self.assertFalse(rf_tasks.matches_runtime(v,rec,dict(state,node="unknown")))
        self.assertFalse(rf_tasks.matches_runtime(v,rec,dict(state,mode="direct")))
        self.assertFalse(rf_tasks.matches_runtime(v,rec,dict(state,tun=False)))
        self.assertFalse(rf_tasks.matches_runtime(v,rec,dict(state,daily="")))
        v.runtime["dns"]["nameserver-policy"]={}
        self.assertFalse(rf_tasks.matches_runtime(v,rec,state))
        with self.assertRaises(Problem):native.restore(self.p,"Rnative")
        self.write(self.p.index,old)
        self.assertEqual(scan(self.p).current,"Rabc")
        self.assertEqual(read_doc(self.p.config),self.cfg)

    def test_edit_invalidates_identity(self):
        q=self.plan();self.register(q)
        self.write(self.p.profiles/"Rnative.yaml",{"proxies":[self.b]})
        v=scan(self.p)
        self.assertNotIn("Rnative",v.managed)
        self.assertIn("Rnative",v.changed_cards)
        self.assertIsNone(v.find("Rnative"))

    def test_mismatched_receipt(self):
        with self.assertRaisesRegex(Problem,"内容与预览"):
            self.register(self.plan(),b"proxies: []\n")

    def test_external_switch_not_undone(self):
        with self.assertRaisesRegex(Problem,"选卡"):
            self.register(self.plan(),change=lambda ix:ix.update(current="Rdef"))
        self.assertEqual(read_doc(self.p.index)["current"],"Rdef")

    def test_positive_interval_rejected(self):
        with self.assertRaisesRegex(Problem,"刷新计划"):
            self.register(self.plan(),change=lambda ix:ix["items"][-1]["option"].update(update_interval=30))

    def test_delayed_receipt_is_recognized(self):
        q=self.plan();v=scan(self.p)
        from records import remember
        rec=remember(v,q,"snapshot",q.payload)
        with self.assertRaisesRegex(Problem,"不要重复添加"):
            wait_card(v,rec,"http://127.0.0.1:1/static",timeout=.01)
        extra=dict(uid="Rlate",name=q.name,file="Rlate.yaml",type="remote")
        atomic(self.p.profiles/extra["file"],q.payload)
        self.write(self.p.index,dict(self.data,items=self.data["items"]+[extra]))
        self.assertEqual(duplicate(scan(self.p),q)["uid"],"Rlate")

    def test_live_guard_before_dispatch(self):
        q=self.plan()
        for what in ("changed","unchecked"):
            if what=="changed":self.write(self.p.index,dict(self.data,current="Rdef"))
            else:self.write(self.p.index,self.data);q.checked=""
            with patch.object(handoff,"dispatch",side_effect=AssertionError("unsafe dispatch")):
                with self.assertRaises(Problem):add_card(self.p,q,"live",threading.Event(),lambda _:None)
        self.assertFalse(self.p.captures.exists())

    def test_one_use_transfer(self):
        reply=[]
        def getit(link):
            uri,name=parse_link(link)
            self.assertEqual(name,"澄路 + &#")
            for addr,method,extra in ((uri+"bad","GET",""),(uri,"HEAD",""),(uri,"GET","Origin: http://example.invalid\r\n"),
                                      (uri,"GET","Host: localhost\r\n")):
                status,buf,_=request(addr,method,extra)
                self.assertEqual((status,buf),(403,b""))
            reply.append(request(uri))
        with ThreadPoolExecutor(max_workers=1) as pool:
            fut=[]
            uri=exchange(b"test bytes","澄路 + &#",psutil.Process(),lambda link:fut.append(pool.submit(getit,link)),
                         lambda:None,threading.Event(),lambda t:None,timeout=4)
            fut[0].result()
        self.assertEqual(reply,[(200,b"test bytes",None)])
        with self.assertRaises(OSError):request(uri)

    def test_invalid_owner_and_cancel(self):
        cancel=threading.Event()
        def not_allowed(link):
            uri,_=parse_link(link)
            self.assertEqual(request(uri)[:2],(403,b""))
            cancel.set()
        with ThreadPoolExecutor(max_workers=1) as pool,patch.object(handoff,"owns_socket",return_value=False):
            fut=[]
            with self.assertRaisesRegex(Problem,"已取消"):
                exchange(b"private","name",psutil.Process(),lambda link:fut.append(pool.submit(not_allowed,link)),
                         lambda:None,cancel,lambda t:None,timeout=3)
            fut[0].result()
        with self.assertRaisesRegex(Problem,"已取消"):
            exchange(b"private","name",psutil.Process(),lambda l:self.fail("late dispatch"),lambda:None,cancel,print)

    def test_timeout_releases_port(self):
        links=[]
        with self.assertRaisesRegex(Problem,"端口已关闭"):
            exchange(b"private","name",psutil.Process(),links.append,lambda:None,threading.Event(),lambda t:None,timeout=.05)
        with self.assertRaises(OSError):request(parse_link(links[0])[0])

    def test_cold_passive_only(self):
        q=self.plan();before=self.snap()
        with patch.object(native,"launch",side_effect=AssertionError("no launch")):
            rec=add_card(self.p,q,"local",threading.Event(),lambda t:None)
        v=scan(self.p)
        self.assertEqual(v.current,"Rabc")
        self.assertIn(q.uid,v.managed)
        self.assertEqual(len(v.cards),8)
        self.assertFalse(rec["changes"])
        self.assertEqual(v.cards["Rabc"],self.data["items"][0])
        self.assertEqual(v.cards[q.uid]["selected"][0]["now"],q.recipe.region)
        for p,b in before.items():
            if p!=self.p.index:self.assertEqual(p.read_bytes(),b)
        self.assertTrue(native.commit(self.p,self.plan(),passive=True)["duplicate"])
        self.assertEqual(len(scan(self.p).cards),8)

    def test_first_install_not_passive(self):
        q=self.plan();q.previous="";q.checked=q.stamp
        self.write(self.p.index,dict(self.data,current=None))
        self.assertEqual(delivery(scan(self.p))[0],"file")
        with self.assertRaises(Problem):add_card(self.p,q,"live",threading.Event(),print)
        p=Paths(self.root/"empty",self.root/"p",self.p.install)
        self.assertEqual(delivery(scan(p))[0],"first")

    def test_export_manual_local_match(self):
        q=self.plan();before=self.snap()
        target=self.root/"example.yaml"
        export_card(self.p,q,target)
        self.assertEqual(read_bytes(target),q.payload)
        self.assertEqual(before,self.snap())
        with self.assertRaises(Problem):export_card(self.p,q,target)
        with self.assertRaises(Problem):export_card(self.p,q,self.p.profiles/"bad.yaml")
        with self.assertRaises(Problem):export_card(self.p,q,self.root/"bad.txt")
        c=dict(uid="Lother",type="local",file="Lother.yaml",name="Imported")
        self.write(self.p.index,dict(self.data,items=self.data["items"]+[c]))
        atomic(self.p.profiles/"Lother.yaml",b"\xef\xbb\xbf"+q.payload.replace(b"\n",b"\r\n"))
        self.assertEqual(scan(self.p).managed["Lother"]["name"],"Imported")

    def test_global_options_undo_preserves_user_edits(self):
        q=self.plan()
        native.commit(self.p,q,passive=True)
        with self.assertRaises(Problem):native.network_only(self.p,q.uid,q.changes)
        ix=read_doc(self.p.index);self.write(self.p.index,dict(ix,current=q.uid))
        prior=read_bytes(self.p.index)
        self.assertEqual(native.network_only(self.p,q.uid,q.changes),[])
        self.assertEqual(read_bytes(self.p.index),prior)
        self.assertTrue(native.network_record(self.p))
        cfg=read_doc(self.p.config)
        self.assertTrue(cfg["tun"]["strict-route"])
        cfg["tun"]["dns-hijack"]=["127.0.0.1:53"];self.write(self.p.config,cfg)
        skips=native.network_only(self.p,q.uid,q.changes,undo=True)
        self.assertEqual(skips,["tun.dns-hijack"])
        self.assertFalse(native.network_record(self.p))
        self.assertFalse(read_doc(self.p.config)["tun"]["strict-route"])
        self.assertEqual(read_doc(self.p.config)["tun"]["dns-hijack"],["127.0.0.1:53"])
        self.assertEqual(read_bytes(self.p.index),prior)

    def test_no_legacy_auto_apply(self):
        with self.assertRaisesRegex(Problem,"仅新增"):
            rf_tasks.handover(self.p,self.plan(),threading.Event(),print)

    def test_cold_default_cannot_select(self):
        q=self.plan();before=self.snap()
        with self.assertRaisesRegex(Problem,"禁止自动启用"):
            native.commit(self.p,q,passive=False)
        self.assertEqual(before,self.snap())
        rec=native.commit(self.p,q)
        self.assertEqual(rec["mode"],"local")
        self.assertEqual(read_doc(self.p.index)["current"],"Rabc")
        self.assertEqual(read_doc(self.p.config),self.cfg)

    def test_late_windows_file_unlock(self):
        from validation import _clear_mock
        from unittest.mock import Mock
        busy=PermissionError("still mapped")
        busy.winerror=32
        d=Mock()
        d.cleanup.side_effect=[busy,None]
        _clear_mock(d)
        self.assertEqual(d.cleanup.call_count,2)

    def test_legacy_tamper_safety(self):
        rec=native.commit(self.p,self.plan())
        atomic(self.p.profiles/rec["file"],b"proxies: []\n")
        self.assertFalse(native.revision(self.p,rec["uid"]))
        self.assertIn(rec["uid"],scan(self.p).changed_cards)

    def test_feed_keyword_arguments(self):
        with patch.object(rf_tasks,"get_https",autospec=True,return_value=b"example.ai\n") as fetch:
            self.assertEqual(rf_tasks.fetch_feed(rf_tasks.DEFAULT_FEED),(["example.ai"],0))
            fetch.assert_called_once_with(rf_tasks.DEFAULT_FEED,max_size=220000,domain="raw.githubusercontent.com")

    def test_dns_wait_bounded(self):
        from validation import _udp_answer
        from unittest.mock import Mock
        conn=Mock()
        conn.recv.side_effect=[TimeoutError(),b"answer"]
        self.assertEqual(_udp_answer(conn,b"probe"),b"answer")
        self.assertEqual(conn.send.call_count,2)
        conn.reset_mock()
        conn.recv.side_effect=TimeoutError()
        with self.assertRaisesRegex(Problem,"UDP"):_udp_answer(conn,b"probe")
        self.assertEqual(conn.send.call_count,3)

    def test_mock_owns_both_dns_sockets(self):
        from validation import mock_listening
        from unittest.mock import Mock
        child=Mock(pid=psutil.Process().pid);child.poll.return_value=None
        with socket.socket() as mixed, socket.socket() as dns, socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as datagram:
            for stream in (mixed,dns):
                stream.bind(("127.0.0.1",0));stream.listen()
            ports=mixed.getsockname()[1],dns.getsockname()[1]
            self.assertFalse(mock_listening(child,*ports))
            datagram.bind(dns.getsockname())
            self.assertTrue(mock_listening(child,*ports))
            child.poll.return_value=1
            self.assertFalse(mock_listening(child,*ports))


if __name__=="__main__":unittest.main(verbosity=2)
