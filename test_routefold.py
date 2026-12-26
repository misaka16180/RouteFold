"""Non-destructive test fixtures. Every writer lives under a disposable temporary profile root."""
from __future__ import annotations

import copy
import json
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import base
from base import (Paths,Problem,atomic,load_yaml,read_doc,read_bytes,dump_yaml,recover,persist,digest,safe_child)
from sources import (safe_node, parse_nodes, import_nodes, remove_import, scan, discover, GENERATED, one_uri)
from routing import (AI,DAY,US,ALL,JP,SG,Recipe,defaults,compile_plan,find_match,parse_target,targets_text)
import native
from native import (commit,restore,revision,journal,unchanged,wait_closed,pointer,backup_path,rollback_journal)
from engine import Meter, classify, human
from validation import preflight, verify_plan
from rf_tasks import parse_feed, handover


def fake(name,ip,**attrs):
    return dict(type="socks5",name=name,server="192.0.2."+str(ip),port=16519,**attrs)


def conn(key,up,down,route=AI,host="chatgpt.com"):
    return {"id":key,"upload":up,"download":down,"metadata":{"host":host,"process":"sample.exe"},"chains":["Sample",route]}


class Examples(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name).resolve()
        self.p=Paths(self.root/"case",self.root/"private",self.root/"install")
        assert self.root in self.p.home.resolve().parents and self.root in self.p.state.resolve().parents
        self.p.profiles.mkdir(parents=True)
        self.a=fake("AI 优先",1);self.b=fake("AI 备用",2)
        self.d=[fake("美国 01",3),fake("日本 02",4),fake("Singapore 03",5)]
        self.cfg={"mode":"rule","ipv6":True,"tun":{"strict-route":False,"auto-route":True,
            "auto-detect-interface":True,"dns-hijack":["any:53"]},"misc":"keep"}
        self.data={"current":"Rabc","items":[
            dict(uid="Rabc",type="remote",name="Premium",file="p.yaml",url="https://provider.example/DO-NOT-EXPOSE"),
            dict(uid="Rdef",type="remote",name="Regular",file="d.yaml",url="https://provider.example/KEEP")]}
        self.render={"proxy-groups":[dict(name="🤖 AI",type="select",proxies=["AI 优先"]),
                     dict(name="🌎 Media",type="select",proxies=["Daily","DIRECT"]),
                     dict(name="🎯 Local",type="select",proxies=["DIRECT"])],
                     "proxy-providers":{"old":{"type":"file","path":"./profiles/d.yaml"}},
                     "rules":["DOMAIN-SUFFIX,example.ai,🤖 AI","DOMAIN-SUFFIX,example.ai,REJECT",
                              "DOMAIN,exact.example.net,🤖 AI","DOMAIN,exact.example.net,REJECT",
                              "DOMAIN-SUFFIX,film.example.net,🌎 Media","IP-CIDR,127.0.0.0/8,🎯 Local,no-resolve",
                              "MATCH,Daily"]}
        self.write(self.p.index,self.data);self.write(self.p.config,self.cfg)
        self.write(self.p.settings,{"enable_tun_mode":True,"enable_dns_settings":False,"unrelated":12})
        self.write(self.p.runtime,self.render)
        self.write(self.p.profiles/"p.yaml",{"proxies":[self.a,self.b]})
        self.write(self.p.profiles/"d.yaml",{"proxies":self.d})
        # No process control is used by the tests.
        m=patch.object(native,"active_clash",return_value=False);m.start();self.addCleanup(m.stop)

    def write(self,p,obj):
        assert self.root in p.resolve().parents
        atomic(p,dump_yaml(obj))

    def plan(self):
        v=scan(self.p)
        r=defaults(v)
        q=compile_plan(v,r)
        verify_plan(q);q.checked=q.stamp
        return q

    def test_detect_and_rules(self):
        q=self.plan()
        self.assertEqual(q.recipe.ai_node,"AI 优先")
        self.assertEqual(q.recipe.daily,["Rdef"])
        self.assertEqual(q.counts,{US:1,ALL:3,JP:1,SG:1})
        self.assertEqual(q.data["rules"][-1],"MATCH,"+DAY)
        self.assertEqual(q.data["rules"][-2],"IP-CIDR,127.0.0.0/8,DIRECT,no-resolve")
        self.assertEqual(len([x for x in q.data["rules"]if x.startswith("DOMAIN-SUFFIX,example.ai,")]),2)
        self.assertEqual(q.data["proxy-groups"][-1]["proxies"],[DAY,"DIRECT"])
        self.assertEqual(q.data["proxy-providers"]["rf-daily-1"]["type"],"file")
        self.assertNotIn("DO-NOT-EXPOSE",str(q))

    def test_labels(self):
        t=self.plan().labels
        for s in ("chatgpt.com","api.openai.com","https://gemini.google.com/app","aicode.googleapis.com",
                  "antigravity-pa.googleapis.com","claude.ai","muse.ai","sub.example.ai","exact.example.net"):
            self.assertTrue(find_match(s,t),s)
        for s in ("notchatgpt.com","chatgpt.com.bad.net","api.deepseek.com","api.example.cn","google.com",
                  "www.exact.example.net","github.com","download.windowsupdate.com"):
            self.assertFalse(find_match(s,t),s)

    def test_parser_limits(self):
        for item in ("*.googleapis.com","localhost","baidu.cn","127.0.0.1","no-suffix","10.0.0.2","foo,AI"):
            with self.assertRaises(Problem):parse_target(item)
        with self.assertRaises(Problem):load_yaml(b"a: &A [*A]")
        with self.assertRaises(Problem):load_yaml(b"a: !!python/object/apply:builtins.print []")
        with self.assertRaises(Problem):load_yaml(b"x"*(base.LIMIT+1))
        with self.assertRaises(Problem):safe_child(self.p.profiles,"../other.yaml")
        self.assertEqual(targets_text("*.custom.example.net\ncustom.example.net\n# ignore\n=full.example.org"),
                         ["custom.example.net","=full.example.org"])

    def test_dns_default(self):
        q=self.plan();d=q.data["dns"]
        self.assertFalse(d["fallback"]or d["direct-nameserver"])
        self.assertEqual(set(x["key"]for x in q.changes),{"tun.dns-hijack","tun.strict-route"})
        for h in ("+.openai.com","+.gemini.google.com","exact.example.net"):
            self.assertTrue(all(x.endswith("#"+AI) for x in d["nameserver-policy"][h]))
        self.assertTrue(all(x.endswith("#"+DAY)for x in d["nameserver"]))
        self.assertNotIn("+.cn",d["nameserver-policy"])

    def test_new_only_ai(self):
        p=Paths(self.root/"empty",self.root/"state",self.p.install)
        src=import_nodes(p,"Single",dump_yaml({"proxies":[self.a]}))
        v=scan(p);r=defaults(v)
        self.assertFalse(r.keep)
        q=compile_plan(v,r);verify_plan(q)
        self.assertEqual(q.data["rules"][-1],"MATCH,DIRECT")
        self.assertTrue(q.data["dns"]["nameserver"][0].endswith("#"+AI))
        self.assertNotIn("proxy-providers",q.data)
        q.checked=q.stamp;commit(p,q,passive=False)
        self.assertEqual(read_doc(p.index)["current"],q.uid)
        self.assertTrue(read_doc(p.settings)["enable_tun_mode"])
        self.assertEqual(len(read_doc(p.index)["items"]),8)
        self.assertEqual([s.uid for s in scan(p).inputs],[src.uid])
        restore(p,q.uid);self.assertIsNone(read_doc(p.index)["current"])

    def test_shared_source_isolation(self):
        v=scan(self.p);r=defaults(v);r.daily=["Rabc"];r.region=ALL
        q=compile_plan(v,r);pr=q.data["proxy-providers"]["rf-daily-1"]
        self.assertEqual(pr["type"],"inline");self.assertEqual(pr["payload"],[self.b])
        r.spare_source="Rabc";r.spare_node=self.b["name"]
        with self.assertRaises(Problem):compile_plan(v,r)

    def test_bad_source(self):
        for obj in (fake("DIRECT",1),fake("A",2,**{"dialer-proxy":"Direct"}),dict(self.a,server="127.0.0.1")):
            with self.assertRaises(Problem):safe_node(obj)
        self.write(self.p.profiles/"p.yaml",{"proxies":[dict(self.a,**{"skip-cert-verify":True})]})
        v=scan(self.p);r=defaults(v);r.ai_source="Rabc";r.ai_node=self.a["name"]
        with self.assertRaises(Problem):compile_plan(v,r)

    def test_role_drift_and_selection(self):
        q=self.plan();self.write(self.p.index,dict(self.data,current="Rdef"))
        with self.assertRaises(Problem):commit(self.p,q)
        self.assertFalse((self.p.profiles/(q.uid+".yaml")).exists())

    def test_source_drift(self):
        q=self.plan();atomic(self.p.profiles/"d.yaml",b"# changed\nproxies: []\n")
        with self.assertRaises(Problem):commit(self.p,q)

    def test_cold_only(self):
        q=self.plan()
        with patch.object(native,"active_clash",return_value=True):
            with self.assertRaises(Problem):commit(self.p,q)
        event=threading.Event();event.set()
        with self.assertRaises(Problem):wait_closed(self.p,event,lambda _:None)

    def test_stamp_must_match(self):
        q=self.plan();q.data["proxy-groups"][0]["proxies"].append("DIRECT")
        with self.assertRaises(Problem):commit(self.p,q)
        with self.assertRaises(Problem):verify_plan(q)
        s=self.plan();s.checked=""
        with self.assertRaises(Problem):commit(self.p,s)

    def legacy_snapshot(self,q):
        # Reproduce a 1.0 transaction in this test's disposable root, not through
        # the 1.1 writer: it must never activate a new card on an existing setup.
        from dataclasses import asdict
        v=scan(self.p)
        items,files=native.additions(v,q)
        before,after,_=native._prepare(self.p,q.changes)
        after["index"]=pointer(before["index"],q.uid,items)
        rec=dict(uid=q.uid,name=q.name,previous=q.previous,previous_name=v.current_name,
                 changes=q.changes,recipe=asdict(q.recipe),at="2026-01-01 00:00:00")
        native._apply(self.p,files,q.changes,before,after,q.originals,rec)
        return rec

    def test_commit_rollback(self):
        q=self.plan()
        before=read_bytes(self.p.index)
        rec=self.legacy_snapshot(q)
        self.assertEqual(len(read_doc(self.p.index)["items"]),8)
        self.assertEqual(read_doc(self.p.index)["items"][:2],self.data["items"])
        self.assertEqual(read_doc(self.p.index)["current"],q.uid)
        self.assertTrue(unchanged(self.p,q.originals))
        self.assertTrue(read_doc(self.p.config)["tun"]["strict-route"])
        self.assertFalse(journal(self.p).exists())
        self.assertNotIn(b"DO-NOT-EXPOSE",backup_path(self.p,q.uid).read_bytes())
        self.assertEqual(native.before_data(revision(self.p,q.uid)["backups"]["index"]),before)
        self.assertEqual(restore(self.p,q.uid),[])
        self.assertEqual(read_doc(self.p.config),self.cfg)
        self.assertEqual(read_doc(self.p.index)["current"],"Rabc")
        self.assertTrue((self.p.profiles/(q.uid+".yaml")).is_file())
        self.assertEqual(scan(self.p).current_name,"Premium")

    def test_failure_restores_bytes(self):
        q=self.plan();prior={f:read_bytes(f)for f in self.p.home.rglob("*.yaml")}
        def fail(f,buf):
            if f==self.p.index:raise OSError("fixture interruption")
            atomic(f,buf)
        with patch.object(native,"atomic",side_effect=fail):
            with self.assertRaises(OSError):commit(self.p,q)
        self.assertEqual(prior,{f:read_bytes(f)for f in self.p.home.rglob("*.yaml")})
        self.assertFalse(journal(self.p).exists())
        self.assertFalse(backup_path(self.p,q.uid).exists())

    def test_interrupted_recovery(self):
        q=self.plan();prior=read_bytes(self.p.index)
        after=pointer(prior,"Rdef")
        op={"home":str(self.p.home),"files":{"index":native.file_record(prior,after)},"new":{}}
        persist(journal(self.p),op)
        atomic(self.p.index,after)
        native.recover_transaction(self.p)
        self.assertEqual(read_bytes(self.p.index),prior)
        persist(journal(self.p),op)
        atomic(self.p.index,after+b"# someone edited\n")
        with self.assertRaises(Problem):native.recover_transaction(self.p)
        self.assertIn(b"someone edited",read_bytes(self.p.index))

    def test_restoration_respects_new_values(self):
        q=self.plan();self.legacy_snapshot(q)
        obj=read_doc(self.p.config);obj["tun"]["dns-hijack"]=["127.0.0.1:53"];obj["other"]="new"
        self.write(self.p.config,obj)
        self.assertEqual(restore(self.p,q.uid),["tun.dns-hijack"])
        self.assertEqual(read_doc(self.p.config)["other"],"new")
        self.assertEqual(read_doc(self.p.config)["tun"]["dns-hijack"],["127.0.0.1:53"])

    def test_global_extend_conflict(self):
        from validation import verify_extensions
        self.data["items"].append(dict(uid="Script",type="script",file="Script.js"))
        self.write(self.p.index,self.data)
        atomic(self.p.profiles/"Script.js",b"function main(c){return {};}")
        with self.assertRaises(Problem):verify_extensions(scan(self.p))

    def test_import_lifecycle(self):
        val=b"trojan://temporary-fixture@proxy.example.net:443#route-one"
        s=import_nodes(self.p,"Local",val)
        self.assertNotIn(b"temporary-fixture",self.p.profile_source.read_bytes())
        self.assertEqual(scan(self.p).find(s.uid).nodes[0]["name"],"route-one")
        self.assertEqual(one_uri("vless://e7e764a1-c56a-4892-b75e-705070083ea1@trial.invalid:443?security=tls#Example")["type"],"vless")
        remove_import(self.p,s.uid);self.assertFalse(scan(self.p).find(s.uid))
        with self.assertRaises(Problem):remove_import(self.p,"Rabc")

    def test_rule_feed(self):
        data=b"example.ai\nfull:dash.example.ai\ndomain:bot.example.com @tag\ninclude:other\n  - '+.beta.example.ai'\nDOMAIN,x.example.ai\n*.google.com\n"
        items,n=parse_feed(data)
        self.assertEqual(n,2)
        self.assertIn("=dash.example.ai",items);self.assertIn("beta.example.ai",items)
        self.assertNotIn("google.com",items)
        with self.assertRaises(Problem):parse_feed(b"{}")

    def test_observer(self):
        m=Meter()
        def run(t,conns,pid=1):return m.feed(pid,{"connections":conns},{"chatgpt.com"},at=t)
        a=run(0,[conn(1,100,20)]);self.assertEqual(a["up"],0)
        b=run(2,[conn(1,140,34),conn(2,3,7),conn(3,800,5,"DIRECT"),conn(4,10,20,DAY,"shop.example")])
        self.assertEqual((b["up"],b["down"],b["count"],b["leak"],b["peak"]),(43,21,2,1,64))
        self.assertEqual(b["up_rate"],21.5)
        d=run(3,[conn(1,5000,400)],pid=3);self.assertEqual(d["up"],43)
        self.assertEqual(run(605,[conn(1,6000,400)],pid=3)["peak"],0)

    def test_multi_sources(self):
        extra=import_nodes(self.p,"second",dump_yaml({"proxies":[fake("美国 01",7)]}))
        v=scan(self.p);r=defaults(v);r.daily.append(extra.uid);r.spare_source="Rabc";r.spare_node="AI 备用"
        q=compile_plan(v,r);verify_plan(q)
        self.assertEqual(q.counts[US],2)
        self.assertEqual(q.data["proxy-groups"][0]["type"],"fallback")
        self.assertEqual(len(q.data["proxy-providers"]),2)

    def test_compose_again(self):
        q=self.plan();rec=self.legacy_snapshot(q);self.write(self.p.runtime,q.data)
        v=scan(self.p);r=defaults(v,rec["recipe"]);q2=compile_plan(v,r)
        self.assertEqual(q.data["rules"],q2.data["rules"])
        self.assertFalse(q2.changes)


if __name__=="__main__":unittest.main(verbosity=2)

