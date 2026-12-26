"""Product-level regressions using disposable, synthetic data. Never select a real profile."""
import errno
from dataclasses import replace
import unittest
from pathlib import Path
from unittest.mock import patch
import copy
import sys
import os
import secrets
import time
import base64
import json

from base import Problem, read_doc, atomic, dump_yaml, read_bytes, Paths, load_yaml
from routing import AI, DAY, CN_DOH, CN_POLICY, defaults, compile_plan, Recipe, parse_target
import engine
from diagnostics import live_labels, counts_for, snapshot
from sources import scan,discover, safe_node
from validation import verify_plan,preflight
from handoff import export_card
from web_catalog import specimen, data
from make_web import build_html
from rf_tasks import matches_runtime
import test_routefold as fixtures


class Release(unittest.TestCase):
    setUp=fixtures.Examples.setUp
    write=fixtures.Examples.write
    plan=fixtures.Examples.plan

    def test_input_is_safe_to_render_and_rejects_partial_uris(self):
        from sources import one_uri
        from routing import targets_text
        for value in ("https://[", "https://name:test@example.com", "https://example.org:999999",
                      "http://a.example:missing", "invalid_text"):
            with self.assertRaisesRegex(Problem,"第 2 行"):
                targets_text("my.example.net\n"+value)
        self.assertEqual(parse_target("https://EXAMPLE.org:443/help"),"example.org")
        for field in ("dialer_proxy","Dialer-Proxy","client_cert","Ca","skip_cert_verify","prototype"):
            with self.assertRaises(Problem):
                safe_node(dict(self.a,extra={field:True}))
        data=dict(id="53a58caf-b11b-4f12-8f57-67b9dd96c701",add="vm.example",port=443,tls="tls",allowInsecure=True)
        uri="vmess://"+base64.b64encode(json.dumps(data).encode()).decode()
        self.assertTrue(one_uri(uri)["skip-cert-verify"])
        with self.assertRaises(Problem):one_uri("http://files.example:1234/private/path")
        with self.assertRaises(Problem):safe_node(dict(self.a,server="::ffff:127.0.0.1"))

    def test_dns_migration_draft_only(self):
        v=scan(self.p)
        original=read_bytes(self.p.runtime)
        old={"strict":True,"ai_source":"Rabc","ai_node":"AI 优先","daily":["Rdef"]}
        r=defaults(v,old)
        self.assertEqual(r.dns_mode,"balanced")
        self.assertEqual(compile_plan(v,r).data["dns"]["nameserver-policy"][CN_POLICY],list(CN_DOH))
        self.assertEqual(original,read_bytes(self.p.runtime))
        self.assertNotIn("split_cn",old)

    def test_three_dns_modes_keep_rules_and_ai(self):
        view=scan(self.p)
        default=defaults(view)
        for strict,split,mode in [(True,True,"balanced"),(True,False,"private"),(False,False,"compat")]:
            recipe=replace(default,strict=strict,split_cn=split)
            self.assertEqual(recipe.dns_mode,mode)
            q=compile_plan(view,recipe);verify_plan(q)
            dns=q.data["dns"]
            self.assertEqual(q.data["rules"],self.plan().data["rules"])
            self.assertEqual(set(live_labels(q.data)),set(q.labels))
            self.assertEqual(bool(dns["direct-nameserver"]),not strict)
            policy=dns["nameserver-policy"]
            self.assertEqual(CN_POLICY in policy,strict and split)
            self.assertEqual("+.cn" in policy,not strict)
            for key in q.labels:
                domain=key[1:] if key.startswith("=") else "+."+key
                self.assertTrue(all(url.endswith("#"+AI) for url in policy[domain]))
            policy[CN_POLICY]=["system"]
            with self.assertRaises(Problem):verify_plan(q)

    @unittest.skipUnless(os.name=="nt","Windows only")
    def test_pipe_read_deadline(self):
        w=engine.win
        pipe=r"\\.\pipe\routefold-test-"+secrets.token_hex(14)
        server=w.CreateNamedPipe(pipe,w.PIPE_ACCESS_DUPLEX,8,1,8192,8192,500,0)
        try:
            with engine.LocalPipe(pipe,timeout=.25) as reader:
                reader.send(b"test")
                self.assertEqual(w.ReadFile(server,4)[0],b"test")
                w.WriteFile(server,b"ok")
                self.assertEqual(reader.read(2),b"ok")
                begin=time.monotonic()
                with self.assertRaises(TimeoutError):reader.read(2)
                self.assertLess(time.monotonic()-begin,2)
        finally:w.CloseHandle(server)

    def test_local_pipe_contention_and_validation(self):
        busy=OSError(errno.EINVAL,"busy")
        with patch.object(engine,"_read_once",side_effect=[busy,busy,{"stable":True}]) as raw:
            self.assertTrue(engine.get("any","/configs")["stable"])
            self.assertEqual(raw.call_count,3)
            with self.assertRaises(Problem):engine.get("any","/dns/query?name=example.org&type=A")
            with self.assertRaises(Problem):engine.get("any","/configs?force=true")
            self.assertEqual(raw.call_count,3)
        with patch.object(engine,"_read_once",side_effect=PermissionError()) as raw:
            with self.assertRaises(PermissionError):engine.get("any","/configs")
            self.assertEqual(raw.call_count,1)
        with patch.object(engine,"_read_once",side_effect=busy) as raw,patch.object(engine.time,"sleep"):
            with self.assertRaisesRegex(Problem,"繁忙"):engine.get("any","/connections")
            self.assertEqual(raw.call_count,6)

    def test_report_counts_and_redaction(self):
        rows=[fixtures.conn(1,4,8),fixtures.conn(2,5,0,"DIRECT","api.openai.com"),
              fixtures.conn(3,5,1,"REJECT"),fixtures.conn(4,2,1,"DIRECT","notopenai.com"),
              fixtures.conn(5,1,1,AI,"")]
        v=scan(self.p)
        self.assertEqual(counts_for(rows,{"openai.com","chatgpt.com"},["Sample"]),
                         {"other":1,"verified":1,"blocked":1,"unknown":1})
        state=dict(pid=1,mode="rule",current=v.current,strict=False,hijack=[],members=["Sample"])
        with patch("diagnostics.dns_state",return_value=(state,[])),patch("diagnostics.controller",return_value=(1,"x")),\
             patch("diagnostics.get",return_value={"connections":rows}):
            text=snapshot(self.p)
        for part in ["Sample","openai.com","DO-NOT-EXPOSE","Rabc","example.ai","Premium","192.0.2","sample.exe"]:
            self.assertNotIn(part,text)
        self.assertIn("系统 DNS 接管不完整",text)

    def web_import(self):
        plan=specimen(2,True)
        body=copy.deepcopy(plan.data)
        body["x-routefold"]=dict(format=1,services=plan.recipe.services,custom=[],region=plan.recipe.region,dns="balanced")
        c=dict(type="local",name="Imported",uid="Lweb",file="w.yaml")
        self.write(self.p.profiles/"w.yaml",body)
        self.write(self.p.index,{"current":"Lweb","items":[c]})
        self.write(self.p.runtime,body)
        return body

    def test_web_profile_recompilation(self):
        body=self.web_import()
        view=scan(self.p);rec=view.managed["Lweb"]
        self.assertEqual(rec["mode"],"web")
        self.assertEqual(len(view.inputs),2)
        q=compile_plan(view,Recipe.restore(rec["recipe"]))
        self.assertEqual(q.data,{k:v for k,v in body.items() if k!="x-routefold"})
        members=[n["name"] for n in q.data["proxies"]]
        active=dict(current="Lweb",ai=AI,tun=True,mode="rule",members=members,node=members[0],
                    daily=DAY,region=q.recipe.region)
        self.assertTrue(matches_runtime(view,rec,active))
        self.assertNotIn("url",str(view.cards))

    def test_web_metadata_is_not_authentication(self):
        def listeners(b):b.update(listeners=[dict(type="http",listen="0.0.0.0")])
        def rules(b):b["rules"][0]="MATCH,DIRECT"
        def dns(b):b["dns"]["nameserver"]=["system"]
        def skip(b):b["proxies"][0]["skip-cert-verify"]=True
        def provider(b):b["proxy-providers"]["rf-daily-1"]["url"]="https://example.invalid"
        def meta(b):b["x-routefold"]["custom"]=["deepseek.com"]
        for mutate in (listeners,rules,dns,skip,provider,meta):
            with self.subTest(name=mutate.__name__):
                raw=self.web_import();mutate(raw)
                self.write(self.p.profiles/"w.yaml",raw)
                v=scan(self.p)
                self.assertIn("Lweb",v.changed_cards)
                self.assertEqual(v.managed,{})
                self.assertFalse(v.inputs)

    def test_portable_export_embeds_daily_instead_of_cache(self):
        q=self.plan();target=self.root/"portable.yaml";before=read_bytes(self.p.index)
        self.assertEqual(q.data["proxy-providers"]["rf-daily-1"]["type"],"file")
        def approved(paths,plan):
            verify_plan(plan);plan.checked=plan.stamp
        with patch("validation.preflight",side_effect=approved) as p:
            rec=export_card(self.p,q,target,portable=True)
            self.assertEqual(p.call_count,1)
        cfg=read_doc(target)
        self.assertEqual(cfg["proxy-providers"]["rf-daily-1"]["payload"],self.d)
        self.assertEqual(before,read_bytes(self.p.index))
        self.assertNotIn("./profiles/",read_bytes(target).decode())
        self.assertEqual(cfg["rules"],q.data["rules"])
        self.assertTrue(rec["recipe"]["inline_daily"])

    def test_non_ai_targets(self):
        for host in ("=api.deepseek.com","deepseek.com","example.cn","p.google.com.cn"):
            with self.assertRaises(Problem):parse_target(host)

    def test_schema_and_offline_bundle(self):
        self.assertEqual(data(),(Path(__file__).parent/"docs"/"catalog.js").read_text("utf8"))
        doc=build_html()
        self.assertNotIn("<script defer src=",doc)
        self.assertIn("connect-src 'none'",doc)
        self.assertIn("Vitaly Puzrin",doc)
        self.assertNotIn('href="style.css"',doc)
        self.assertIn("sha256-",doc)

    @unittest.skipUnless(os.environ.get("ROUTEFOLD_TEST_CORE")=="1" and sys.platform=="win32",
                         "set ROUTEFOLD_TEST_CORE=1 to test first-time setup")
    def test_first_card_validation_and_recovery_in_empty_folder(self):
        from sources import import_nodes
        from native import commit, restore
        from rf_tasks import review
        p=Paths(self.root/"fresh-install",self.root/"fresh-state",discover().install)
        self.assertFalse(p.home.exists())
        self.assertNotEqual(p.home.resolve(),discover().home.resolve())
        added=import_nodes(p,"First",dump_yaml({"proxies":[self.a]}))
        self.assertEqual(len(scan(p).inputs),1)
        events=[]
        view,q,meta=review(p,defaults(scan(p)),events.append)
        self.assertFalse(view.current)
        self.assertEqual(meta["delivery"],"first")
        self.assertTrue(meta["offline"])
        self.assertGreater(meta["policy_checks"],0)
        self.assertFalse(p.index.exists())
        with self.assertRaises(Problem):commit(p,q)
        self.assertFalse(p.index.exists())
        commit(p,q,passive=False)
        self.assertEqual(read_doc(p.index)["current"],q.uid)
        self.assertEqual([x.uid for x in scan(p).inputs],[added.uid])
        self.assertEqual(read_doc(p.config)["tun"]["strict-route"],True)
        self.assertIn("tcp://any:53",read_doc(p.config)["tun"]["dns-hijack"])
        self.assertEqual(read_doc(p.profiles/(q.uid+".yaml"))["rules"],q.data["rules"])
        restore(p,q.uid)
        self.assertIsNone(read_doc(p.index)["current"])
        self.assertFalse((read_doc(p.config).get("tun") or {}).get("strict-route"))
        self.assertEqual(list(p.state.glob("rf-check-*")),[])

    @unittest.skipUnless(os.environ.get("ROUTEFOLD_TEST_CORE")=="1" and sys.platform=="win32",
                         "set ROUTEFOLD_TEST_CORE=1 to run local Mihomo lab")
    def test_real_mihomo_without_tun_or_live_connections(self):
        p=Paths(self.p.home,self.p.state,discover().install)
        for strict,split,daily in [(True,True,True),(True,False,False),(False,False,True)]:
            q=compile_plan(scan(p),replace(defaults(scan(p)),strict=strict,split_cn=split,
                daily=["Rdef"] if daily else [],inline_daily=True,spare_source="Rabc",spare_node="AI 备用"))
            r=preflight(p,q,all_keys=True)
            self.assertGreater(r["policy_checks"],len(q.labels))
            self.assertTrue(r["offline"])
            self.assertEqual(q.stamp,q.checked)


if __name__=="__main__":unittest.main()
