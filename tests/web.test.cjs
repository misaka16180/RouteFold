// node --test tests/web.test.cjs (Node >= 20). No network, profile or token required.
const assert=require('node:assert/strict'),test=require('node:test');
global.jsyaml=require('../docs/vendor/js-yaml.min.js');
require('../docs/catalog.js');
require('../docs/compiler.js');
const R=global.RouteFold,S=global.RouteFoldCatalog;
const sample=(name,i)=>({name,type:'socks5',server:'192.0.2.'+i,port:1080});
const primary=sample('Main',1),spare=sample('Backup',2);
const daily=['US West','日本 01','Singapore 1','其他'].map((s,i)=>sample(s,i+3));
const opts={services:Object.keys(S.services),raw:'=login.example.net\ncustom.example.net',dns:"balanced",
            primary,spare,daily,region:S.preferred};
const yaml=global.jsyaml;
const str64=s=>Buffer.from(s).toString('base64url');

test('large generated snapshot can reopen even when larger than a source',()=>{
  const pool=Array.from({length:150},(_,i)=>({...sample("US "+i,i+4),password:"p".repeat(23000)}));
  const raw=R.exportYaml({...opts,daily:pool});
  assert.ok(Buffer.byteLength(raw)>3*1024*1024);
  assert.equal(R.parse(raw).restored.daily.length,pool.length);
  assert.throws(()=>R.parse("a".repeat(3*1024*1024+1)),R.InputError);
  assert.throws(()=>R.parse(raw.replace("x-routefold","irrelevant")),R.InputError);
});
test('unknown regions and nested non-portable options stop before export',()=>{
  for(const region of ["constructor","toString","invalid"])assert.throws(()=>R.build({...opts,region}),R.InputError);
  for(const key of ["dialer_proxy","client_cert","interface_name","skip_cert_verify"]){
    const p={...primary,extra:{[key]:true}};
    assert.throws(()=>R.build({...opts,primary:p}),R.InputError);
  }
});

test('exact names, boundary-safe suffixes and custom websites',()=>{
  const labels=R.collect(opts.services,opts.raw).labels;
  for(const h of ["api.openai.com","chatgpt.com","auth.openai.com","gemini.google.com","antigravity-pa.googleapis.com",
    "aicode.googleapis.com","claude.ai","muse.ai","login.example.net","https://child.custom.example.net/sub?x"])assert.ok(R.match(h,labels),h);
  for(const h of ["notchatgpt.com","api.login.example.net","chatgpt.com.fake.org","github.com",
    "api.deepseek.com","www.example.cn","google.com"])assert.equal(R.match(h,labels),"",h);
  for(const host of ["127.0.0.1","localhost","*.google.com","com.cn","x.cn","api.deepseek.com","https://user:test@ex.net","*.github.com"])
    assert.throws(()=>R.targets(host),R.InputError);
  assert.throws(()=>R.collect([],''),R.InputError);
});
test('profile import and no passthrough of rules, listeners or provider URLs',()=>{
  const input={proxies:[primary,spare,spare,{...primary,name:"剩余流量 100G"}],
      rules:["MATCH,DIRECT"],listeners:[{type:'http',listen:'0.0.0.0'}],dns:{fallback:['local']},
      "proxy-providers":{p:{url:"https://example.invalid/private"}}};
  const src=R.parse(yaml.dump(input,{noRefs:true}));
  assert.equal(src.nodes.length,2);assert.equal(src.skipped,2);
  const out=R.exportYaml({...opts,primary:src.nodes[0]});
  const data=yaml.load(out);
  assert.equal(data.listeners,undefined);
  assert.equal(data['allow-lan'],false);
  assert.ok(!out.includes('https://example.invalid/'));
  assert.ok(!data.dns.fallback.length);
});
test('reject credentials in urls, insecure or chained nodes, script tags and alias cycles',()=>{
  for(const raw of ["https://sub.example/DO_NOT_PRINT","proxies: &r [*r]","proxies: [!!js/function wow]",
     'proxies: [{name: x, __proto__: {inject: 1}}]',"proxy-providers: {}","  ","trojan://example@example.test:7890?allowInsecure=1",
     "socks5://[::1]:7890#x","socks5://127.1:1080#x","socks5://169.254.0.2:1080#x",
     ...[{'skip-cert-verify':true},{'dialer-proxy':'DIRECT'},{plugin:'test'},{'extra':{script:'x'}},
        {'private-key-path':'/local'}, {type:'direct'},{port:65536},{server:'localhost'}].map(x=>yaml.dump({proxies:[{...primary,...x}]}))])
    assert.throws(()=>R.parse(raw),e=>e instanceof R.InputError&&!e.message.includes("DO_NOT_PRINT"));
  assert.equal({}.inject,undefined);
});
test('common share protocols and Base64 decoding',()=>{
  const uuid="00000000-0000-4000-9000-000000000123";
  const lines=["vless://"+uuid+"@proxy.example.net:443?security=tls&type=ws&host=test.example.org&path=%2Fws#web",
    "trojan://example%2Fp@node.example.net:443?sni=domain.invalid#sample",
    "ss://"+str64("aes-256-gcm:example")+"@ss.example.net:443#SS",
    "hy2://fake@hyp.example.net:443?sni=hello.invalid#HY",
    "vmess://"+str64(JSON.stringify({ps:"VM",add:"vm.invalid",port:"443",id:uuid,tls:"tls",net:"ws"})),
    "socks5://test:pa%3Ass@192.0.2.85:1080#sock", "anytls://demo@a.example.net:443#AT"];
  const parsed=R.parse(str64(lines.join('\n')));
  assert.equal(parsed.skipped,0);
  assert.deepEqual(parsed.nodes.map(n=>n.type),['vless','trojan','ss','hysteria2','vmess','socks5','anytls']);
  assert.equal(parsed.nodes[0]['ws-opts'].path,'/ws');
  assert.equal(parsed.nodes[5].password,'pa:ss');
  assert.equal(parsed.nodes[1].password,'example/p');
});
test('AI credentials are isolated from the daily pool, including same server and port',()=>{
  const mixed=R.build({...opts,daily:[...daily,{...primary,name:"other"}]});
  assert.deepEqual(mixed['proxy-providers']['rf-daily-1'].payload,daily);
  assert.throws(()=>R.build({...opts,spare:primary}));
  assert.throws(()=>R.build({...opts,daily:[primary]}));
  assert.throws(()=>R.exportYaml({...opts,demo:true}));
  assert.throws(()=>R.build({...opts,region:"missing"}));
  assert.deepEqual(R.tally(daily),{"美国自动":1,"全区自动":4,"日本自动":1,"新加坡自动":1});
});
for(const mode of Object.keys(S.dns))for(const multiple of [true,false])for(const pool of [true,false]){
  test([mode,multiple?'fallback':'single',pool?'dual':'AI-only'].join(' '),()=>{
    const input={...opts,dns:mode,spare:multiple?spare:null,daily:pool?daily:[]};
    const doc=R.build(input),main=doc['proxy-groups'][0];
    assert.equal(main.type,multiple?'fallback':'select');
    assert.equal(main['empty-fallback'],"REJECT");
    assert.equal(main.proxies.length,multiple?2:1);
    assert.ok(!main.proxies.includes("DIRECT")&&!main.use);
    assert.equal(doc.rules.at(-1),pool?"MATCH,日常分流":"MATCH,DIRECT");
    assert.equal(doc.dns.nameserver[0].endsWith('#'+(pool?S.day:S.ai)),true);
    const dns=doc.dns['nameserver-policy'];
    assert.equal(!!dns["geosite:cn"],mode==="balanced");
    assert.equal(!!dns["+.cn"],mode==="compat");
    const labels=R.collect(input.services,input.raw).labels;
    labels.forEach((k,i)=>{
      const head=k.startsWith('=')?"DOMAIN,"+k.slice(1):"DOMAIN-SUFFIX,"+k;
      assert.equal(doc.rules[2*i],head+","+S.ai);
      assert.equal(doc.rules[2*i+1],head+",REJECT");
      assert.deepEqual(dns[k.startsWith('=')?k.slice(1):'+.'+k],S.aiDoH);
    });
    const out=R.exportYaml(input);
    assert.deepEqual(R.build(R.parse(out).restored),doc);
    assert.throws(()=>R.parse(out.replace('DOMAIN-SUFFIX,openai.com,AI 专线','DOMAIN-SUFFIX,openai.com,DIRECT')));
  });
}
