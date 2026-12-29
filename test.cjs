const fs=require('fs'),p=require('path'),cp=require('child_process'),D=require('node:sqlite').DatabaseSync,assert=require('assert/strict')
const {createHash}=require('node:crypto')
const http=require('node:http'),https=require('node:https'),net=require('node:net')
const {promisify}=require('node:util')
const root=fs.mkdtempSync(p.resolve('trial ')),g=p.join(root,'guiConfigs'),b=p.join(root,'binConfigs'),target=p.join(root,'local app'),lab=p.resolve('build/Lab.exe'),real=p.join(target,'Proxina.exe')
for(const d of [g,b,target])fs.mkdirSync(d)
fs.writeFileSync(p.join(g,'guiNConfig.json'),'{}')
const dbPath=p.join(g,'guiNDB.db')
let db=new D(dbPath,{timeout:3000})
db.exec('CREATE TABLE RoutingItem(Id text, Remarks text, RuleSet text,IsActive integer);CREATE TABLE ProfileItem(Address text,CoreType integer,ConfigType integer,Subid text)')
db.exec('CREATE TABLE SubItem(Id text, Remarks text)')
db.prepare('INSERT INTO SubItem VALUES(?,?)').run('synthetic-sub-a','Fixture subscription')
const insert=db.prepare('INSERT INTO RoutingItem values(?,?,?,?)')
const originalRules=[{Domain:['domain:example.org'],OutboundTag:'direct',Enabled:true},{Domain:['full:ads.example.net'],OutboundTag:'block',Enabled:true},{Domain:['domain:remote.example.net'],OutboundTag:'proxy',Enabled:true},{Domain:['domain:disabled.example.net'],OutboundTag:'direct',Enabled:false},{Ip:['10.0.0.0/8'],OutboundTag:'direct',Enabled:true}]
insert.run('alpha','Personal',JSON.stringify(originalRules),1)
insert.run('otherId','Another',JSON.stringify([{Domain:['domain:new.example.com'],OutboundTag:'direct',Enabled:true}]),0)
const files=[]
function add(k,raw,subid='random-sub'){
let name=require('crypto').randomUUID()+(k===13?'.yaml':'.json'),f=p.join(g,name)
fs.writeFileSync(f,raw);files.push({f,k,raw});db.prepare('insert into ProfileItem values(?,?,2,?)').run(name,k,subid)
return f}
const x=JSON.stringify({outbounds:[{protocol:'vless',tag:'proxy',settings:{vnext:[{address:'127.0.0.1',port:12345,users:[{id:require('crypto').randomUUID(),encryption:'none'}]}]}},{protocol:'trojan',tag:'backup',settings:{servers:[{address:'127.0.0.1',port:12345,password:'synthetic-example'}]}}],routing:{rules:[{network:'tcp,udp',outboundTag:'proxy'}]}})
const main=add(2,x,'synthetic-sub-a');fs.writeFileSync(p.join(b,'config.json'),x)
const originalMain=fs.readFileSync(main)
add(2,x,'synthetic-sub-b')
add(2,x,'')
add(24,JSON.stringify({outbounds:[{type:'direct',tag:'base'}]}))
add(13,'mode: rule\nmixed-port: 39110\nrules:\n  - MATCH,REJECT\n')
const run=(exe,args)=>{let o=cp.spawnSync(exe,args,{cwd:root,windowsHide:true,encoding:'utf8',timeout:12000});if(o.status!==0)console.log(o.status,o.stderr,o.stdout);return o.status}
const previewLog=p.join(target,'preview.log')
fs.copyFileSync(p.resolve('build/Proxina-Setup.exe'),real)
const reloadCases=[
  ['100-200','100-200',1,false,'Pending'],
  ['100-200','100-200',1,true,'Pending'],
  ['100-200','100-200',0,true,'Unknown'],
  ['100-200','100-201',1,false,'Changed'],
  ['100-200','100-201',-1,false,'Changed'],
  ['','100-200',1,false,'Started'],
  ['','100-200',0,true,'Started'],
  ['100-200','',1,false,'Pending'],
  ['100-200','',-1,false,'Unknown'],
  ['','',1,true,'Pending'],
  ['','',-1,true,'Unknown']
]
for(const [before,after,deadlineOffset,served,verdict] of reloadCases){
  const result=cp.spawnSync(lab,['--test-reload-evidence',before,after,String(deadlineOffset),String(served)],
    {cwd:root,windowsHide:true,encoding:'utf8',timeout:12000})
  assert.ifError(result.error)
  assert.equal(result.status,0,result.stderr)
  assert.equal(result.stdout.trimEnd(),`Served=${served?'True':'False'} core=${before} -> ${after} verdict=${verdict}`)
}
const releaseReload=cp.spawnSync(real,['--test-reload-evidence','100','101','1','false'],{cwd:root,windowsHide:true,timeout:12000})
assert.ifError(releaseReload.error)
assert.equal(releaseReload.status,2)
console.log('PASS LAB reload evidence transitions, timeout and served-only cases')
const snapshot=()=>fs.readdirSync(root,{recursive:true,withFileTypes:true}).map(entry=>{
  const path=p.join(entry.parentPath,entry.name)
  const hash=entry.isFile()&&path!==previewLog?createHash('sha256').update(fs.readFileSync(path)).digest('hex'):null
  return [p.relative(root,path),hash]
}).filter(([path])=>path!==p.relative(root,previewLog)).sort()
const protectedExe=p.join(root,'Managed Browser','browser.exe')
const helperExe=p.join(root,'Managed Browser','network-helper.exe')
const controlExe=p.join(root,'Other Browser','browser.exe')
const v4='AleAuthConnectV4',v6='AleAuthConnectV6'
const tcp=6,udp=17,proxyPort=39109
const filterPlanArgs=(address,port,connections)=>[
  '--test-filter-plan',address,String(port),protectedExe,helperExe,
  ...connections.map(connection=>connection.join(','))
]
const runFilterCommand=(exe,args)=>{
  const result=cp.spawnSync(exe,args,{cwd:root,windowsHide:true,encoding:'utf8',timeout:12000})
  assert.ifError(result.error)
  return result
}
const beforeFilterPlan=snapshot()
for(const [layer,proxy,otherLayer,otherProxy] of [
  [v4,'127.0.0.1',v6,'::1'],
  [v6,'::1',v4,'127.0.0.1']
]){
  const connections=[
    [layer,tcp,proxy,proxyPort,'Permit'],
    [layer,udp,proxy,53,'Deny'],                         // DNS
    [layer,tcp,proxy,53,'Deny'],                         // TCP DNS
    [v4,udp,'192.0.2.10',443,'Deny'],                    // QUIC
    [v6,udp,'2001:db8::10',443,'Deny'],                  // IPv6 QUIC
    [layer,udp,proxy,proxyPort,'Deny'],
    [v4,tcp,'192.168.10.8',proxyPort,'Deny'],             // LAN
    [v6,tcp,'fd00::8',proxyPort,'Deny'],                  // IPv6 LAN
    [layer,tcp,proxy,proxyPort+1,'Deny'],
    [v4,tcp,'127.0.0.2',proxyPort,'Deny'],
    [v6,tcp,'2001:4860::1234',443,'Deny'],                // Public IPv6
    [v4,tcp,'192.0.2.10',proxyPort,'Deny'],
    [v6,tcp,'::ffff:127.0.0.1',proxyPort,'Deny'],
    [otherLayer,tcp,otherProxy,proxyPort,'Deny'],
    [otherLayer,tcp,proxy,proxyPort,'Deny']
  ]
  const cases=[protectedExe,helperExe.toUpperCase()].flatMap(executable=>
    connections.map(([layer,protocol,address,port,decision])=>[layer,protocol,address,port,executable,decision]))
  cases.push([v4,udp,'192.0.2.10',53,controlExe,'OutsideScope'],
    [v6,tcp,'2001:db8::10',443,controlExe,'OutsideScope'],
    [layer,tcp,proxy,proxyPort,controlExe,'OutsideScope'])
  const args=filterPlanArgs(proxy,proxyPort,cases.map(row=>row.slice(0,-1)))
  const result=runFilterCommand(lab,args)
  assert.equal(result.status,0,result.stderr)
  assert.deepEqual(result.stdout.trimEnd().split(/\r?\n/),cases.map(row=>row.at(-1)))
  assert.equal(runFilterCommand(real,args).status,2)
}
for(const [address,port] of [['0.0.0.0',proxyPort],['192.168.10.8',proxyPort],['::',proxyPort],
  ['::ffff:127.0.0.1',proxyPort],['127.0.0.1',0],['::1',65536]]){
  const result=runFilterCommand(lab,filterPlanArgs(address,port,[[v4,tcp,'127.0.0.1',proxyPort,protectedExe]]))
  assert.equal(result.status,2)
  assert.equal(result.stdout,'')
}
assert.deepEqual(snapshot(),beforeFilterPlan)
console.log('PASS LAB IPv4/IPv6 filter decisions, helper scope, invalid endpoints, release exclusion and unchanged fixtures')
const beforeFilterTransaction=snapshot()
const filterTransactionArgs=['--test-filter-transaction']
const filterTransaction=runFilterCommand(lab,filterTransactionArgs)
assert.equal(filterTransaction.status,0,filterTransaction.stderr)
assert.deepEqual(filterTransaction.stdout.trimEnd().split(/\r?\n/),[
  'Original True','Aborted True','Retried True','Duplicate True','Rebuilt True','Removed True','RepeatedRemoval True'
])
assert.equal(runFilterCommand(real,filterTransactionArgs).status,2)
assert.deepEqual(snapshot(),beforeFilterTransaction)
console.log('PASS LAB atomic filter replacement, second-add rollback, retry, duplicate apply and scoped removal')
const guardSample=({now=2,id=1,checkedAt=2,expiresAt=10,filter=true,proxy=true,exit=true}={})=>
  ['Evidence',now,id,checkedAt,expiresAt,filter,proxy,exit].join(',')
const begin='Revalidate,1'
const full=guardSample()
const guardCases=[
  ['initial state',[],[]],
  ['Locked ignores evidence and ticks',[full,'Tick,3'],['Locked','Locked']],
  ['Locked faults on error',['Error,1'],['Fault']],
  ['Checking accepts complete evidence',[begin,'Tick,1',full],['Checking','Checking','Ready']],
  ['Checking faults on error',[begin,'Error,2'],['Checking','Fault']],
  ['Checking restarts with a new validation',[begin,'Revalidate,2',guardSample({id:2})],
    ['Checking','Checking','Ready']],
  ['Ready stays open before expiry and closes at expiry',[begin,full,'Tick,9','Tick,10'],
    ['Checking','Ready','Ready','Fault']],
  ['Ready accepts newer evidence',[begin,full,guardSample({now:4,checkedAt:4,expiresAt:12}),'Tick,10'],
    ['Checking','Ready','Ready','Ready']],
  ['Ready cannot renew after a freshness gap',[begin,full,guardSample({now:10,checkedAt:10,expiresAt:20})],
    ['Checking','Ready','Fault']],
  ['Ready faults on error',[begin,full,'Error,3'],['Checking','Ready','Fault']],
  ['Ready closes during revalidation',[begin,full,'Revalidate,3'],['Checking','Ready','Checking']],
  ['Fault requires explicit revalidation',
    [begin,full,'Error,3',guardSample({now:4,checkedAt:4}),'Tick,5','Error,5','Revalidate,6',
      guardSample({now:7,id:2,checkedAt:7})],
    ['Checking','Ready','Fault','Fault','Fault','Fault','Checking','Ready']],
  ['Evidence from a prior attempt is rejected after restart',[begin,'Revalidate,2',full],
    ['Checking','Checking','Fault']],
  ['Evidence checked before validation is rejected',[begin,guardSample({checkedAt:0})],['Checking','Fault']],
  ['Future evidence is rejected',[begin,guardSample({checkedAt:3})],['Checking','Fault']],
  ['Expired evidence is rejected',[begin,guardSample({expiresAt:2})],['Checking','Fault']],
  ['A repeated sample cannot extend readiness',[begin,full,guardSample({now:3,expiresAt:20})],
    ['Checking','Ready','Fault']],
  ['Clock rollback closes readiness',[begin,full,'Tick,1'],['Checking','Ready','Fault']]
]
for(const filter of [false,true])for(const proxy of [false,true])for(const exit of [false,true]){
  if(filter&&proxy&&exit)continue
  const reason=`filter=${filter} proxy=${proxy} exit=${exit}`
  guardCases.push(
    [`Checking rejects ${reason}`,[begin,guardSample({filter,proxy,exit})],['Checking','Fault']],
    [`Ready revokes on ${reason}`,[begin,full,guardSample({now:3,checkedAt:3,filter,proxy,exit})],
      ['Checking','Ready','Fault']])
}
const beforeGuard=snapshot()
const runGuard=(exe,args)=>cp.spawnSync(exe,['--test-guard-state',...args],
  {cwd:root,windowsHide:true,encoding:'utf8',timeout:12000})
for(const [description,steps,phases] of guardCases){
  const result=runGuard(lab,steps)
  assert.ifError(result.error)
  assert.equal(result.status,0,description+' '+result.stderr)
  assert.deepEqual(result.stdout.trimEnd().split(/\r?\n/),
    ['Locked',...phases.map(phase=>`${phase} ${phase==='Ready'?'True':'False'}`)],description)
}
const invalidGuard=runGuard(lab,[begin,'Evidence,2'])
assert.ifError(invalidGuard.error)
assert.equal(invalidGuard.status,2)
const releaseGuard=runGuard(real,[begin,full])
assert.ifError(releaseGuard.error)
assert.equal(releaseGuard.status,2)
assert.equal(releaseGuard.stdout,'')
assert.deepEqual(snapshot(),beforeGuard)
console.log(`PASS LAB protection state (${guardCases.length} sequences), release command exclusion and unchanged fixtures`)
const exitArgs=({previous='-',current='192.0.2.1',country='US',age=1,maxAge=10,
  allow='US',deny='IR',conflict=false}={})=>
  ['--test-exit-policy',previous,current,country,age,maxAge,allow,deny,conflict].map(String)
const exitCases=[
  ['first approved sample',{},'Approved'],
  ['sample at time of collection',{age:0},'Approved'],
  ['sample just before expiry',{age:9},'Approved'],
  ['same IPv4 with mapped IPv6 evidence',{previous:'192.0.2.1',current:'::ffff:192.0.2.1'},'Approved'],
  ['mapped previous address and plain IPv4 evidence',{previous:'::ffff:c000:201'},'Approved'],
  ['compressed and expanded IPv6',{previous:'2001:DB8:0:0:0:0:0:10',current:'2001:db8::10'},'Approved'],
  ['country codes normalize consistently',{country:' us ',allow:'DE, Us ',deny:'ir'},'Approved'],
  ['deny wins when IR is on both lists',{country:'ir',allow:'US,IR',deny:' IR '},'Denied'],
  ['deny wins after an address change',{previous:'198.51.100.1',country:'IR',allow:'IR'},'Denied'],
  ['country absent from allowlist',{country:'DE'},'Denied'],
  ['omitted allowlist',{allow:'-'},'Denied'],
  ['blank country',{country:' '},'Invalid'],
  ['conflicting country lookup',{conflict:true},'Invalid'],
  ['compound country evidence',{country:'US,DE'},'Invalid'],
  ['non-ASCII country label',{country:'Uſ'},'Invalid'],
  ['missing IP',{current:''},'Invalid'],
  ['blank previous IP is invalid',{previous:''},'Invalid'],
  ['invalid previous IP',{previous:'192.0.2.256'},'Invalid'],
  ['malformed IPv6',{current:'2001:db8:::10'},'Invalid'],
  ['scoped IPv6',{current:'2001:db8::10%12'},'Invalid'],
  ['IP with a port',{current:'[2001:db8::10]:443'},'Invalid'],
  ['abbreviated IPv4',{current:'192.0.513'},'Invalid'],
  ['noncanonical IPv4',{current:'192.0.2.001'},'Invalid'],
  ['mapped IPv6 with noncanonical IPv4 tail',{current:'::ffff:192.0.2.001'},'Invalid'],
  ['malformed denylist',{deny:'US?,IR'},'Invalid'],
  ['malformed allowlist',{allow:'US,'},'Invalid'],
  ['future timestamp',{age:-1},'Invalid'],
  ['zero maximum age',{maxAge:0},'Invalid'],
  ['negative maximum age',{maxAge:-1},'Invalid'],
  ['at expiry',{age:10},'Stale'],
  ['past expiry',{age:11},'Stale'],
  ['changed IPv4',{previous:'198.51.100.1'},'RevalidationRequired'],
  ['changed IPv6',{previous:'2001:db8::11',current:'2001:db8::10'},'RevalidationRequired'],
  ['changed address family',{previous:'2001:db8::10'},'RevalidationRequired'],
  ['expired sample after an address change',{previous:'198.51.100.1',age:10},'Stale']
]
const beforeExitPolicy=snapshot()
const runExit=(exe,args)=>cp.spawnSync(exe,args,{cwd:root,windowsHide:true,encoding:'utf8',timeout:12000})
for(const [description,input,verdict] of exitCases){
  const result=runExit(lab,exitArgs(input))
  assert.ifError(result.error)
  assert.equal(result.status,0,description+' '+result.stderr)
  assert.equal(result.stdout.trimEnd(),verdict,description)
}
const invalidExit=runExit(lab,exitArgs().slice(0,-1))
assert.ifError(invalidExit.error)
assert.equal(invalidExit.status,2)
const releaseExit=runExit(real,exitArgs())
assert.ifError(releaseExit.error)
assert.equal(releaseExit.status,2)
assert.equal(releaseExit.stdout,'')
assert.deepEqual(snapshot(),beforeExitPolicy)
console.log(`PASS LAB exit policy (${exitCases.length} cases), release command exclusion and unchanged fixtures`)

async function checkExitProbe(){
  const certificateScript=`
    $ErrorActionPreference = 'Stop'
    $key = [System.Security.Cryptography.RSA]::Create(2048)
    try {
      $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
        'CN=Proxina LAB', $key, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
        [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
      $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
      $san.AddIpAddress([System.Net.IPAddress]::Loopback)
      $request.CertificateExtensions.Add($san.Build())
      $cert = $request.CreateSelfSigned([DateTimeOffset]::UtcNow.AddMinutes(-5), [DateTimeOffset]::UtcNow.AddHours(1))
      try {
        @{
          certificate = [Convert]::ToBase64String($cert.RawData)
          pfx = [Convert]::ToBase64String($cert.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Pfx, 'fixture'))
        } | ConvertTo-Json -Compress
      } finally { $cert.Dispose() }
    } finally { $key.Dispose() }
  `
  const exec=promisify(cp.execFile)
  const generated=await exec('powershell.exe',['-NoProfile','-NonInteractive','-EncodedCommand',
    Buffer.from(certificateScript,'utf16le').toString('base64')],{cwd:root,windowsHide:true,timeout:15000})
  const {certificate,pfx}=JSON.parse(generated.stdout)
  const pinFile=p.join(root,'exit-fixture.cer'),wrongPin=p.join(root,'different-fixture.cer')
  const probeLab=p.join(root,'ProbeLab.exe')
  fs.copyFileSync(lab,probeLab)
  const pin=Buffer.from(certificate,'base64')
  fs.writeFileSync(pinFile,pin)
  pin[pin.length-1]^=1
  fs.writeFileSync(wrongPin,pin)

  const valid='{"ip":"192.0.2.1","country":"US"}'
  const requests=[],connects=[],sockets=new Set()
  let destinationConnections=0,mode='tunnel',sentSlowBody=false,endpointPort
  const track=socket=>{
    sockets.add(socket)
    socket.once('close',()=>sockets.delete(socket))
    socket.on('error',()=>{})
    return socket
  }
  const destination=https.createServer({pfx:Buffer.from(pfx,'base64'),passphrase:'fixture'},(req,res)=>{
    requests.push({url:req.url,authorization:req.headers.authorization})
    res.setHeader('content-type','application/json')
    switch(req.url){
      case '/bad-json': return res.end('{"ip":"192.0.2.1","country":')
      case '/conflict': return res.end('{"ip":"192.0.2.1","country":"US","country":"IR"}')
      case '/conflict-ip': return res.end('{"ip":"192.0.2.1","ip":"198.51.100.1","country":"US"}')
      case '/missing': return res.end('{"ip":"192.0.2.1"}')
      case '/invalid-ip': return res.end('{"ip":"192.0.2.256","country":"US"}')
      case '/invalid-country': return res.end('{"ip":"192.0.2.1","country":"USA"}')
      case '/reordered': return res.end(' { "country" : "DE" , "ip" : "2001:db8::1" } ')
      case '/redirect':
        res.writeHead(302,{location:'/redirected'})
        return res.end()
      case '/auth':
        res.writeHead(401,{'www-authenticate':'Negotiate, Basic realm="lab"'})
        return res.end()
      case '/oversized':
        res.writeHead(200,{'content-length':2048})
        return res.end(valid.padEnd(2048))
      case '/oversized-headers':
        res.setHeader('x-fixture','x'.repeat(8192))
        return res.end(valid)
      case '/truncated':
        res.writeHead(200,{'content-length':valid.length+1})
        return res.end(valid)
      case '/chunked':
        res.write(valid)
        return res.end(' '.repeat(1024))
      case '/slow': {
        let chunks=0
        res.setHeader('content-length',valid.length+29)
        res.write(valid)
        const timer=setInterval(()=>{
          if(++chunks===30){
            clearInterval(timer)
            sentSlowBody=true
            res.end()
          }else res.write(' ')
        },100)
        res.once('close',()=>clearInterval(timer))
        return
      }
      default: return res.end(valid)
    }
  })
  destination.on('connection',socket=>{destinationConnections++;track(socket)})
  const proxy=http.createServer((req,res)=>{res.statusCode=405;res.end()})
  proxy.on('connection',track)
  proxy.on('connect',(req,client,head)=>{
    connects.push({url:req.url,authorization:req.headers['proxy-authorization']})
    if(mode==='hang')return
    if(mode==='challenge'){
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Negotiate\r\n'+
        'Proxy-Authenticate: Basic realm="lab"\r\nContent-Length: 0\r\n\r\n')
      return
    }
    if(req.url!==`127.0.0.1:${endpointPort}`&&req.url!==`localhost:${endpointPort}`){
      client.destroy()
      return
    }
    const upstream=track(net.connect(endpointPort,'127.0.0.1'))
    upstream.once('error',()=>client.destroy())
    upstream.once('close',()=>client.destroy())
    client.once('close',()=>upstream.destroy())
    upstream.once('connect',()=>{
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n')
      upstream.write(head)
      client.pipe(upstream).pipe(client)
    })
  })
  const listen=server=>new Promise((resolve,reject)=>{
    server.once('error',reject)
    server.listen(0,'127.0.0.1',()=>resolve(server.address().port))
  })
  const close=server=>new Promise(resolve=>server.close(resolve))
  try{
    endpointPort=await listen(destination)
    const proxyPort=await listen(proxy)
    const proxyUrl=`http://127.0.0.1:${proxyPort}`
    const probeArgs=(route,{host='127.0.0.1',certificate=pinFile,timeout=4000,proxyAddress=proxyUrl}={})=>
      ['--test-exit-probe',`https://${host}:${endpointPort}${route}`,proxyAddress,String(timeout),
        ...(certificate?[certificate]:[])]
    const beforeProbe=snapshot()
    async function probe(route,expected,options){
      const {stdout,stderr}=await exec(probeLab,probeArgs(route,options),{cwd:root,windowsHide:true,timeout:12000})
      assert.equal(stderr,'',route)
      assert.equal(stdout.trimEnd(),expected,route)
    }
    await probe('/positive','Sampled')
    assert.equal(connects.length,1)
    assert.equal(destinationConnections,1)
    assert.deepEqual(requests.map(r=>r.url),['/positive'])
    await probe('/reordered','Sampled')

    const beforeBadTls=requests.length,beforeBadTlsConnections=destinationConnections
    await probe('/untrusted','Unknown',{certificate:null})
    await probe('/wrong-pin','Unknown',{certificate:wrongPin})
    await probe('/wrong-name','Unknown',{host:'localhost'})
    assert.equal(requests.length,beforeBadTls)
    assert(destinationConnections>=beforeBadTlsConnections+3,'TLS rejection must exercise the destination')

    for(const route of ['/bad-json','/conflict','/conflict-ip','/missing','/invalid-ip','/invalid-country',
      '/redirect','/auth','/oversized','/oversized-headers','/truncated','/chunked']){
      const beforeRequest=requests.length
      await probe(route,'Unknown')
      assert.deepEqual(requests.slice(beforeRequest).map(r=>r.url),[route])
    }
    let startTime=performance.now()
    await probe('/slow','Unknown',{timeout:1000})
    assert(requests.some(r=>r.url==='/slow'))
    assert(!sentSlowBody&&performance.now()-startTime<3000,'response must stop within the overall deadline')
    mode='challenge'
    const beforeChallenge=connects.length,beforeChallengeDestination=destinationConnections
    await probe('/proxy-auth','Unknown')
    assert.equal(connects.length,beforeChallenge+1)
    assert.equal(destinationConnections,beforeChallengeDestination)
    assert(connects.every(r=>r.authorization===undefined))
    assert(requests.every(r=>r.authorization===undefined))

    mode='hang'
    const beforeHang=connects.length
    startTime=performance.now()
    await probe('/proxy-timeout','Unknown',{timeout:600})
    assert(connects.length>beforeHang&&performance.now()-startTime<3000,'proxy timeout must be bounded')
    const beforeInvalidProxy=connects.length
    await probe('/invalid-proxy','Unknown',{proxyAddress:`https://127.0.0.1:${proxyPort}`})
    assert.equal(connects.length,beforeInvalidProxy)

    for(const socket of sockets)socket.destroy()
    await close(proxy)
    const beforeStoppedProxy=destinationConnections
    await probe('/stopped-proxy','Unknown',{timeout:1000})
    await assert.rejects(exec(real,probeArgs('/release'),{cwd:root,windowsHide:true,timeout:12000}),error=>{
      assert.equal(error.code,2)
      assert.equal(error.stdout,'')
      return true
    })
    assert.equal(destinationConnections,beforeStoppedProxy,'destination saw a direct retry')
    assert.deepEqual(snapshot(),beforeProbe)
    console.log('PASS LAB HTTPS proxy sample, TLS, JSON, bounds, no credentials or direct retry, and address-free output')
  }finally{
    for(const socket of sockets)socket.destroy()
    await Promise.all([close(proxy),close(destination)])
  }
}
const subscriptions=()=>db.prepare('SELECT Id, Remarks FROM SubItem ORDER BY Id').all()
const originalSubscriptions=subscriptions()
function checkPreview(folder){
  const before=snapshot()
  assert.equal(run(real,['--preview',folder]),0)
  assert.equal(fs.readFileSync(previewLog,'utf8').trimEnd(),
    'EligibleRules=4 filtered=0 skippedMappings=3 customProfiles=5 wouldUpdate=5 unsupported=0 errors=0')
  assert.deepEqual(snapshot(),before)
}
checkPreview(root)
assert.deepEqual(subscriptions(),originalSubscriptions)
const beforePreview=snapshot()
const previewBytes=fs.readFileSync(previewLog)
for(const args of [['--preview',p.join(root,'missing folder')],['--preview']]){
  const result=cp.spawnSync(real,args,{cwd:root,windowsHide:true,timeout:12000})
  assert.ifError(result.error)
  assert(result.status>0)
  assert.deepEqual(fs.readFileSync(previewLog),previewBytes)
  assert.deepEqual(snapshot(),beforePreview)
}
assert.equal(db.prepare('PRAGMA journal_mode=WAL').get().journal_mode,'wal')
db.close()
assert(!fs.existsSync(dbPath+'-wal')&&!fs.existsSync(dbPath+'-shm'))
checkPreview(g)
db=new D(dbPath,{timeout:3000})
assert.deepEqual(subscriptions(),originalSubscriptions)
assert.equal(db.prepare('PRAGMA journal_mode=DELETE').get().journal_mode,'delete')
console.log('PASS read-only preview counts, identical fixture and database hashes, and invalid path rejection')
const updateRuleSet=db.prepare('UPDATE RoutingItem SET RuleSet=? WHERE Id=? AND IsActive=1')
const setActiveRules=rules=>assert.equal(updateRuleSet.run(JSON.stringify(rules),'alpha').changes,1)
assert.equal(run(lab,['--test-install',g,target]),0)
fs.copyFileSync(p.resolve('build/Proxina-Setup.exe'),real)
const once=()=>assert.equal(run(real,['--once',g]),0)
const managedXrayRules=[
  {type:'field',ruleTag:'Proxina.v2.0',outboundTag:'Proxina.v2.direct',domain:['domain:example.org']},
  {type:'field',ruleTag:'Proxina.v2.1',outboundTag:'Proxina.v2.block',domain:['full:ads.example.net']},
  {type:'field',ruleTag:'Proxina.v2.2',outboundTag:'proxy',domain:['domain:remote.example.net']},
  {type:'field',ruleTag:'Proxina.v2.3',outboundTag:'Proxina.v2.direct',ip:['10.0.0.0/8']}
]
once()
for(const {f,k} of files){
let raw=fs.readFileSync(f,'utf8')
assert(raw.includes('example.org')&&!raw.includes('disabled.example.net'))
if(k===2){
  const c=JSON.parse(raw)
  assert.equal(c.routing.rules.length,5)
  assert.deepEqual(c.routing.rules.slice(0,-1),managedXrayRules,f)
  assert(c.outbounds[0].settings.id && c.outbounds[1].settings.password)
}
const [exe,...args]=k===2?['xray/xray.exe','run','-test','-config',f]:k===24?['sing_box/sing-box.exe','check','-c',f]:['mihomo/mihomo.exe','-t','-d',root,'-f',f]
assert.equal(run(p.join(process.env.DIR,'bin',exe),args),0)
}
const before=files.map(({f})=>fs.readFileSync(f))
once()
files.forEach(({f},i)=>assert.deepEqual(fs.readFileSync(f),before[i],f))
console.log('PASS install, flat, native validation x5, identical ordered Xray rules, idempotence')
assert.equal(db.prepare('UPDATE RoutingItem SET Remarks=? WHERE Id=? AND IsActive=1').run('Renamed','alpha').changes,1)
once()
files.forEach(({f},i)=>assert.deepEqual(fs.readFileSync(f),before[i],f))
console.log('PASS active routing profile rename preserves fixture bytes')
const originalXrayRules=JSON.parse(x).routing.rules
const xrayFiles=files.filter(({k})=>k===2).map(({f})=>f)
const checkXrayRules=(paths,managed)=>{
  for(const f of paths){
    const rules=JSON.parse(fs.readFileSync(f,'utf8')).routing.rules
    assert.deepEqual(rules,[...managed,...originalXrayRules],f)
  }
}
const acceptedPorts=['1','65535','80,443','100-200','443-443','1-65535,80']
const rejectedPorts=['0','65536','80-10','0-80','80-65536','80,,443',',80','80,','80,0','80-','-80','1-2-3','2147483648','',' ','+80','80\n','80\0',80,null]
const portRule=(port,index)=>({Domain:[`domain:port-${index}.example.org`],Port:port,OutboundTag:'direct',Enabled:true})
setActiveRules([...originalRules,...[...acceptedPorts,...rejectedPorts].map(portRule)])
once()
const portXrayRules=acceptedPorts.map((port,index)=>({
  type:'field',ruleTag:`Proxina.v2.${managedXrayRules.length+index}`,outboundTag:'Proxina.v2.direct',
  domain:portRule(port,index).Domain,port
}))
checkXrayRules(xrayFiles,[...managedXrayRules,...portXrayRules])
assert.match(fs.readFileSync(p.join(target,'status.log'),'utf8').trimEnd().split('\n').at(-1),
  new RegExp(`EligibleRules=${managedXrayRules.length+acceptedPorts.length} filtered=${rejectedPorts.length} `))
files.forEach(({f,k},i)=>{if(k!==2)assert.deepEqual(fs.readFileSync(f),before[i],f)})
assert.equal(run(p.join(process.env.DIR,'bin','xray/xray.exe'),['run','-test','-config',main]),0)
console.log('PASS valid ports preserved, malformed rules filtered and counted without broadening')
setActiveRules([])
once()
for(let {f} of files)assert(!fs.readFileSync(f,'utf8').includes('example.org'))
console.log('PASS empty profile removes managed rules')
const wait=t=>new Promise(r=>setTimeout(r,t))
async function poll(description,check){
  const deadline=performance.now()+5000
  while(true){
    try{
      check()
      return
    }catch(error){
      if(error.code!=='ERR_ASSERTION')throw error
      const remaining=deadline-performance.now()
      if(remaining<=0)throw new Error(`Timed out after 5 seconds: ${description}`,{cause:error})
      await wait(Math.min(50,remaining))
    }
  }
}
fs.writeFileSync(p.join(target,'native-only.txt'),'1')
;(async()=>{
await checkExitProbe()
const child=cp.spawn(real,['--watch'],{windowsHide:true})
try{
setActiveRules(originalRules)
await poll('watcher applies the original rules',()=>checkXrayRules(xrayFiles,managedXrayRules))
const temporaryDomain=['domain:lifecycle.example.org']
setActiveRules([...originalRules,{Domain:temporaryDomain,OutboundTag:'direct',Enabled:true}])
const temporaryRule={type:'field',ruleTag:'Proxina.v2.4',outboundTag:'Proxina.v2.direct',domain:temporaryDomain}
await poll('temporary rule appears once per Xray profile',()=>checkXrayRules(xrayFiles,[...managedXrayRules,temporaryRule]))
setActiveRules(originalRules)
await poll('temporary rule disappears',()=>checkXrayRules(xrayFiles,managedXrayRules))
const replacement=main+'.tmp'
fs.writeFileSync(replacement,originalMain)
fs.renameSync(replacement,main)
await poll('watcher restores the original managed rules after replacement',()=>checkXrayRules([main],managedXrayRules))
console.log('PASS watch rule addition, removal and file replacement without duplicate rules')
db.exec('update RoutingItem set IsActive=1-IsActive')
await poll('watcher applies the switched routing profile',()=>{
  for(const {f} of files){
    const data=fs.readFileSync(f,'utf8')
    assert(data.includes('new.example.com')&&!data.includes('example.org'),f)
  }
})
const newfile=add(2,x)
fs.writeFileSync(main,originalMain)
await poll('watcher applies rules to new and renewed files',()=>{
  for(const f of [main,newfile])assert(fs.readFileSync(f,'utf8').includes('new.example.com'),f)
})
assert.equal(child.exitCode,null);console.log('PASS switch, new profile and renewal')
}finally{child.kill();await wait(400)}
fs.copyFileSync(lab,real)
const restore=cp.spawnSync(real,['--test-restore',g],{windowsHide:true});assert.equal(restore.status,files.length)
for(let {f,raw} of files)assert.equal(fs.readFileSync(f,'utf8'),raw)
console.log('PASS restore')
})()
