const fs=require('fs'),p=require('path'),cp=require('child_process'),D=require('node:sqlite').DatabaseSync,assert=require('assert/strict')
const root=fs.mkdtempSync(p.resolve('trial ')),g=p.join(root,'guiConfigs'),b=p.join(root,'binConfigs'),target=p.join(root,'local app'),lab=p.resolve('build/Lab.exe'),real=p.join(target,'Proxina.exe')
for(const d of [g,b,target])fs.mkdirSync(d)
fs.writeFileSync(p.join(g,'guiNConfig.json'),'{}')
const db=new D(p.join(g,'guiNDB.db'),{timeout:3000})
db.exec('CREATE TABLE RoutingItem(Id text, Remarks text, RuleSet text,IsActive integer);CREATE TABLE ProfileItem(Address text,CoreType integer,ConfigType integer,Subid text)')
const insert=db.prepare('INSERT INTO RoutingItem values(?,?,?,?)')
insert.run('alpha','Personal',JSON.stringify([{Domain:['domain:example.org'],OutboundTag:'direct',Enabled:true},{Domain:['full:ads.example.net'],OutboundTag:'block',Enabled:true},{Domain:['domain:remote.example.net'],OutboundTag:'proxy',Enabled:true},{Domain:['domain:disabled.example.net'],OutboundTag:'direct',Enabled:false},{Ip:['10.0.0.0/8'],OutboundTag:'direct',Enabled:true}]),1)
insert.run('otherId','Another',JSON.stringify([{Domain:['domain:new.example.com'],OutboundTag:'direct',Enabled:true}]),0)
const files=[]
function add(k,raw,subid='random-sub'){
let name=require('crypto').randomUUID()+(k===13?'.yaml':'.json'),f=p.join(g,name)
fs.writeFileSync(f,raw);files.push({f,k,raw});db.prepare('insert into ProfileItem values(?,?,2,?)').run(name,k,subid)
return f}
const x=JSON.stringify({outbounds:[{protocol:'vless',tag:'proxy',settings:{vnext:[{address:'127.0.0.1',port:12345,users:[{id:require('crypto').randomUUID(),encryption:'none'}]}]}},{protocol:'trojan',tag:'backup',settings:{servers:[{address:'127.0.0.1',port:12345,password:'synthetic-example'}]}}],routing:{rules:[{network:'tcp,udp',outboundTag:'proxy'}]}})
const main=add(2,x,'synthetic-sub-a');fs.writeFileSync(p.join(b,'config.json'),x)
add(2,x,'synthetic-sub-b')
add(2,x,'')
add(24,JSON.stringify({outbounds:[{type:'direct',tag:'base'}]}))
add(13,'mode: rule\nmixed-port: 39110\nrules:\n  - MATCH,REJECT\n')
const run=(exe,args)=>{let o=cp.spawnSync(exe,args,{cwd:root,windowsHide:true,encoding:'utf8',timeout:12000});if(o.status!==0)console.log(o.status,o.stderr,o.stdout);return o.status}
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
db.exec("UPDATE RoutingItem SET RuleSet='[]' WHERE Id='alpha'")
once()
for(let {f} of files)assert(!fs.readFileSync(f,'utf8').includes('example.org'))
console.log('PASS empty profile removes managed rules')
const wait=t=>new Promise(r=>setTimeout(r,t));const child=cp.spawn(real,['--watch'],{windowsHide:true})
;(async()=>{try{
await wait(800)
db.exec('update RoutingItem set IsActive=1-IsActive')
await wait(900)
for(let {f} of files){let data=fs.readFileSync(f,'utf8');assert(data.includes('new.example.com')&&!data.includes('example.org'))}
let newfile=add(2,x);fs.writeFileSync(main,x);await wait(900)
for(let f of [main,newfile])assert(fs.readFileSync(f,'utf8').includes('new.example.com'))
assert.equal(child.exitCode,null);console.log('PASS switch, new profile and renewal')
}finally{child.kill();await wait(400)}
fs.copyFileSync(lab,real)
const restore=cp.spawnSync(real,['--test-restore',g],{windowsHide:true});assert.equal(restore.status,files.length)
for(let {f,raw} of files)assert.equal(fs.readFileSync(f,'utf8'),raw)
console.log('PASS restore')
})()
