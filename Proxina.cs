using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Web.Script.Serialization;
using Map=System.Collections.Generic.Dictionary<string,object>;
partial class Proxina {
 const string lib="winsqlite3.dll";
 [DllImport(lib,CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_open_v2(byte[] path,out IntPtr db,int flags,IntPtr vfs);
 [DllImport(lib,CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_close(IntPtr db);
 [DllImport(lib,CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_exec(IntPtr db,string sql,Callback cb,IntPtr ctx,out IntPtr err);
 [DllImport(lib,CallingConvention=CallingConvention.Cdecl)] static extern void sqlite3_free(IntPtr ptr);
 [UnmanagedFunctionPointer(CallingConvention.Cdecl)] delegate int Callback(IntPtr ctx,int n,IntPtr values,IntPtr names);
 static string dir,log;
 static JavaScriptSerializer json=new JavaScriptSerializer(){MaxJsonLength=8388608};
 static AutoResetEvent changed=new AutoResetEvent(false);
 static string last="";
 static void Log(string s){
 if(last==s)return;
 try{File.AppendAllText(log,DateTime.Now.ToString("s")+" "+s+Environment.NewLine);last=s;}catch{}
 }
 const string prefix="Proxina.v2.";
 static string[] domains;

 static List<Map> items=new List<Map>();
 static int ignored,omitted;
 static string[] LoadRule(IntPtr db){
 IntPtr err;string hex=null; int rows=0;
 int rc=sqlite3_exec(db,"SELECT hex(RuleSet) FROM RoutingItem WHERE IsActive=1",delegate(IntPtr ctx,int n,IntPtr values,IntPtr names){
 rows++;hex=Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values));return 0;},IntPtr.Zero,out err);
 if(err!=IntPtr.Zero)sqlite3_free(err);
 if(rc!=0 || rows!=1 || String.IsNullOrEmpty(hex))throw new IOException();
 var bytes=new byte[hex.Length/2];
 for(int i=0;i<bytes.Length;i++)bytes[i]=Convert.ToByte(hex.Substring(2*i,2),16);
 var entries=((object[])json.DeserializeObject(Encoding.UTF8.GetString(bytes))).Cast<Map>();
 items.Clear();ignored=0;
 foreach(var r in entries){
 if(r.ContainsKey("Enabled") && !true.Equals(r["Enabled"]))continue;
 string action=Field(r,"OutboundTag");
 var ds=ArrayOf(r,"Domain").Cast<string>().Select(v=>v.Trim()).Where(v=>v!="").Distinct().ToArray();
 var ips=ArrayOf(r,"Ip").Cast<string>().Select(v=>v.Trim()).Where(v=>v!="").Distinct().ToArray();
 if(!new[]{"direct","proxy","block"}.Contains(action) || (ds.Length==0 && ips.Length==0) || ArrayOf(r,"Process").Length>0 || (!String.IsNullOrEmpty(Field(r,"Type")) && Field(r,"Type")!="field")){ignored++;continue;}
 var m=new Map{{"action",action}};
 if(ds.Length!=0){
 if(ds.Any(v=>!Regex.IsMatch(v,@"^(?:(?:domain|full|keyword):)?[\p{L}0-9_][\p{L}0-9_.-]*$"))){ignored++;continue;}
 m["domain"]=ds;
 }
 if(ips.Length!=0){
 if(ips.Any(v=>!ValidIP(v))){ignored++;continue;}
 m["ip"]=ips;
 }
 if(r.ContainsKey("Port")){
 string ports=Field(r,"Port");
 if(!ValidPorts(ports)){ignored++;continue;}
 m["port"]=ports;
 }
 string network=Field(r,"Network");
 if(!String.IsNullOrWhiteSpace(network))m["network"]=network;
 foreach(string k in new[]{"InboundTag","Protocol"})if(ArrayOf(r,k).Length>0)m[Char.ToLowerInvariant(k[0])+k.Substring(1)]=ArrayOf(r,k);
 if(m.ContainsKey("network")&&!Regex.IsMatch((string)m["network"],@"^(tcp|udp|tcp,udp|udp,tcp)$")){ignored++;continue;}
 items.Add(m);
 }
 return items.Select(m=>json.Serialize(m)).ToArray();
 }
 static bool ValidPorts(string ports){
 if(ports==null)return false;
 foreach(string part in ports.Split(',')){
 var bounds=part.Split('-');
 int first,last;
 if(bounds.Length>2||!ValidPort(bounds[0],out first))return false;
 if(bounds.Length==2&&(!ValidPort(bounds[1],out last)||last<first))return false;
 }
 return true;
 }
 static bool ValidPort(string value,out int port){
 return Int32.TryParse(value,out port)&&port>=1&&port<=65535&&value.All(c=>c>='0'&&c<='9');
 }
 static bool ValidIP(string v){
 var parts=v.Split('/'); System.Net.IPAddress ip;int n;
 if(parts.Length>2||!System.Net.IPAddress.TryParse(parts[0],out ip))return false;
 return parts.Length==1 || (Int32.TryParse(parts[1],out n)&&n>=0&&n<=(parts[0].Contains(":")?128:32));
 }

 static List<string> Files(bool preview=false,Uri immutable=null){
 var result=new List<string>();IntPtr db,err;
 string database=immutable==null?Path.Combine(dir,"guiNDB.db"):immutable.AbsoluteUri+"?immutable=1";
 const int readOnly=1,openUri=0x40;
 int rc=sqlite3_open_v2(Encoding.UTF8.GetBytes(database+"\0"),out db,immutable==null?readOnly:readOnly|openUri,IntPtr.Zero);
 try{
 if(rc!=0)throw new IOException();
 if(preview){
 rc=sqlite3_exec(db,"PRAGMA locking_mode=EXCLUSIVE; PRAGMA temp_store=MEMORY",null,IntPtr.Zero,out err);
 if(err!=IntPtr.Zero)sqlite3_free(err);
 if(rc!=0)throw new IOException();
 }
 domains=LoadRule(db);omitted=0;
 types.Clear();
 string sql="SELECT DISTINCT Address,coalesce(CoreType,2) FROM ProfileItem WHERE ConfigType=2 AND coalesce(CoreType,2) IN (1,2,13,24)";
 rc=sqlite3_exec(db,sql,delegate(IntPtr ctx,int n,IntPtr values,IntPtr names){
 string file=Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values));
 int kind;
 if(file!=null && int.TryParse(Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(values,IntPtr.Size)),out kind) && Regex.IsMatch(file,kind==13?@"(?i)^[a-f0-9-]{36}\.ya?ml\z":@"(?i)^[a-f0-9-]{36}\.json\z")){
 string path=Path.Combine(dir,file);
 if(!types.ContainsKey(path)){types[path]=kind;result.Add(path);}
 }
 return 0;},IntPtr.Zero,out err);
 if(err!=IntPtr.Zero)sqlite3_free(err);
 if(rc!=0) throw new IOException();
 return result;
 }finally{if(db!=IntPtr.Zero)sqlite3_close(db);}
 }
 static List<string> PreviewFiles(){
 string path=Path.Combine(dir,"guiNDB.db");
 var uri=new Uri(path);
 // Immutable opening avoids WAL sidecars. Use it only while write handles
 // are excluded and there is no journal data SQLite would need to recover.
 FileStream stable=null;
 try{stable=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.Read);}
 catch(IOException){}
 using(stable){
 if(stable!=null&&!uri.IsUnc&&!File.Exists(path+"-wal")&&!File.Exists(path+"-shm")&&!File.Exists(path+"-journal"))
 return Files(true,uri);
 }
 return Files(true);
 }
 static int Preview(string folder){
 dir=folder;
 var files=PreviewFiles();
 int wouldUpdate=0,unsupported=0,errors=0;
 foreach(string file in files)try{
 string raw=ReadCustomFile(file);
 bool converted;
 if(Transform(raw,types[file],out converted)!=raw)wouldUpdate++;
 }catch(NotSupportedException){unsupported++;}catch(ArgumentException){unsupported++;}catch(Exception){errors++;}
 File.WriteAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"preview.log"),
 "EligibleRules="+domains.Length+" filtered="+ignored+" skippedMappings="+omitted+
 " customProfiles="+files.Count+" wouldUpdate="+wouldUpdate+" unsupported="+unsupported+" errors="+errors+Environment.NewLine);
 return errors==0?0:1;
 }
 static string runtime; static Dictionary<string,DateTime> recent=new Dictionary<string,DateTime>();
 static Dictionary<string,int> types=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
 static Dictionary<string,int> previousTypes=new Dictionary<string,int>();
 const string directTag="Proxina.v2.direct";
 static object[] ArrayOf(Map m,string k){return m.ContainsKey(k)&&m[k]!=null?(object[])m[k]:new object[0];}
 static string Field(Map m,string k){return m.ContainsKey(k)?m[k] as string:null;}
 static string Yaml(string raw){
 string nl=raw.Contains("\r\n")?"\r\n":"\n";
 string clean=Regex.Replace(raw,@"(?m)^ *# Proxina begin\r?\n(?: *- [^\r\n]+\r?\n)* *# Proxina end\r?\n","");
 var header=Regex.Match(clean,@"(?m)^rules:[ \t]*(?:#[^\r\n]*)?\r?\n");
 if(!header.Success || Regex.IsMatch(clean,@"(?im)^mode:\s*['""]?(global|direct)\b"))throw new NotSupportedException();
 int offset=header.Index+header.Length;
 var first=Regex.Match(clean.Substring(offset),@"(?m)^( *)- +");
 if(!first.Success)throw new NotSupportedException();
 string pad=first.Groups[1].Value;
 var lines=new List<string>();
 foreach(var m in items){
 if(m.Count!=2){omitted++;continue;}
 string a=Field(m,"action");
 if(a=="proxy"){omitted++;continue;}
 string target=a=="direct"?"DIRECT":"REJECT";
 foreach(string d in ArrayOf(m,"domain"))lines.Add(pad+"- "+(d.StartsWith("domain:")?"DOMAIN-SUFFIX,":d.StartsWith("full:")?"DOMAIN,":"DOMAIN-KEYWORD,")+d.Substring(d.IndexOf(':')+1)+","+target);
 foreach(string ip in ArrayOf(m,"ip"))lines.Add(pad+"- "+(ip.Contains(":")?"IP-CIDR6,":"IP-CIDR,")+ip+(ip.Contains("/")?"":ip.Contains(":")?"/128":"/32")+","+target+",no-resolve");
 }
 if(lines.Count==0)return clean;
 return clean.Insert(offset,pad+"# Proxina begin"+nl+String.Join(nl,lines)+nl+pad+"# Proxina end"+nl);
 }

 static bool repairedRuntime;
 static bool FlattenXray(List<Map> outs){
 bool changedFormat=false;
 foreach(var o in outs){
 string protocol=Field(o,"protocol");
 if(protocol!="vless" && protocol!="trojan")continue;
 string container=protocol=="vless"?"vnext":"servers";
 if(!o.ContainsKey("settings"))continue;
 var old=o["settings"] as Map;
 if(old==null || !old.ContainsKey(container))continue;
 var servers=ArrayOf(old,container);
 if(servers.Length!=1)throw new NotSupportedException();
 var flat=new Map(old);flat.Remove(container);
 foreach(var kv in (Map)servers[0])flat.Add(kv.Key,kv.Value);
 if(protocol=="vless"){
 var users=ArrayOf(flat,"users");
 if(users.Length!=1)throw new NotSupportedException();
 flat.Remove("users");
 foreach(var kv in (Map)users[0])flat.Add(kv.Key,kv.Value);
 }
 if(!flat.ContainsKey("address")||!flat.ContainsKey("port")||!flat.ContainsKey(protocol=="vless"?"id":"password"))throw new NotSupportedException();
 o["settings"]=flat;
 changedFormat=true;
 }
 return changedFormat;
 }

 static string Transform(string raw,int kind,out bool converted){converted=false;
 if(kind==13)return Yaml(raw);
 var cfg=(Map)json.DeserializeObject(raw);
 bool sing=kind==24;
 var outs=ArrayOf(cfg,"outbounds").Cast<Map>().ToList();
 if(outs.Count==0)throw new NotSupportedException();
 string routing=sing?"route":"routing";
 var route=cfg.ContainsKey(routing)?(Map)cfg[routing]:new Map();
 var rules=ArrayOf(route,"rules").Cast<Map>().ToList();
 string key=sing?"outbound":"outboundTag";
 var original=json.Serialize(cfg); converted=kind==2 && !File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"legacy-core.txt")) && FlattenXray(outs);
 var added=new List<Map>();
 if(sing){
 rules.RemoveAll(r=>Field(r,"outbound")==directTag);
 var own=outs.SingleOrDefault(o=>Field(o,"tag")==directTag);
 if(own!=null && (own.Count!=2||Field(own,"type")!="direct"))throw new NotSupportedException();
 foreach(var m in items){
 if(Field(m,"action")!="direct"||m.Count!=2){omitted++;continue;}
 var rule=new Map{{"action","route"},{"outbound",own==null?directTag:own["tag"]}};
 foreach(var group in ArrayOf(m,"domain").Cast<string>().GroupBy(d=>d.StartsWith("domain:")?"domain_suffix":d.StartsWith("full:")?"domain":"domain_keyword")){
 rule[group.Key]=group.Select(d=>d.Substring(d.IndexOf(':')+1)).ToArray();
 }
 if(m.ContainsKey("ip"))rule["ip_cidr"]=m["ip"];
 added.Add(rule);
 }
 if(added.Count>0 && own==null){outs.Add(new Map{{"type","direct"},{"tag",directTag}});cfg["outbounds"]=outs.ToArray();}
 int i=rules.TakeWhile(r=>Field(r,"action")=="sniff"||Field(r,"action")=="hijack-dns"||Field(r,"action")=="resolve").Count();
 rules.InsertRange(i,added);
 }else{
 rules.RemoveAll(r=>(Field(r,"ruleTag")??"").StartsWith(prefix,StringComparison.Ordinal));
 foreach(var m in items){
 var a=Field(m,"action");
 string tag;
 if(a=="proxy"){
 var target=outs.FirstOrDefault(o=>Field(o,"tag")=="proxy" && Field(o,"protocol")!="freedom" && Field(o,"protocol")!="blackhole");
 if(target==null){omitted++;continue;}
 tag="proxy";
 }else{
 var protocol=a=="direct"?"freedom":"blackhole";
 var dest=outs.Where(o=>Field(o,"protocol")==protocol && !String.IsNullOrEmpty(Field(o,"tag")) && !o.ContainsKey("proxySettings") && (!o.ContainsKey("settings")||o["settings"]==null||!((Map)o["settings"]).ContainsKey("redirect"))).OrderByDescending(o=>Field(o,"tag")=="out-"+a).FirstOrDefault();
 if(dest==null){
 tag=prefix+a;
 if(outs.Any(o=>Field(o,"tag")==tag))throw new NotSupportedException();
 outs.Add(new Map{{"protocol",protocol},{"tag",tag}});cfg["outbounds"]=outs.ToArray();
 }else tag=Field(dest,"tag");
 }
 var rule=new Map{{"type","field"},{"ruleTag",prefix+added.Count},{"outboundTag",tag}};
 foreach(var entry in m)if(entry.Key!="action")rule.Add(entry.Key,entry.Value);
 added.Add(rule);
 }
 rules.InsertRange(0,added);
 }
 if(!route.ContainsKey("rules") && added.Count==0)return converted?json.Serialize(cfg):raw;

 route["rules"]=rules.ToArray();cfg[routing]=route;
 var encoded=json.Serialize(cfg);
 if(encoded==original)return raw;
 if(json.Serialize(json.DeserializeObject(encoded))!=encoded)throw new FormatException();
 return encoded;
 }
 static volatile bool stop;
 static void ListenForStop(){
 var thread=new Thread(()=>{using(var e=new EventWaitHandle(false,EventResetMode.AutoReset,@"Local\Proxina-v2-stop")){e.WaitOne();stop=true;changed.Set();}});
 thread.IsBackground=true;thread.Start();
 }
 static string hash(string s){
 using(var h=System.Security.Cryptography.SHA256.Create())return BitConverter.ToString(h.ComputeHash(Encoding.UTF8.GetBytes(s))).Replace("-","");
 }
 static string BackupDir(string folder){return Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"Backups",hash(folder.ToLowerInvariant()).Substring(0,16));}
 static void Backup(string file,string raw,string next){
 string folder=BackupDir(dir);Directory.CreateDirectory(folder);
 string path=Path.Combine(folder,Path.GetFileName(file));
 if(!File.Exists(path+".original")||!File.Exists(path+".hash")||File.ReadAllText(path+".hash")!=hash(raw)){
 File.WriteAllText(path+".original",raw,new UTF8Encoding(false));
 }
 File.WriteAllText(path+".hash",hash(next));
 }

 static string ReadCustomFile(string file){
 if((File.GetAttributes(file)&FileAttributes.ReparsePoint)!=0)throw new IOException();
 return File.ReadAllText(file);
 }
 static bool Fix(string file,string expected=null){
 string raw=ReadCustomFile(file);
 if(expected!=null && raw!=expected)return false;
 int kind;
 if(expected==null)kind=types[file];
 else if(!previousTypes.TryGetValue(raw,out kind)){
 var match=types.FirstOrDefault(x=>x.Value!=13 && File.Exists(x.Key)&&File.ReadAllText(x.Key)==raw);
 if(match.Key==null)return false;
 kind=match.Value;
 }
 bool converted;string next=Transform(raw,kind,out converted);
 if(next==raw)return false;
 string tmp=file+"."+Guid.NewGuid()+".tmp";
 try{
 File.WriteAllText(tmp,next,new UTF8Encoding(false));
 if(File.ReadAllText(file)!=raw)throw new IOException();
 if(expected==null)Backup(file,raw,next); File.Replace(tmp,file,null);
 if(converted && expected!=null)repairedRuntime=true;
 if(expected==null && kind!=13){previousTypes[raw]=kind;recent[raw]=DateTime.UtcNow.AddSeconds(15);}
 }finally{if(File.Exists(tmp))File.Delete(tmp);}
 return true;
 }
 static void Prepare(List<string> files){
 if(!File.Exists(runtime))return;
 string active=File.ReadAllText(runtime);
 if(active.Length==0)return;
 if(recent.ContainsKey(active)||files.Any(f=>types[f]!=13 && File.Exists(f)&&File.ReadAllText(f)==active)){
 if(Fix(runtime,active))Log("Updated active custom configuration");
 }
 }
   [DllImport("kernel32.dll")]static extern IntPtr OpenProcess(int access,bool inherit,int id);
 [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool QueryFullProcessImageName(IntPtr handle,int flags,StringBuilder name,ref int length);
 [DllImport("kernel32.dll")]static extern bool CloseHandle(IntPtr handle);
 static string Core(){
 string root=Directory.GetParent(dir).FullName+Path.DirectorySeparatorChar+"bin"+Path.DirectorySeparatorChar;
 var ids=new List<int>();
 foreach(var name in new[]{"xray","sing-box","mihomo","v2ray","hysteria","hysteria2","tuic-client","naive","juicity-client","mieru","brook","overtls","shadowquic"}){
 foreach(var proc in System.Diagnostics.Process.GetProcessesByName(name))using(proc){
 var h=OpenProcess(4096,false,proc.Id);
 if(h==IntPtr.Zero)continue;
 try{var b=new StringBuilder(2048);int n=b.Capacity;
 if(QueryFullProcessImageName(h,0,b,ref n)&&b.ToString().StartsWith(root,StringComparison.OrdinalIgnoreCase))ids.Add(proc.Id);
 }finally{CloseHandle(h);}
 }}
 ids.Sort();return String.Join("-",ids);
 }
 static string previousDomains,previousCore,pendingCore;
 static DateTime due=DateTime.MaxValue;
 static bool monitor,armed;
 static void TrackChanges(){
 if(!monitor || File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"native-only.txt")))return;
 var current=json.Serialize(domains);
 var now=DateTime.UtcNow;
 if(current!=previousDomains || due!=DateTime.MaxValue || armed || refreshCore || (now-lastCoreCheck).TotalSeconds>4){
 var core=Core();refreshCore=false;var stale=(now-lastCoreCheck).TotalSeconds>4;lastCoreCheck=now;
 if(previousDomains!=null && previousDomains!=current){
 pendingCore=(stale||String.IsNullOrEmpty(previousCore))?core:previousCore;due=now.AddSeconds(6);Record("Waiting for native reload: "+pendingCore);
 }
 previousDomains=current;previousCore=core;
 if(due==DateTime.MaxValue)return;
 if(core!="" && core!=pendingCore){due=DateTime.MaxValue;Record("Native reload detected: "+core);return;}
 if(now<due)return;
 if((core=="" && pendingCore!="") || !File.Exists(runtime)){if(now>due.AddSeconds(30))due=DateTime.MaxValue;return;}
 if(!armed && !stop)StartLocal();
 due=DateTime.MaxValue;
 }}
 static volatile bool refreshCore=true; static DateTime lastCoreCheck=DateTime.MinValue;
 static System.Net.Sockets.TcpListener server;
 static string ticket,token,before;
 static DateTime started,settle=DateTime.MaxValue;
 const int reloadTimeoutSeconds=110;
 static volatile bool served;
 static string journal {get{return Path.Combine(Path.GetDirectoryName(log),"local-reload.txt");}}
 static void Record(string message){
 File.AppendAllText(Path.Combine(Path.GetDirectoryName(log),"reload.log"),DateTime.Now.ToString("s")+" "+message+Environment.NewLine);
 }
 static void Respond(System.Net.Sockets.TcpListener listener,string nonce){
 try{
 while(true){
 using(var client=listener.AcceptTcpClient()){
 try{
 client.ReceiveTimeout=1500;client.SendTimeout=1500;
 using(var stream=client.GetStream()){
 var buf=new byte[4096];int n=0;
 while(n<buf.Length){int got=stream.Read(buf,n,buf.Length-n);if(got==0)break;n+=got;if(Encoding.ASCII.GetString(buf,0,n).Contains("\r\n\r\n"))break;}
 if(!Encoding.ASCII.GetString(buf,0,n).StartsWith("GET /"+nonce+" HTTP/1."))continue;
 string body="socks://127.0.0.1:1#Proxina-Reload-Temporary";
 var data=Encoding.ASCII.GetBytes("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nCache-Control: no-store\r\nConnection: close\r\nContent-Length: "+body.Length+"\r\n\r\n"+body);
 stream.Write(data,0,data.Length);served=true;changed.Set();
 }}catch(IOException){}catch(System.Net.Sockets.SocketException){}
 }}
 }catch(Exception){}
 }
 static void StartLocal(){
 if(File.Exists(journal)||Core()!=pendingCore || Sql("SELECT 1 FROM ProfileItem LIMIT 1")!="1")return;
 ticket=Guid.NewGuid().ToString("N");token=Guid.NewGuid().ToString("N");
 before=pendingCore;started=DateTime.UtcNow;settle=DateTime.MaxValue;served=false;
 server=new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback,0);
 server.ExclusiveAddressUse=true;server.Start(4);
 var listener=server;var nonce=token;
 try{
 int port=((System.Net.IPEndPoint)server.LocalEndpoint).Port;
 string url="http://127.0.0.1:"+port+"/"+token;
 File.WriteAllText(journal,ticket+","+token);
 armed=true;
 var thread=new Thread(()=>Respond(listener,nonce));thread.IsBackground=true;thread.Start();
 Sql("INSERT INTO SubItem(Id,Remarks,Url,Enabled,Sort,Filter,AutoUpdateInterval,UpdateTime) VALUES('"+ticket+"','Proxina local reload','"+url+"',1,999999,'^Proxina-Reload-Temporary$',20000001,0)",true);
 Record("Local reload scheduled: "+before);
 }catch{listener.Stop();throw;}
 }
 static void ClearTemporary(bool all){
 string key="Subid='"+ticket+"' AND IsSub=1 AND Remarks='Proxina-Reload-Temporary' AND Address='127.0.0.1' AND Port=1";
 Sql("BEGIN IMMEDIATE; DELETE FROM ProfileItem WHERE "+key+";"+(all?" DELETE FROM SubItem WHERE Id='"+ticket+"' AND Url LIKE 'http://127.0.0.1:%/"+token+"';":"")+" COMMIT;",true);
 }
 enum ReloadVerdict {Changed,Started,Pending,Unknown}
 static ReloadVerdict ClassifyReload(string before,string after,DateTime now,DateTime deadline){
 if(!String.IsNullOrEmpty(after)){
 if(String.IsNullOrEmpty(before))return ReloadVerdict.Started;
 if(!String.Equals(before,after,StringComparison.Ordinal))return ReloadVerdict.Changed;
 }
 return now<deadline?ReloadVerdict.Pending:ReloadVerdict.Unknown;
 }
 static string ReloadEvidence(string before,string after,DateTime now,DateTime deadline,bool requestServed){
 return "Served="+requestServed+" core="+before+" -> "+after+" verdict="+ClassifyReload(before,after,now,deadline);
 }
 static void CheckSchedule(){
 if(!armed && File.Exists(journal)){
 var saved=File.ReadAllText(journal).Split(',');
 if(saved.Length!=2||saved.Any(x=>!Regex.IsMatch(x,"^[a-f0-9]{32}$")))throw new FormatException();
 ticket=saved[0];token=saved[1];ClearTemporary(true);File.Delete(journal);Record("Cleaned previous local request");return;
 }
 if(!armed)return;
 string core=Core();var now=DateTime.UtcNow;
 bool reloaded=core!="" && core!=before;
 if(served && Sql("SELECT 1 FROM ProfileItem WHERE Subid='"+ticket+"' LIMIT 1")=="1")ClearTemporary(false);
 if(served && settle==DateTime.MaxValue)settle=now.AddSeconds(20);
 string updated=Sql("SELECT UpdateTime FROM SubItem WHERE Id='"+ticket+"'");
 if(updated!="0" || (reloaded&&!served) || now>settle || (now-started).TotalSeconds>reloadTimeoutSeconds){
 ClearTemporary(true);server.Stop();armed=false;File.Delete(journal);
 var deadline=started.AddSeconds(reloadTimeoutSeconds);
 if(settle<deadline)deadline=settle;
 Record("Local request complete. "+ReloadEvidence(before,core,now,deadline,served));
 refreshCore=true;
 }
 }
static string Sql(string sql,bool write=false){
 IntPtr db,err;
 int rc=sqlite3_open_v2(Encoding.UTF8.GetBytes(Path.Combine(dir,"guiNDB.db")+"\0"),out db,write?2:1,IntPtr.Zero);
 try{
 if(rc!=0)throw new IOException();
 string value=null;
 rc=sqlite3_exec(db,sql,delegate(IntPtr c,int n,IntPtr v,IntPtr names){value=Marshal.PtrToStringAnsi(Marshal.ReadIntPtr(v));return 0;},IntPtr.Zero,out err);
 if(err!=IntPtr.Zero)sqlite3_free(err);
 if(rc!=0)throw new IOException();
 return value;
 }finally{if(db!=IntPtr.Zero)sqlite3_close(db);}
 }
 static int Sync(){
 try{
 if(monitor)CheckSchedule(); var files=Files();int count=0,errors=0,skipped=0;
 try{Prepare(files);}catch(ArgumentException){}catch(NotSupportedException){}
 foreach(string f in files)try{if(Fix(f)){count++;if(changed.WaitOne(0)){changed.Set();Prepare(files);}}}catch(NotSupportedException){skipped++;}catch(ArgumentException){skipped++;}catch(Exception e){Log("Skipped "+e.GetType().Name);errors++;}
 foreach(var key in recent.Where(x=>x.Value<DateTime.UtcNow).Select(x=>x.Key).ToList()){recent.Remove(key);previousTypes.Remove(key);}
 if(recent.Count>0 && File.Exists(runtime)){
 string active=File.ReadAllText(runtime);
 if(recent.ContainsKey(active) && Fix(runtime,active))Log("Updated active custom configuration");
 }
 if(monitor && repairedRuntime){repairedRuntime=false; if(Core()=="" && !File.Exists(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"native-only.txt")) && (System.Diagnostics.Process.GetProcessesByName("v2rayNg").Length+System.Diagnostics.Process.GetProcessesByName("v2rayN").Length)>0){pendingCore="";due=DateTime.UtcNow.AddSeconds(6);Record("Converted runtime, checking for core startup");}}
 TrackChanges();
 Log("EligibleRules="+domains.Length+" filtered="+ignored+" skippedMappings="+omitted+" custom profiles="+files.Count+" updated="+count+" unsupported="+skipped+" errors="+errors);
 return errors;
 }catch(Exception e){Log("Retry "+e.GetType().Name);return 1;}
 }
 static void Run(string[] args){
 if(args.Length<1)return;
 dir=Path.GetFullPath(args[0]);log=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"status.log");
 runtime=Path.Combine(Directory.GetParent(dir).FullName,"binConfigs","config.json");

 if(args.Length==2&&args[1]=="--once"){Environment.ExitCode=Sync();return;}
 monitor=!(args.Length>1 && args[1]=="--test");bool created;
 using(var mutex=new Mutex(true,args.Length>1 && (args[1]=="--test"||args[1]=="--lab") ? @"Local\Proxina-Simulation" : @"Local\Proxina-v2",out created)){
 if(!created)return; if(monitor)ListenForStop();
 while(true)try{
 using(var b=new FileSystemWatcher(Path.GetDirectoryName(runtime),"config.json"))
 using(var w=new FileSystemWatcher(dir,"*")){
 FileSystemEventHandler signal=(s,e)=>{if(e.Name=="config.json"){refreshCore=true;ThreadPool.QueueUserWorkItem(_=>{Thread.Sleep(2500);refreshCore=true;changed.Set();});}if(e.Name.EndsWith(".yaml")||e.Name.EndsWith(".yml")||e.Name.EndsWith(".json")||e.Name.StartsWith("guiNDB.db"))changed.Set();};
 w.Created+=signal;w.Changed+=signal;w.Deleted+=signal;w.Renamed+=(s,e)=>signal(s,e);
 b.Created+=signal;b.Changed+=signal;b.Renamed+=(s,e)=>changed.Set();b.EnableRaisingEvents=true;
 w.EnableRaisingEvents=true;
 int retries=0;while(true){if(stop && !armed)return;int errors=Sync();if(errors>0){if(++retries<12){Thread.Sleep(6);continue;}}else retries=0;changed.WaitOne((armed || due!=DateTime.MaxValue)?350:(errors==0?30000:2000));}
 }
 }catch(Exception e){Log("Retry "+e.GetType().Name);Thread.Sleep(10000);}
 }
 }
}
