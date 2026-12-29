using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Drawing;
using System.Diagnostics;
using System.Windows.Forms;
using System.Threading;
using System.Reflection;
using System.Runtime.InteropServices;
#if LAB
using System.Globalization;
using System.Security.Authentication;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System.Threading.Tasks;
#endif
[assembly:AssemblyTitle("Proxina Manager")][assembly:AssemblyProduct("Proxina")]
[assembly:AssemblyVersion("2.0.0.0")]
[assembly:DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
partial class Proxina {
 static string Home=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"Proxina");
 static string Target {get{return Path.Combine(Home,"Proxina.exe");}}
 static string Config {get{return Path.Combine(Home,"folder.txt");}}
 static string StartupLink=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Startup),"Proxina.lnk");
 static string MenuLink=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Programs),"Proxina.lnk");
 static string Existing(){return File.Exists(Config)?File.ReadAllText(Config):"";}
 static string FindFolder(){
 if(Existing()!="")return Existing();
 var paths=new System.Collections.Generic.List<string>();
 foreach(var p in Process.GetProcesses().Where(p=>p.ProcessName.ToLowerInvariant()=="v2rayn"||p.ProcessName.ToLowerInvariant()=="v2rayng"))using(p){
 try{paths.Add(Path.GetDirectoryName(p.MainModule.FileName));}catch{}
 }
 foreach(var folder in new[]{Environment.SpecialFolder.DesktopDirectory,Environment.SpecialFolder.LocalApplicationData,Environment.SpecialFolder.ApplicationData,Environment.SpecialFolder.ProgramFiles}){
 paths.Add(Path.Combine(Environment.GetFolderPath(folder),"v2rayN"));
 paths.Add(Path.Combine(Environment.GetFolderPath(folder),"v2rayN-windows-64"));
 }
 foreach(var v in paths)if(File.Exists(Path.Combine(v,"guiConfigs","guiNDB.db")))return Path.Combine(v,"guiConfigs");
 return "";
 }
 static string ResolveFolder(string s){
 if(String.IsNullOrWhiteSpace(s))throw new Exception("Choose your v2rayN folder.");
 var path=Path.GetFullPath(s.Trim().Trim('"'));
 if(File.Exists(path))path=Path.GetDirectoryName(path);
 if(!File.Exists(Path.Combine(path,"guiNDB.db")))path=Path.Combine(path,"guiConfigs");
 if(!File.Exists(Path.Combine(path,"guiNDB.db"))||!File.Exists(Path.Combine(path,"guiNConfig.json")))throw new Exception("Select v2rayN or guiConfigs. Start v2rayN once and activate a routing profile first.");
 return path.TrimEnd('\\');
 }
 static void Shortcut(string link,string args){
 dynamic w=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell"));
 dynamic k=w.CreateShortcut(link);k.TargetPath=Target;k.Arguments=args;k.WorkingDirectory=Home;k.Description="Proxina 2";k.Save();
 }
 static void StopWorker(){
 EventWaitHandle handle;
 if(EventWaitHandle.TryOpenExisting(@"Local\Proxina-v2-stop",out handle)){
 using(handle)handle.Set();
 for(int i=0;i<50;i++){if(!EventWaitHandle.TryOpenExisting(@"Local\Proxina-v2-stop",out handle))return;handle.Dispose();Thread.Sleep(100);}
 throw new Exception("A local refresh is in progress. Wait for it to finish, then try again.");
 }}
 static void Flag(string f,bool yes){var path=Path.Combine(Home,f);if(yes)File.WriteAllText(path,"1");else if(File.Exists(path))File.Delete(path);}
 static void Install(string path,bool startup,bool convert,bool fallback,bool test){
 dir=ResolveFolder(path);
 if(Sql("SELECT count(*) FROM RoutingItem WHERE IsActive=1")!="1")throw new Exception("Activate exactly one routing profile in v2rayN first.");
 Files();
 if(!test){
 if(Process.GetProcessesByName("Proxina").Any(p=>{try{return p.Id!=Process.GetCurrentProcess().Id && !String.Equals(p.MainModule.FileName,Target,StringComparison.OrdinalIgnoreCase);}catch{return false;}}))throw new Exception("Another Proxina installation is running. Stop it and disable its startup shortcut first.");
 if(Existing()!=""&&!String.Equals(dir,Existing(),StringComparison.OrdinalIgnoreCase))throw new Exception("Remove the old link with Remove before switching folders.");
 StopWorker();
 }
 Directory.CreateDirectory(Home);
 Directory.CreateDirectory(Path.Combine(Directory.GetParent(dir).FullName,"binConfigs"));
 if(!String.Equals(Application.ExecutablePath,Target,StringComparison.OrdinalIgnoreCase))File.Copy(Application.ExecutablePath,Target,true);
 File.WriteAllText(Config,dir);
 Flag("native-only.txt",!fallback);Flag("legacy-core.txt",!convert);
 if(!test){
 Shortcut(MenuLink,"");
 if(startup)Shortcut(StartupLink,"--watch");else File.Delete(StartupLink);
 Process.Start(new ProcessStartInfo(Target,"--watch"){UseShellExecute=false,WorkingDirectory=Home});
 }}
 static int Restore(string path){
 var b=BackupDir(path);int n=0;if(!Directory.Exists(b))return n;
 foreach(var f in Directory.GetFiles(b,"*.original")){
 string name=Path.GetFileNameWithoutExtension(f);
 if(!System.Text.RegularExpressions.Regex.IsMatch(name,@"(?i)^[a-f0-9-]{36}\.(json|ya?ml)$"))continue;
 var target=Path.Combine(path,name);var check=Path.ChangeExtension(f,".hash");
 if(!File.Exists(check)||!File.Exists(target)||(File.GetAttributes(target)&FileAttributes.ReparsePoint)!=0||hash(File.ReadAllText(target))!=File.ReadAllText(check))continue;
 string tmp=target+"."+Guid.NewGuid()+".tmp";
 try{File.Copy(f,tmp);File.Replace(tmp,target,null);n++;}finally{File.Delete(tmp);}
 }return n;
 }
 static void Ui(){
 Application.EnableVisualStyles();
 var f=new Form{Text="Proxina 2  |  v2rayN",ClientSize=new Size(604,415),StartPosition=FormStartPosition.CenterScreen,MaximizeBox=false,FormBorderStyle=FormBorderStyle.FixedDialog,Font=new Font("Segoe UI",10),BackColor=Color.White};
 var title=new Label{Text="Proxina  2.0",Left=22,Top=15,Width=550,Height=38,Font=new Font("Segoe UI",18,FontStyle.Bold),ForeColor=Color.FromArgb(21,83,98)};
 var label=new Label{Text="Select the v2rayN folder or its guiConfigs directory",Left=24,Top=66,Width=550,Height=24};
 var box=new TextBox{Left=24,Top=93,Width=455,Text=FindFolder()};
 var browse=new Button{Left=485,Top=91,Width=95,Height=30,Text="Browse..."};
 browse.Click+=(s,e)=>{using(var dialog=new FolderBrowserDialog()){dialog.Description="Choose the v2rayN folder or guiConfigs";dialog.ShowNewFolderButton=false;if(dialog.ShowDialog()==DialogResult.OK)box.Text=dialog.SelectedPath;}};
 var start=new CheckBox{Left=24,Top=137,Width=555,Text="Start with Windows for this user",Checked=Existing()==""||File.Exists(StartupLink)};
 var flat=new CheckBox{Left=24,Top=168,Width=555,Text="Convert legacy VLESS / Trojan settings for Xray 26.12.22",Checked=!File.Exists(Path.Combine(Home,"legacy-core.txt"))};
 var reload=new CheckBox{Left=24,Top=199,Width=555,Text="Local reload fallback (temporary loopback subscription)",Checked=!File.Exists(Path.Combine(Home,"native-only.txt"))};
 var info=new Label{Left=24,Top=240,Width=552,Height=76,Text="Uses the active routing profile. Updates supported custom files in place and saves local backups. Does not install a firewall or kill switch. Close this window after saving. Remove stops sync and removes shortcuts."};
 var install=new Button{Left=24,Top=336,Width=190,Height=44,Text="Install / Apply",BackColor=Color.FromArgb(21,83,98),ForeColor=Color.White,FlatStyle=FlatStyle.Flat};
 var view=new Button{Left=228,Top=336,Width=163,Height=44,Text="Status log"};
 var remove=new Button{Left=404,Top=336,Width=175,Height=44,Text="Remove"};
 install.Click+=(s,e)=>{try{Install(box.Text,start.Checked,flat.Checked,reload.Checked,false);MessageBox.Show("Installed. Check Status log in a few seconds. Use Reload in v2rayN once if needed.");}catch(Exception ex){MessageBox.Show(ex.Message);}};
 view.Click+=(s,e)=>{var file=Path.Combine(Home,"status.log");MessageBox.Show(File.Exists(file)?String.Join(Environment.NewLine,File.ReadLines(file).Reverse().Take(8).Reverse()):"No log yet.", "Recent activity");};
 remove.Click+=(s,e)=>{try{
 if(Existing()=="")return;
 var answer=MessageBox.Show("Stop synchronization and remove shortcuts? Yes also restores unchanged managed profiles from backups. No keeps the current profiles. Files in LocalAppData\\Proxina remain.","Remove Proxina",MessageBoxButtons.YesNoCancel);
 if(answer==DialogResult.Cancel)return;StopWorker();File.Delete(StartupLink);File.Delete(MenuLink);
 int n=answer==DialogResult.Yes?Restore(Existing()):0;File.Delete(Config);MessageBox.Show("Stopped. Restored "+n+" files. Reload v2rayN to apply.");f.Close();
 }catch(Exception ex){MessageBox.Show(ex.Message);}};
 f.Controls.AddRange(new Control[]{title,label,box,browse,start,flat,reload,info,install,view,remove});Application.Run(f);
 }
 [STAThread]static void Main(string[] args){
 if(args.Length>0&&args[0]=="--preview"){
 if(args.Length!=2){Environment.ExitCode=2;return;}
 try{Environment.ExitCode=Preview(ResolveFolder(args[1]));}
 catch(Exception){Environment.ExitCode=1;}
 return;
 }
 try{
 if(args.Length==0){Ui();return;}
 if(args[0]=="--watch"){Home=AppDomain.CurrentDomain.BaseDirectory;Run(new[]{ResolveFolder(Existing())});return;}
 if(args[0]=="--once" && args.Length==2){Run(new[]{ResolveFolder(args[1]),"--once"});return;}
#if LAB
 if(args[0]=="--test-filter-transaction"){
 Environment.ExitCode=TestFilterTransaction(args);
 return;
 }
 if(args[0]=="--test-filter-plan"){
 Environment.ExitCode=TestFilterPlan(args);
 return;
 }
 if(args[0]=="--test-exit-probe"){
 Environment.ExitCode=TestExitProbe(args);
 return;
 }
 if(args[0]=="--test-exit-policy"){
 Environment.ExitCode=TestExitPolicy(args);
 return;
 }
 if(args[0]=="--test-guard-state"){
 Environment.ExitCode=TestGuardState(args);
 return;
 }
 if(args[0]=="--test-reload-evidence"&&args.Length==5){
 int deadlineOffset;bool requestServed;
 if(Int32.TryParse(args[3],out deadlineOffset)&&Boolean.TryParse(args[4],out requestServed)){
 var now=new DateTime(2000,1,1);
 Console.WriteLine(ReloadEvidence(args[1],args[2],now,now.AddSeconds(deadlineOffset),requestServed));
 return;
 }
 }
 if(args[0]=="--test-install"){Home=Path.GetFullPath(args[2]);Install(args[1],false,true,true,true);Shortcut(Path.Combine(Home,"Lab.lnk"),"--watch");return;}
 if(args[0]=="--test-restore"){Environment.ExitCode=Restore(ResolveFolder(args[1]));return;}
#endif
 Environment.ExitCode=2;
 }catch(Exception ex){if(args.Length==0)MessageBox.Show(ex.Message);else LogStartupError(ex);Environment.ExitCode=1;}
 }
#if LAB
 static int TestFilterTransaction(string[] args)
 {
     if (args.Length != 1)
         return 2;

     var store = new InMemoryFilterStore();
     var owner = new FilterPlanTransaction(store);
     var foreignOwner = new FilterPlanTransaction(store);
     var paths = new[] { @"C:\Lab\managed.exe", @"C:\Lab\helper.exe" };
     var original = new FilterPlan(paths, IPAddress.Loopback, 39109);
     var replacement = new FilterPlan(paths, IPAddress.IPv6Loopback, 39110);
     var foreignPlan = new FilterPlan(new[] { @"C:\Lab\foreign.exe" }, IPAddress.Loopback, 39111);
     foreignOwner.Apply(foreignPlan);
     var foreignEntries = store.Snapshot();
     owner.Apply(original);
     var originalEntries = store.Snapshot();
     var originalOwned = originalEntries.Except(foreignEntries).ToArray();
     Console.WriteLine("Original {0}", CompleteFilterPlan(originalOwned, original) &&
         CompleteFilterPlan(foreignEntries, foreignPlan) && !foreignEntries.Except(originalEntries).Any());

     store.FailOnAddNumber = 2;
     try
     {
         owner.Apply(replacement);
         return 1;
     }
     catch (IOException)
     {
         Console.WriteLine("Aborted {0}", new HashSet<KeyValuePair<Guid, FilterPlanEntry>>(originalEntries)
             .SetEquals(store.Snapshot()));
     }

     store.FailOnAddNumber = 0;
     owner.Apply(replacement);
     var retried = store.Snapshot();
     Console.WriteLine("Retried {0}", CompleteFilterPlan(retried.Except(foreignEntries), replacement) &&
         !foreignEntries.Except(retried).Any() && originalOwned.All(entry => !retried.ContainsKey(entry.Key)));

     owner.Apply(replacement);
     Console.WriteLine("Duplicate {0}", new HashSet<KeyValuePair<Guid, FilterPlanEntry>>(retried)
         .SetEquals(store.Snapshot()));

     var rebuilt = new FilterPlan(paths, IPAddress.IPv6Loopback, 39110);
     owner.Apply(rebuilt);
     var rebuiltEntries = store.Snapshot();
     Console.WriteLine("Rebuilt {0}", CompleteFilterPlan(rebuiltEntries.Except(foreignEntries), rebuilt) &&
         !foreignEntries.Except(rebuiltEntries).Any());

     owner.Remove();
     var expected = new HashSet<KeyValuePair<Guid, FilterPlanEntry>>(foreignEntries);
     Console.WriteLine("Removed {0}", expected.SetEquals(store.Snapshot()));
     owner.Remove();
     Console.WriteLine("RepeatedRemoval {0}", expected.SetEquals(store.Snapshot()));
     return 0;
 }

 static bool CompleteFilterPlan(IEnumerable<KeyValuePair<Guid, FilterPlanEntry>> entries, FilterPlan plan)
 {
     var layers = entries.Where(entry => ReferenceEquals(entry.Value.Plan, plan))
         .Select(entry => entry.Value.Layer).OrderBy(layer => layer);
     return entries.Count() == 2 &&
         layers.SequenceEqual(new[] { ConnectLayer.AleAuthConnectV4, ConnectLayer.AleAuthConnectV6 });
 }

 static int TestFilterPlan(string[] args)
 {
     IPAddress proxyAddress;
     int proxyPort;
     if (args.Length < 6 || !IPAddress.TryParse(args[1], out proxyAddress) ||
         !Int32.TryParse(args[2], out proxyPort))
         return 2;

     FilterPlan plan;
     try
     {
         plan = new FilterPlan(new[] { args[3], args[4] }, proxyAddress, proxyPort);
     }
     catch (ArgumentException)
     {
         return 2;
     }

     foreach (var connection in args.Skip(5))
     {
         var fields = connection.Split(new[] { ',' }, 5);
         ConnectLayer layer;
         int protocol, port;
         IPAddress destination;
         if (fields.Length != 5 || !Enum.TryParse(fields[0], out layer) ||
             !Enum.IsDefined(typeof(ConnectLayer), layer) || !Int32.TryParse(fields[1], out protocol) ||
             !IPAddress.TryParse(fields[2], out destination) || !Int32.TryParse(fields[3], out port))
             return 2;

         Console.WriteLine(plan.Evaluate(fields[4], layer, (ProtocolType)protocol, destination, port));
     }
     return 0;
 }

 static int TestExitProbe(string[] args)
 {
     Uri endpoint, proxy;
     int timeout;
     if ((args.Length != 4 && args.Length != 5) ||
         !Uri.TryCreate(args[1], UriKind.Absolute, out endpoint) ||
         !Uri.TryCreate(args[2], UriKind.Absolute, out proxy) ||
         !Int32.TryParse(args[3], out timeout))
         return 2;

     var fixtureCertificate = args.Length == 5 ? File.ReadAllBytes(args[4]) : null;
     var sample = ExitProbe.Sample(endpoint, proxy, timeout, fixtureCertificate);
     Console.WriteLine(sample == null ? "Unknown" : "Sampled");
     return 0;
 }

 static int TestExitPolicy(string[] args)
 {
     int ageSeconds, maximumAgeSeconds;
     bool countryConflict;
     if (args.Length != 9 || !Int32.TryParse(args[4], out ageSeconds) ||
         !Int32.TryParse(args[5], out maximumAgeSeconds) || !Boolean.TryParse(args[8], out countryConflict))
         return 2;

     Console.WriteLine(ExitPolicy.Decide(args[1] == "-" ? null : args[1], args[2], args[3],
         TimeSpan.FromSeconds(ageSeconds), TimeSpan.FromSeconds(maximumAgeSeconds),
         args[6] == "-" ? null : args[6].Split(','), args[7] == "-" ? null : args[7].Split(','), countryConflict));
     return 0;
 }

 static int TestGuardState(string[] args)
 {
     var epoch = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
     var state = GuardState.Initial;
     Console.WriteLine(state.Phase);
     foreach (var step in args.Skip(1))
     {
         var fields = step.Split(',');
         GuardEvent signal;
         int now;
         if (fields.Length < 2 || !Enum.TryParse(fields[0], out signal) ||
             !Enum.IsDefined(typeof(GuardEvent), signal) || !Int32.TryParse(fields[1], out now))
             return 2;

         var evidence = default(GuardEvidence);
         if (signal == GuardEvent.Evidence)
         {
             long validationId;
             int checkedAt, expiresAt;
             bool filteringHealthy, proxyVerified, exitApproved;
             if (fields.Length != 8 || !Int64.TryParse(fields[2], out validationId) ||
                 !Int32.TryParse(fields[3], out checkedAt) || !Int32.TryParse(fields[4], out expiresAt) ||
                 !Boolean.TryParse(fields[5], out filteringHealthy) ||
                 !Boolean.TryParse(fields[6], out proxyVerified) || !Boolean.TryParse(fields[7], out exitApproved))
                 return 2;
             evidence = new GuardEvidence(validationId, epoch.AddSeconds(checkedAt), epoch.AddSeconds(expiresAt),
                 filteringHealthy, proxyVerified, exitApproved);
         }
         else if (fields.Length != 2)
         {
             return 2;
         }

         var time = epoch.AddSeconds(now);
         state = state.Transition(signal, time, evidence);
         Console.WriteLine("{0} {1}", state.Phase, state.CanAdmit(time));
     }
     return 0;
 }
#endif
 static void LogStartupError(Exception ex){try{File.AppendAllText(Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"status.log"),DateTime.Now.ToString("s")+" "+ex.GetType().Name+Environment.NewLine);}catch{}}
}

enum GuardPhase { Locked, Checking, Ready, Fault }
enum GuardEvent { Revalidate, Evidence, Error, Tick }

struct GuardEvidence
{
    public readonly long ValidationId;
    public readonly DateTimeOffset CheckedAt;
    public readonly DateTimeOffset ExpiresAt;
    public readonly bool FilteringHealthy;
    public readonly bool ProxyVerified;
    public readonly bool ExitApproved;

    public GuardEvidence(long validationId, DateTimeOffset checkedAt, DateTimeOffset expiresAt,
        bool filteringHealthy, bool proxyVerified, bool exitApproved)
    {
        ValidationId = validationId;
        CheckedAt = checkedAt;
        ExpiresAt = expiresAt;
        FilteringHealthy = filteringHealthy;
        ProxyVerified = proxyVerified;
        ExitApproved = exitApproved;
    }
}

sealed class GuardState
{
    public static readonly GuardState Initial = new GuardState(GuardPhase.Locked, 0);

    public readonly GuardPhase Phase;
    public readonly long ValidationId;
    private readonly DateTimeOffset checkedAt;
    private readonly DateTimeOffset expiresAt;

    private GuardState(GuardPhase phase, long validationId, DateTimeOffset checkedAt = default(DateTimeOffset),
        DateTimeOffset expiresAt = default(DateTimeOffset))
    {
        Phase = phase;
        ValidationId = validationId;
        this.checkedAt = checkedAt;
        this.expiresAt = expiresAt;
    }

    public bool CanAdmit(DateTimeOffset now)
    {
        return Phase == GuardPhase.Ready && checkedAt <= now && now < expiresAt;
    }

    public GuardState Transition(GuardEvent signal, DateTimeOffset now, GuardEvidence evidence = default(GuardEvidence))
    {
        switch (signal)
        {
            case GuardEvent.Revalidate:
                // Use a fresh ID so a delayed result cannot satisfy a new validation.
                if (ValidationId < Int64.MaxValue)
                    return new GuardState(GuardPhase.Checking, ValidationId + 1, now);
                break;
            case GuardEvent.Tick:
                if (Phase != GuardPhase.Ready || CanAdmit(now))
                    return this;
                break;
            case GuardEvent.Evidence:
                if (Phase == GuardPhase.Locked || Phase == GuardPhase.Fault)
                    return this;
                // In Checking, checkedAt holds the start of the active validation.
                if (evidence.ValidationId == ValidationId &&
                    evidence.CheckedAt >= checkedAt && evidence.CheckedAt <= now && now < evidence.ExpiresAt &&
                    (Phase == GuardPhase.Checking || (CanAdmit(now) && evidence.CheckedAt > checkedAt)) &&
                    evidence.FilteringHealthy && evidence.ProxyVerified && evidence.ExitApproved)
                    return new GuardState(GuardPhase.Ready, ValidationId, evidence.CheckedAt, evidence.ExpiresAt);
                break;
        }

        return new GuardState(GuardPhase.Fault, ValidationId);
    }
}

enum ExitVerdict { Invalid, Stale, Denied, RevalidationRequired, Approved }

static class ExitPolicy
{
    public static ExitVerdict Decide(string previousIp, string currentIp, string countryCode,
        TimeSpan age, TimeSpan maximumAge, IEnumerable<string> allowlist = null,
        IEnumerable<string> denylist = null, bool countryConflict = false)
    {
        var current = NormalizeAddress(currentIp);
        var previous = NormalizeAddress(previousIp);
        var country = NormalizeCountry(countryCode);
        if (current == null || (previousIp != null && previous == null) ||
            country == null || countryConflict || age < TimeSpan.Zero || maximumAge <= TimeSpan.Zero)
            return ExitVerdict.Invalid;
        if (age >= maximumAge)
            return ExitVerdict.Stale;

        var allowed = (allowlist ?? Enumerable.Empty<string>()).Select(NormalizeCountry).ToArray();
        var denied = (denylist ?? Enumerable.Empty<string>()).Select(NormalizeCountry).ToArray();
        if (allowed.Contains(null) || denied.Contains(null))
            return ExitVerdict.Invalid;
        if (denied.Contains(country) || !allowed.Contains(country))
            return ExitVerdict.Denied;

        // The caller must validate the changed exit before establishing a new baseline.
        if (previous != null && !previous.Equals(current))
            return ExitVerdict.RevalidationRequired;
        return ExitVerdict.Approved;
    }

    internal static string NormalizeCountry(string value)
    {
        var country = (value ?? "").Trim();
        return Regex.IsMatch(country, @"\A[A-Za-z]{2}\z") ? country.ToUpperInvariant() : null;
    }

    internal static IPAddress NormalizeAddress(string value)
    {
        if (String.IsNullOrEmpty(value) || value.Length > 45 || !Regex.IsMatch(value, @"\A[0-9A-Fa-f:.]+\z"))
            return null;

        // IPAddress accepts legacy IPv4 forms. Require canonical dotted decimal, including in IPv6 tails.
        if (value.IndexOf('.') >= 0)
        {
            string tail = value.Substring(value.LastIndexOf(':') + 1);
            IPAddress ipv4;
            if (!IPAddress.TryParse(tail, out ipv4) || ipv4.AddressFamily != AddressFamily.InterNetwork ||
                ipv4.ToString() != tail)
                return null;
        }
        else if (value.IndexOf(':') < 0)
        {
            return null;
        }

        IPAddress address;
        if (!IPAddress.TryParse(value, out address))
            return null;
        return address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;
    }
}

#if LAB
sealed class ExitSample
{
    public readonly IPAddress Address;
    public readonly string Country;
    public readonly DateTimeOffset CheckedAt;

    public ExitSample(IPAddress address, string country, DateTimeOffset checkedAt)
    {
        Address = address;
        Country = country;
        CheckedAt = checkedAt;
    }
}

static class ExitProbe
{
    private const int MaximumBodyBytes = 1024;
    private const int MaximumHeaderBytes = 8192;
    // The test endpoint supplies exactly two literal ASCII fields. Reject repeats and extra fields.
    private static readonly Regex BodyPattern = new Regex(
        "\\A[ \\t\\r\\n]*\\{[ \\t\\r\\n]*\"(ip|country)\"[ \\t\\r\\n]*:[ \\t\\r\\n]*\"([A-Za-z0-9:.]+)\"" +
        "[ \\t\\r\\n]*,[ \\t\\r\\n]*\"(ip|country)\"[ \\t\\r\\n]*:[ \\t\\r\\n]*\"([A-Za-z0-9:.]+)\"[ \\t\\r\\n]*\\}[ \\t\\r\\n]*\\z",
        RegexOptions.CultureInvariant);

    // Null represents Unknown. A sample is evidence for later policy evaluation.
    public static ExitSample Sample(Uri endpoint, Uri proxy, int timeoutMilliseconds, byte[] fixtureCertificate)
    {
        IPAddress proxyAddress;
        if (endpoint == null || !endpoint.IsAbsoluteUri || endpoint.Scheme != Uri.UriSchemeHttps ||
            !endpoint.IsLoopback || endpoint.Port <= 0 || endpoint.UserInfo.Length != 0 || endpoint.Fragment.Length != 0 ||
            proxy == null || !proxy.IsAbsoluteUri || proxy.Scheme != Uri.UriSchemeHttp ||
            !IPAddress.TryParse(proxy.DnsSafeHost, out proxyAddress) || !IPAddress.IsLoopback(proxyAddress) ||
            proxy.Port <= 0 || proxy.UserInfo.Length != 0 || proxy.PathAndQuery != "/" || proxy.Fragment.Length != 0 ||
            timeoutMilliseconds <= 0 || timeoutMilliseconds > 10000)
            return null;

        var started = DateTimeOffset.UtcNow;
        var elapsed = Stopwatch.StartNew();
        using (var socket = new Socket(proxyAddress.AddressFamily, SocketType.Stream, ProtocolType.Tcp))
        {
            var read = Task.Run(() => SampleOverProxy(socket, endpoint, new IPEndPoint(proxyAddress, proxy.Port),
                started, fixtureCertificate));
            // Cancel the transport by closing the sole socket when the deadline expires.
            return read.Wait(timeoutMilliseconds) && elapsed.ElapsedMilliseconds < timeoutMilliseconds ? read.Result : null;
        }
    }

    private static ExitSample SampleOverProxy(Socket socket, Uri endpoint, IPEndPoint proxy, DateTimeOffset started,
        byte[] fixtureCertificate)
    {
        var authority = endpoint.Host + ":" + endpoint.Port.ToString(CultureInfo.InvariantCulture);
        try
        {
            socket.Connect(proxy);
            using (var tunnel = new NetworkStream(socket))
            {
                Write(tunnel, "CONNECT " + authority + " HTTP/1.1\r\nHost: " + authority + "\r\n\r\n");
                if (!IsOk(ReadHeaders(tunnel)))
                    return null;

                using (var tls = new SslStream(tunnel, true, (sender, cert, chain, errors) =>
                    ValidateCertificate(cert, chain, errors, fixtureCertificate)))
                {
                    tls.AuthenticateAsClient(endpoint.DnsSafeHost, new X509CertificateCollection(), SslProtocols.Tls12,
                        checkCertificateRevocation: true);
                    if (!tls.IsEncrypted || !tls.IsSigned)
                        return null;
                    Write(tls, "GET " + endpoint.PathAndQuery + " HTTP/1.1\r\nHost: " + authority +
                        "\r\nAccept: application/json\r\nConnection: close\r\n\r\n");
                    return ReadSample(tls, started);
                }
            }
        }
        catch (SocketException) { return null; }
        catch (IOException) { return null; }
        catch (AuthenticationException) { return null; }
        catch (ObjectDisposedException) { return null; }
    }

    private static void Write(Stream stream, string request)
    {
        var bytes = Encoding.ASCII.GetBytes(request);
        stream.Write(bytes, 0, bytes.Length);
    }

    private static string[] ReadHeaders(Stream stream)
    {
        var bytes = new byte[MaximumHeaderBytes];
        for (int i = 0; i < bytes.Length; i++)
        {
            int value = stream.ReadByte();
            if (value < 0 || value > 126 || (value < 32 && value != 9 && value != 13 && value != 10))
                return null;
            bytes[i] = (byte)value;
            if (i >= 3 && bytes[i - 3] == 13 && bytes[i - 2] == 10 && bytes[i - 1] == 13 && value == 10)
                return Encoding.ASCII.GetString(bytes, 0, i - 3).Split(new[] { "\r\n" }, StringSplitOptions.None);
        }
        return null;
    }

    private static bool IsOk(string[] headers)
    {
        return headers != null && Regex.IsMatch(headers[0], @"\AHTTP/1\.[01] 200(?: [^\r\n]*)?\z");
    }

    private static bool ValidateCertificate(X509Certificate certificate, X509Chain chain, SslPolicyErrors errors,
        byte[] fixtureCertificate)
    {
        if (fixtureCertificate == null)
            return errors == SslPolicyErrors.None;
        if (certificate == null || !certificate.GetRawCertData().SequenceEqual(fixtureCertificate))
            return false;
        if (errors == SslPolicyErrors.None)
            return true;

        // A pinned, self-signed lab leaf may be untrusted by Windows. Preserve every other TLS check.
        return errors == SslPolicyErrors.RemoteCertificateChainErrors && chain != null &&
            chain.ChainElements.Count == 1 && chain.ChainStatus.Length == 1 &&
            chain.ChainStatus[0].Status == X509ChainStatusFlags.UntrustedRoot;
    }

    private static ExitSample ReadSample(Stream stream, DateTimeOffset started)
    {
        var headers = ReadHeaders(stream);
        if (!IsOk(headers))
            return null;

        // The LAB endpoint provides one bounded Content-Length. Reject ambiguous framing.
        int length = -1;
        foreach (var header in headers.Skip(1))
        {
            int colon = header.IndexOf(':');
            if (colon < 1 || !Regex.IsMatch(header.Substring(0, colon), @"\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\z") ||
                header.IndexOfAny(new[] { '\r', '\n' }) >= 0)
                return null;
            var name = header.Substring(0, colon);
            if (name.Equals("Transfer-Encoding", StringComparison.OrdinalIgnoreCase))
                return null;
            if (name.Equals("Content-Length", StringComparison.OrdinalIgnoreCase) &&
                (length >= 0 || !Int32.TryParse(header.Substring(colon + 1).Trim(), NumberStyles.None,
                    CultureInfo.InvariantCulture, out length) || length > MaximumBodyBytes))
                return null;
        }
        if (length <= 0)
            return null;

        var bytes = new byte[length];
        for (int offset = 0; offset < length;)
        {
            int read = stream.Read(bytes, offset, length - offset);
            if (read == 0)
                return null;
            offset += read;
        }

        // The narrow schema contains ASCII only, so reject any non-ASCII byte before decoding.
        for (int i = 0; i < length; i++)
            if (bytes[i] > 127)
                return null;

        var match = BodyPattern.Match(Encoding.ASCII.GetString(bytes, 0, length));
        if (!match.Success || match.Groups[1].Value == match.Groups[3].Value)
            return null;

        bool ipFirst = match.Groups[1].Value == "ip";
        var address = ExitPolicy.NormalizeAddress(match.Groups[ipFirst ? 2 : 4].Value);
        var country = ExitPolicy.NormalizeCountry(match.Groups[ipFirst ? 4 : 2].Value);
        return address == null || country == null ? null : new ExitSample(address, country, started);
    }
}
#endif
