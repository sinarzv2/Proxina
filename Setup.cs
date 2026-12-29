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

    private static string NormalizeCountry(string value)
    {
        var country = (value ?? "").Trim();
        return Regex.IsMatch(country, @"\A[A-Za-z]{2}\z") ? country.ToUpperInvariant() : null;
    }

    private static IPAddress NormalizeAddress(string value)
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
