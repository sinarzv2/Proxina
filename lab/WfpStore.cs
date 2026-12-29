#if !LAB
#error This file is for the isolated LAB build only.
#endif
using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
#if !CLIENT
using System.Management;
#endif
using System.Runtime.InteropServices;
using System.Diagnostics;
using System.Security.Cryptography;

[assembly:DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

#if CLIENT
// The two lab clients have distinct image paths and can only dial loopback.
class Client {
    static int Main(string[] args) {
        if (args.Length != 2 || (args[0] != "4" && args[0] != "6")) return 2;
        var ip = args[0] == "4" ? IPAddress.Loopback : IPAddress.IPv6Loopback;
        using (var c = new TcpClient(ip.AddressFamily)) {
            try { c.Connect(ip, int.Parse(args[1])); }
            catch (SocketException e) { return e.ErrorCode; }
            c.GetStream().WriteByte(42);
            return 0;
        }
    }
}
#else
// Pins is generated in the verified guest. No machine identifiers are shipped.
sealed class WfpStore : IFilterStore, IDisposable {
    const string Lib = "fwpuclnt.dll";
    const uint Persistent = 1, Block = 0x1001, BlobType = 12, NotFound = 0x80320003;
    static readonly Guid App = new Guid("d78e1e87-8644-4ea5-9437-d809ecefc971");
    static readonly Guid[] Layers = {
        new Guid("c38d57d1-05a7-4c33-904f-7fbceee60e82"),
        new Guid("4a72393b-319f-44bc-84c3-ba54dcb3b6b4")
    };
    static readonly Guid[] Keys = {new Guid(Pins.V4), new Guid(Pins.V6)};
    static readonly Guid ProviderId = new Guid(Pins.Provider), SubId = new Guid(Pins.Sub);
    const string Root = @"C:\ProxinaLab\Runs\" + Pins.Run + @"\";
    const string Target = Root + "Managed.exe";
    IntPtr engine, app, owner, condition;
    bool active;
    readonly FilterPlan scope = new FilterPlan(new[]{Target}, IPAddress.Loopback, 1);

    // Native x64 layouts from fwpmtypes.h. Context is a 16-byte union
    // represented by two 8-byte members. All pointer storage lasts through Add.
    [StructLayout(LayoutKind.Sequential)] struct Blob { public uint Size; public IntPtr Data; }
    [StructLayout(LayoutKind.Sequential)] struct Display { public IntPtr Name, Description; }
    [StructLayout(LayoutKind.Sequential)] struct Value { public uint Type; public IntPtr Pointer; }
    [StructLayout(LayoutKind.Sequential)] struct Provider {
        public Guid Key; public Display Display; public uint Flags; public Blob Data; public IntPtr Service;
    }
    [StructLayout(LayoutKind.Sequential)] struct Sub {
        public Guid Key; public Display Display; public ushort Flags; public IntPtr Owner; public Blob Data; public ushort Weight;
    }
    [StructLayout(LayoutKind.Sequential)] struct Condition {
        public Guid Key; public uint Match; public Value Value;
    }
    [StructLayout(LayoutKind.Sequential)] struct Filter {
        public Guid Key; public Display Display; public uint Flags; public IntPtr Owner; public Blob Data;
        public Guid Layer, SubLayer; public Value Weight; public uint Count; public IntPtr Conditions;
        public uint Action; public Guid ActionKey; public ulong ContextLow, ContextHigh;
        public IntPtr Reserved; public ulong Id; public Value Effective;
    }
    [DllImport(Lib)] static extern uint FwpmEngineOpen0(IntPtr local,uint auth,IntPtr identity,IntPtr session,out IntPtr engine);
    [DllImport(Lib)] static extern uint FwpmEngineClose0(IntPtr engine);
    [DllImport(Lib)] static extern uint FwpmTransactionBegin0(IntPtr engine,uint flags);
    [DllImport(Lib)] static extern uint FwpmTransactionCommit0(IntPtr engine);
    [DllImport(Lib)] static extern uint FwpmTransactionAbort0(IntPtr engine);
    [DllImport(Lib,CharSet=CharSet.Unicode,ExactSpelling=true)] static extern uint FwpmGetAppIdFromFileName0(string path,out IntPtr blob);
    [DllImport(Lib)] static extern void FwpmFreeMemory0(ref IntPtr p);
    [DllImport(Lib)] static extern uint FwpmProviderAdd0(IntPtr e,ref Provider p,IntPtr sd);
    [DllImport(Lib)] static extern uint FwpmSubLayerAdd0(IntPtr e,ref Sub s,IntPtr sd);
    [DllImport(Lib)] static extern uint FwpmFilterAdd0(IntPtr e,ref Filter f,IntPtr sd,out ulong id);
    [DllImport(Lib)] static extern uint FwpmFilterGetByKey0(IntPtr e,ref Guid key,out IntPtr f);
    [DllImport(Lib)] static extern uint FwpmFilterDeleteByKey0(IntPtr e,ref Guid key);
    [DllImport(Lib)] static extern uint FwpmSubLayerDeleteByKey0(IntPtr e,ref Guid key);
    [DllImport(Lib)] static extern uint FwpmProviderDeleteByKey0(IntPtr e,ref Guid key);

    static void Check(uint code) {
        if (code != 0) throw new InvalidOperationException("WFP 0x"+code.ToString("X8"));
    }
    static void Require(bool ok) {
        if (!ok) throw new InvalidOperationException("Lab scope, layout or ownership mismatch");
    }
    static T Read<T>(IntPtr p) { return (T)Marshal.PtrToStructure(p,typeof(T)); }
    static void Guard() {
        Require(Environment.Is64BitProcess && Environment.MachineName == "PX-WFP12" &&
            Environment.GetEnvironmentVariable("PROXINA_RUN") == Pins.Run &&
            AppDomain.CurrentDomain.BaseDirectory.Equals(Root,StringComparison.OrdinalIgnoreCase));
        using (var search = new ManagementObjectSearcher("SELECT UUID FROM Win32_ComputerSystemProduct"))
        using (var rows = search.Get())
            Require(rows.Cast<ManagementObject>().Single()["UUID"].ToString().Equals(Pins.Uuid,StringComparison.OrdinalIgnoreCase));
        var nics=NetworkInterface.GetAllNetworkInterfaces();
        Require(nics.Any(n=>n.GetPhysicalAddress().ToString()==Pins.Mac) &&
                !nics.Any(n=>n.GetIPProperties().GatewayAddresses.Count>0));
        using (var h=SHA256.Create())
            Require(BitConverter.ToString(h.ComputeHash(File.ReadAllBytes(Target))).Replace("-","")==Pins.Hash);
        Require(Marshal.SizeOf(typeof(Filter))==200 && Marshal.SizeOf(typeof(Condition))==40 &&
                Marshal.SizeOf(typeof(Provider))==64 && Marshal.SizeOf(typeof(Sub))==72);
    }
    void Open() {
        Guard();
        Check(FwpmEngineOpen0(IntPtr.Zero,10,IntPtr.Zero,IntPtr.Zero,out engine));
        Check(FwpmGetAppIdFromFileName0(Target,out app));
        Require(Read<Blob>(app).Size>0);
        owner=Marshal.AllocHGlobal(16);
        Marshal.StructureToPtr(ProviderId,owner,false);
        condition=Marshal.AllocHGlobal(40);
        Marshal.StructureToPtr(new Condition{Key=App,Value=new Value{Type=BlobType,Pointer=app}},condition,false);
    }
    public void Begin() {
        Guard();
        Check(FwpmTransactionBegin0(engine,0));
        active=true;
    }
    public void Commit() { Guard(); Check(FwpmTransactionCommit0(engine)); active=false; }
    public void Abort() { if(active){ Check(FwpmTransactionAbort0(engine)); active=false; } }
    IntPtr label;
    Display Title {get {return new Display{Name=label};}}
    void CreateGroup() {
        Require(active);
        var p=new Provider{Key=ProviderId,Display=Title,Flags=Persistent};
        Check(FwpmProviderAdd0(engine,ref p,IntPtr.Zero));
        var s=new Sub{Key=SubId,Display=Title,Flags=1,Owner=owner,Weight=0x5000};
        Check(FwpmSubLayerAdd0(engine,ref s,IntPtr.Zero));
    }
    public Guid Add(ConnectLayer layer,FilterPlan plan) {
        // Step 12 is deny-only. Never accept arbitrary plans or executable paths.
        Require(active && Object.ReferenceEquals(plan,scope));
        int i=(int)layer;
        var f=new Filter{Key=Keys[i],Display=Title,Flags=Persistent,Owner=owner,
            Layer=Layers[i],SubLayer=SubId,Weight=new Value{Type=1,Pointer=new IntPtr(8)},
            Count=1,Conditions=condition,Action=Block};
        ulong runtime;
        Check(FwpmFilterAdd0(engine,ref f,IntPtr.Zero,out runtime));
        Console.WriteLine("Staged {0} {1} {2}",layer,f.Key,runtime);
        return f.Key;
    }
    static byte[] Bytes(IntPtr p) {
        var b=Read<Blob>(p);
        Require(b.Size>0 && b.Size<=65536);
        var data=new byte[b.Size];
        Marshal.Copy(b.Data,data,0,data.Length);
        return data;
    }
    bool Owned(int i) {
        IntPtr ptr;
        Guid key=Keys[i];
        uint result=FwpmFilterGetByKey0(engine,ref key,out ptr);
        if(result==NotFound)return false;
        Check(result);
        try {
            var f=Read<Filter>(ptr);
            Require(f.Key==key && f.Owner!=IntPtr.Zero && Read<Guid>(f.Owner)==ProviderId &&
                f.SubLayer==SubId && f.Layer==Layers[i] && f.Action==Block && f.Count==1 &&
                (f.Flags & Persistent)!=0 && f.Conditions!=IntPtr.Zero);
            var c=Read<Condition>(f.Conditions);
            Require(c.Key==App && c.Match==0 && c.Value.Type==BlobType && Bytes(app).SequenceEqual(Bytes(c.Value.Pointer)));
            Console.WriteLine("Verified {0} {1}",key,f.Id);
            return true;
        } finally { FwpmFreeMemory0(ref ptr); }
    }
    public void Remove(Guid key) {
        int i=Array.IndexOf(Keys,key);
        Require(active && i>=0 && Owned(i));
        Check(FwpmFilterDeleteByKey0(engine,ref key));
    }
    void Run(string mode) {
        Open();
        label=Marshal.StringToHGlobalUni("Proxina isolated lab "+Pins.Run);
        if(mode=="verify" || mode=="absent") {
            Require(Owned(0)==(mode=="verify") && Owned(1)==(mode=="verify"));
            return;
        }
        Begin();
        try {
            bool first=Owned(0),second=Owned(1);
            Require(first==second);
            if(mode=="remove") {
                if(first) {
                    Remove(Keys[0]); Remove(Keys[1]);
                    Guid s=SubId,p=ProviderId;
                    Check(FwpmSubLayerDeleteByKey0(engine,ref s));
                    Check(FwpmProviderDeleteByKey0(engine,ref p));
                }
            } else if(!first) {
                CreateGroup();
                Add(ConnectLayer.AleAuthConnectV4,scope);
                if(mode=="abort"){ Abort(); return; }
                Add(ConnectLayer.AleAuthConnectV6,scope);
            } else Require(mode=="apply");
            Commit();
        } catch { Abort(); throw; }
    }
    public void Dispose() {
        if(engine!=IntPtr.Zero) FwpmEngineClose0(engine);
        if(app!=IntPtr.Zero) FwpmFreeMemory0(ref app);
        Marshal.FreeHGlobal(label); Marshal.FreeHGlobal(condition); Marshal.FreeHGlobal(owner);
    }
    static int Main(string[] args) {
        try {
            Require(args.Length==1 && new[]{"apply","abort","remove","verify","absent"}.Contains(args[0]));
            Guard();
            using(var store=new WfpStore())store.Run(args[0]);
            return 0;
        } catch(Exception e){Console.Error.WriteLine(e.Message);return 1;}
    }
}
#endif
