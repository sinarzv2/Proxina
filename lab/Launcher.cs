#if !LAB
#error The test controller is for the isolated LAB build only.
#endif
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

static partial class Launcher
{
    const uint CreateSuspended = 0x00000004, ExtendedStartupInfo = 0x00080000;
    const uint ActiveProcessLimit = 0x00000008, KillOnJobClose = 0x00002000;
    const int JobExtendedLimits = 9, JobList = 0x0002000D, ChildProcessPolicy = 0x0002000E;
    const int InsufficientBuffer = 122;
    const uint ChildProcessRestricted = 1, Signaled = 0;
    const string Root = @"C:\ProxinaLab\Runs\" + Pins.Run + @"\";
    const string Image = Root + "Managed.exe";

    [StructLayout(LayoutKind.Sequential)]
    struct BasicLimits
    {
        public long ProcessTime, JobTime;
        public uint Flags;
        public UIntPtr MinWorkingSet, MaxWorkingSet;
        public uint ActiveProcesses;
        public UIntPtr Affinity;
        public uint Priority, Scheduling;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ExtendedLimits
    {
        public BasicLimits Basic;
        public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
        public UIntPtr ProcessMemory, JobMemory, PeakProcessMemory, PeakJobMemory;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo
    {
        public uint Size;
        public IntPtr Reserved, Desktop, Title;
        public uint X, Y, XSize, YSize, XCount, YCount, Fill, Flags;
        public ushort ShowWindow, ReservedSize;
        public IntPtr ReservedBytes, Input, Output, Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfoEx
    {
        public StartupInfo Startup;
        public IntPtr Attributes;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo
    {
        public IntPtr Process, Thread;
        public uint ProcessId, ThreadId;
    }

    [DllImport("kernel32.dll", EntryPoint = "CreateJobObjectW", SetLastError = true)]
    static extern IntPtr CreateJobObject(IntPtr security, IntPtr name);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetInformationJobObject(IntPtr job, int kind, ref ExtendedLimits limits, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool InitializeProcThreadAttributeList(IntPtr list, int count, uint flags, ref IntPtr size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool UpdateProcThreadAttribute(IntPtr list, uint flags, IntPtr key, IntPtr value, IntPtr size,
        IntPtr previous, IntPtr returnedSize);
    [DllImport("kernel32.dll")]
    static extern void DeleteProcThreadAttributeList(IntPtr list);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool CreateProcess(string application, StringBuilder command, IntPtr processSecurity,
        IntPtr threadSecurity, bool inherit, uint flags, IntPtr environment, string directory,
        ref StartupInfoEx startup, out ProcessInfo process);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool IsProcessInJob(IntPtr process, IntPtr job, out bool member);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint ResumeThread(IntPtr thread);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint WaitForSingleObject(IntPtr handle, uint milliseconds);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetExitCodeProcess(IntPtr process, out uint code);
    [DllImport("kernel32.dll")]
    static extern bool CloseHandle(IntPtr handle);

    static void Check(bool success, string operation)
    {
        if (!success) throw new Win32Exception(Marshal.GetLastWin32Error(), operation);
    }

    static void VerifyCoverage()
    {
        // The existing writer verifies guest identity, the pinned image hash and both owned ALE denies.
        var start = new ProcessStartInfo(Path.Combine(Root, "Store.exe"), "verify");
        start.UseShellExecute = false;
        start.CreateNoWindow = true;
        start.RedirectStandardOutput = true;
        using (var verifier = Process.Start(start))
        {
            var drain = verifier.StandardOutput.ReadToEndAsync();
            if (!verifier.WaitForExit(6000))
            {
                verifier.Kill();
                throw new InvalidOperationException("Coverage verification timed out");
            }
            if (verifier.ExitCode != 0 || !drain.Wait(1000))
                throw new InvalidOperationException("Coverage verification failed");
        }
    }

    static ProcessInfo CreateManaged(IntPtr job, bool route)
    {
        IntPtr size = IntPtr.Zero;
        bool sized = InitializeProcThreadAttributeList(IntPtr.Zero, 2, 0, ref size);
        if (sized || Marshal.GetLastWin32Error() != InsufficientBuffer || size == IntPtr.Zero)
            throw new InvalidOperationException("Cannot size the startup attribute list");
        IntPtr list = Marshal.AllocHGlobal(size);
        IntPtr values = IntPtr.Zero;
        bool initialized = false;
        try
        {
            initialized = InitializeProcThreadAttributeList(list, 2, 0, ref size);
            Check(initialized, "InitializeProcThreadAttributeList");
            values = Marshal.AllocHGlobal(IntPtr.Size + sizeof(uint));
            IntPtr childPolicy = IntPtr.Add(values, IntPtr.Size);
            Marshal.WriteIntPtr(values, job);
            Marshal.WriteInt32(childPolicy, (int)ChildProcessRestricted);
            Check(UpdateProcThreadAttribute(list, 0, new IntPtr(JobList), values, new IntPtr(IntPtr.Size),
                IntPtr.Zero, IntPtr.Zero), "Set the startup job");
            Check(UpdateProcThreadAttribute(list, 0, new IntPtr(ChildProcessPolicy), childPolicy,
                new IntPtr(sizeof(uint)), IntPtr.Zero, IntPtr.Zero), "Restrict child creation");
            var startup = new StartupInfoEx
            {
                Startup = new StartupInfo { Size = (uint)Marshal.SizeOf(typeof(StartupInfoEx)) },
                Attributes = list
            };
            ProcessInfo process;
            // Assign during creation so there is no interval with a live process outside the job.
            Check(CreateProcess(Image, new StringBuilder("\"" + Image + "\" 4 38113 " + (route ? "stream" : "local")),
                IntPtr.Zero, IntPtr.Zero, false, CreateSuspended | ExtendedStartupInfo,
                IntPtr.Zero, Root, ref startup, out process), "Create suspended process in the job");
            return process;
        }
        finally
        {
            if (initialized) DeleteProcThreadAttributeList(list);
            Marshal.FreeHGlobal(values);
            Marshal.FreeHGlobal(list);
        }
    }

    static void ReadGate(string expected)
    {
        var input = Task.Run(() => Console.ReadLine());
        if (!input.Wait(10000) || input.Result != expected)
            throw new InvalidOperationException("Missing " + expected);
    }

    static int Run(bool invalidJob, bool route)
    {
        // Verify before creation. Require fresh listener evidence after the process is assigned.
        ReadGate("Ready " + Pins.Run);
        VerifyCoverage();
        IntPtr job = CreateJobObject(IntPtr.Zero, IntPtr.Zero);
        Check(job != IntPtr.Zero, "CreateJobObject");
        var process = new ProcessInfo();
        try
        {
            var limits = new ExtendedLimits
            {
                Basic = new BasicLimits { Flags = ActiveProcessLimit | KillOnJobClose, ActiveProcesses = 1 }
            };
            Check(SetInformationJobObject(job, JobExtendedLimits, ref limits,
                (uint)Marshal.SizeOf(typeof(ExtendedLimits))), "Set job limits");
            process = CreateManaged(invalidJob ? new IntPtr(-1) : job, route);
            bool member;
            Check(IsProcessInJob(process.Process, job, out member), "IsProcessInJob");
            if (!member || invalidJob) throw new InvalidOperationException("Unexpected startup job membership");
            Console.WriteLine("SUSPENDED " + process.ProcessId);
            if (route) return RunRoute(ref job, process);
            ReadGate("Resume " + Pins.Run);
            VerifyCoverage();
            if (ResumeThread(process.Thread) != 1)
                throw new InvalidOperationException("Expected one suspension on the primary thread");
            if (WaitForSingleObject(process.Process, 6000) != Signaled)
                throw new InvalidOperationException("Managed test client did not exit");
            uint code;
            Check(GetExitCodeProcess(process.Process, out code), "GetExitCodeProcess");
            return (int)code;
        }
        finally
        {
            if (job != IntPtr.Zero) CloseHandle(job);
            if (process.Thread != IntPtr.Zero) CloseHandle(process.Thread);
            if (process.Process != IntPtr.Zero) CloseHandle(process.Process);
        }
    }

    static int Main(string[] args)
    {
        try
        {
            if (!Environment.Is64BitProcess || Environment.MachineName != "PX-WFP12" ||
                Environment.GetEnvironmentVariable("PROXINA_RUN") != Pins.Run ||
                !AppDomain.CurrentDomain.BaseDirectory.Equals(Root, StringComparison.OrdinalIgnoreCase) ||
                !Console.IsInputRedirected || args.Length != 1 ||
                (args[0] != "run" && args[0] != "reject-job" && args[0] != "route" && args[0] != "test-route-monitor"))
                throw new InvalidOperationException("Require the isolated launch fixture");
            if (args[0] == "test-route-monitor")
            {
                RouteMonitor.SelfTest();
                return 0;
            }
            return Run(args[0] == "reject-job", args[0] == "route");
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.Message);
            return 1;
        }
    }
}
