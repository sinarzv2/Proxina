#if !LAB
#error Route monitoring is for the isolated LAB build only.
#endif
using System;
using System.Diagnostics;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Threading.Tasks;

// One instance per launch. Evidence uses the controller's monotonic clock.
sealed class RouteMonitor
{
    public const int PollMilliseconds = 25;
    public const int SampleLifetimeMilliseconds = 1000;

    readonly object gate = new object();
    readonly string expectedExit;
    readonly long startedAt = Stopwatch.GetTimestamp();
    long sampledAt;
    bool hasSample;
    bool admitted;
    string failure;
    public long FailureAt { get; private set; }

    public RouteMonitor(string expectedExit)
    {
        if (String.IsNullOrEmpty(expectedExit)) throw new ArgumentException("Missing approved synthetic exit");
        this.expectedExit = expectedExit;
    }

    // The sample producer supplies its original observation time in this clock domain.
    public void Observe(string exit, long observedAt)
    {
        lock (gate)
        {
            long now = Stopwatch.GetTimestamp();
            CheckExpiry(now);
            if (failure != null) return;
            if (!String.Equals(exit, expectedExit, StringComparison.Ordinal))
            {
                Revoke(String.IsNullOrEmpty(exit) ? "check-failed" : "exit-changed");
                return;
            }
            if (observedAt < startedAt || observedAt > now || Expired(now, observedAt) || (hasSample && observedAt <= sampledAt))
            {
                Revoke("invalid-sample");
                return;
            }
            sampledAt = observedAt;
            hasSample = true;
        }
    }

    public void Revoke(string reason)
    {
        lock (gate)
        {
            if (failure == null)
            {
                FailureAt = Stopwatch.GetTimestamp();
                failure = String.IsNullOrEmpty(reason) ? "check-failed" : reason;
            }
        }
    }

    public bool TryAdmit(Action resume)
    {
        lock (gate)
        {
            CheckExpiry(Stopwatch.GetTimestamp());
            if (failure != null || !hasSample || admitted) return false;
            try { resume(); }
            catch { Revoke("check-failed"); throw; }
            admitted = failure == null;
            return admitted;
        }
    }

    // The caller must bound the duration of a dispatch. Revocation serializes with
    // dispatch, so bytes already handed to the OS can still arrive at the receiver.
    public bool TryDispatch(Action send)
    {
        lock (gate)
        {
            CheckExpiry(Stopwatch.GetTimestamp());
            if (failure != null || !admitted) return false;
            try { send(); }
            catch { Revoke("check-failed"); throw; }
            return failure == null;
        }
    }

    public string Check()
    {
        lock (gate)
        {
            CheckExpiry(Stopwatch.GetTimestamp());
            return failure;
        }
    }

    static bool Expired(long now, long observedAt)
    {
        return now - observedAt >= Stopwatch.Frequency * SampleLifetimeMilliseconds / 1000;
    }

    void CheckExpiry(long now)
    {
        if (failure == null && hasSample && Expired(now, sampledAt)) Revoke("sample-expired");
    }

    public static void SelfTest()
    {
        const string exit = "synthetic-exit";
        Action unexpected = () => { throw new InvalidOperationException("Unexpected route dispatch"); };
        var monitor = new RouteMonitor(exit);
        if (monitor.TryAdmit(unexpected)) throw new InvalidOperationException("Admission without a sample");
        monitor.Observe(exit, Stopwatch.GetTimestamp());
        if (!monitor.TryAdmit(() => { }) || !monitor.TryDispatch(() => { }))
            throw new InvalidOperationException("Fresh session failed to dispatch");

        Parallel.Invoke(() => monitor.Revoke("network-changed"), () => monitor.Revoke("listener-lost"),
            () => monitor.Observe("other-exit", Stopwatch.GetTimestamp()),
            () => monitor.Observe(null, Stopwatch.GetTimestamp()));
        string first = monitor.Check();
        monitor.Observe(exit, Stopwatch.GetTimestamp());
        if (first == null || monitor.Check() != first || monitor.TryDispatch(unexpected) || monitor.TryAdmit(unexpected))
            throw new InvalidOperationException("Racing failures did not permanently close the session");

        var stale = new RouteMonitor(exit);
        stale.Observe(exit, Stopwatch.GetTimestamp() - Stopwatch.Frequency);
        if (stale.Check() != "invalid-sample" || stale.TryAdmit(unexpected))
            throw new InvalidOperationException("Stale evidence was accepted");

        var freshSession = new RouteMonitor(exit);
        freshSession.Observe(exit, Stopwatch.GetTimestamp());
        if (!freshSession.TryAdmit(() => { })) throw new InvalidOperationException("Fresh session was rejected");
        Console.WriteLine("PASS route admission, concurrent failures, stale sample and explicit fresh session");
    }
}

static partial class Launcher
{
    static int RunRoute(ref IntPtr job, ProcessInfo process)
    {
        var monitor = new RouteMonitor("synthetic-exit");
        var listener = new TcpListener(IPAddress.Loopback, 38113) { ExclusiveAddressUse = true };
        NetworkAddressChangedEventHandler address = (sender, args) => monitor.Revoke("network-changed");
        NetworkAvailabilityChangedEventHandler availability = (sender, args) => monitor.Revoke("network-changed");
        using (var store = new WfpStore())
        {
            try
            {
                NetworkChange.NetworkAddressChanged += address;
                NetworkChange.NetworkAvailabilityChanged += availability;
                listener.Start();
                store.OpenLease();
                store.Grant(listener, false);
                Console.WriteLine("ROUTE-BOUND");
                var sample = Task.Run(() => Console.ReadLine());
                if (!sample.Wait(3000)) monitor.Revoke("check-failed");
                else ApplyRouteInput(monitor, sample.Result);
                // The sample wait may outlive the coverage verified at grant time.
                if (!listener.Server.IsBound || !store.HasCoverage()) monitor.Revoke("check-failed");
                if (!monitor.TryAdmit(() =>
                {
                    if (ResumeThread(process.Thread) != 1)
                        throw new InvalidOperationException("Expected one suspension on the primary thread");
                })) throw new InvalidOperationException("Route admission rejected: " + monitor.Check());
                PumpRoute(monitor, listener, store, process);
            }
            finally
            {
                monitor.Revoke("session-ended");
                try { store.CloseLease(); }
                finally
                {
                    NetworkChange.NetworkAddressChanged -= address;
                    NetworkChange.NetworkAvailabilityChanged -= availability;
                    Check(CloseHandle(job), "Close managed job");
                    job = IntPtr.Zero;
                }
            }
            // Hold the exclusive binding until the dynamic permit has been closed.
            listener.Stop();
        }
        if (WaitForSingleObject(process.Process, 3000) != Signaled)
            throw new InvalidOperationException("Managed job survived route revocation");
        Console.WriteLine("REVOKED {0} {1} {2}", monitor.Check(), monitor.FailureAt, Stopwatch.GetTimestamp());
        return 0;
    }

    static void PumpRoute(RouteMonitor monitor, TcpListener listener, WfpStore store, ProcessInfo process)
    {
        var input = Task.Run(() => Console.ReadLine());
        TcpClient source = null;
        TcpClient sink = null;
        long nextCoverageCheck = 0;
        try
        {
            while (monitor.Check() == null)
            {
                if (input.IsCompleted)
                {
                    ApplyRouteInput(monitor, input.Result);
                    if (monitor.Check() != null) break;
                    input = Task.Run(() => Console.ReadLine());
                }
                long now = Stopwatch.GetTimestamp();
                if (!listener.Server.IsBound) { monitor.Revoke("listener-lost"); break; }
                if (now >= nextCoverageCheck)
                {
                    if (!store.HasCoverage()) { monitor.Revoke("check-failed"); break; }
                    nextCoverageCheck = now + Stopwatch.Frequency / 10;
                }
                const uint WaitTimeout = 258;
                if (WaitForSingleObject(process.Process, 0) != WaitTimeout)
                {
                    monitor.Revoke("managed-exited");
                    break;
                }
                if (source == null && listener.Pending())
                {
                    source = listener.AcceptTcpClient();
                    sink = new TcpClient(AddressFamily.InterNetwork) { NoDelay = true, SendTimeout = 100 };
                    if (!sink.ConnectAsync(IPAddress.Loopback, 38114).Wait(100))
                    {
                        monitor.Revoke("check-failed");
                        break;
                    }
                }
                if (source != null && source.Client.Poll(RouteMonitor.PollMilliseconds * 1000, SelectMode.SelectRead))
                {
                    if (source.Available == 0) { monitor.Revoke("check-failed"); break; }
                    int value = source.GetStream().ReadByte();
                    if (value < 0 || !monitor.TryDispatch(() => sink.GetStream().WriteByte((byte)value))) break;
                }
                else if (source == null) input.Wait(RouteMonitor.PollMilliseconds);
            }
        }
        catch (Exception)
        {
            monitor.Revoke("check-failed");
            throw;
        }
        finally
        {
            monitor.Revoke("session-ended");
            if (source != null) source.Close();
            if (sink != null) sink.Close();
        }
    }

    static void ApplyRouteInput(RouteMonitor monitor, string line)
    {
        if (line == "race")
        {
            Parallel.Invoke(() => monitor.Revoke("network-changed"), () => monitor.Revoke("listener-lost"),
                () => monitor.Observe("other-exit", Stopwatch.GetTimestamp()), () => monitor.Revoke("check-failed"));
            return;
        }
        if (line == "network-change") { monitor.Revoke("network-changed"); return; }
        if (line == "listener-loss") { monitor.Revoke("listener-lost"); return; }
        var fields = (line ?? "").Split(' ');
        long observedAt;
        if (fields.Length != 3 || fields[0] != "sample" || !Int64.TryParse(fields[2], out observedAt))
            monitor.Revoke("check-failed");
        else monitor.Observe(fields[1], observedAt);
    }
}
