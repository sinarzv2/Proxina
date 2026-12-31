#if LAB
using System;
using System.Collections.Generic;

struct AdmissionEvidence
{
    public long ValidationId;
    public DateTimeOffset CheckedAt;
    public DateTimeOffset ExpiresAt;
    public bool DedicatedGatewayVerified;
    public bool GatewayEnforcesPinnedEgress;
    public string ObservedIp;
    public string Country;
    public bool CountryConflict;
}

static class SharedAdmission
{
    // The caller supplies the approved pin from the active validation, separately from the sample.
    public static GuardState Update(GuardState state, DateTimeOffset now, AdmissionEvidence evidence,
        string pinnedIp, bool senderCoverageVerified,
        IEnumerable<string> allowedCountries, IEnumerable<string> deniedCountries)
    {
        var exitApproved = pinnedIp != null &&
            ExitPolicy.Decide(pinnedIp, evidence.ObservedIp, evidence.Country,
                now - evidence.CheckedAt, evidence.ExpiresAt - evidence.CheckedAt,
                allowedCountries, deniedCountries, evidence.CountryConflict) == ExitVerdict.Approved;

        return state.Transition(GuardEvent.Evidence, now,
            new GuardEvidence(evidence.ValidationId, evidence.CheckedAt, evidence.ExpiresAt,
                senderCoverageVerified,
                evidence.DedicatedGatewayVerified && evidence.GatewayEnforcesPinnedEgress,
                exitApproved));
    }
}

static class BrowserAdmission
{
    public static GuardState Update(GuardState state, DateTimeOffset now, AdmissionEvidence evidence,
        string pinnedIp, bool processIsolationVerified, bool helpersProtected,
        IEnumerable<string> allowedCountries, IEnumerable<string> deniedCountries)
    {
        return SharedAdmission.Update(state, now, evidence, pinnedIp, processIsolationVerified && helpersProtected,
            allowedCountries, deniedCountries);
    }
}

static class BrowserAdmissionTests
{
    static readonly DateTimeOffset Start = new DateTimeOffset(2000, 1, 1, 0, 0, 0, TimeSpan.Zero);
    static readonly DateTimeOffset Now = Start.AddSeconds(2);
    const string ApprovedPin = "192.0.2.10";
    // IR is in both lists to verify that the injected deny takes precedence.
    static readonly string[] Allowed = { "US", "IR" };
    static readonly string[] Denied = { "IR" };

    static GuardState Update(string client, GuardState state, AdmissionEvidence evidence,
        string pinnedIp, bool isolation, bool helpers)
    {
        return client == "Browser"
            ? BrowserAdmission.Update(state, Now, evidence, pinnedIp, isolation, helpers, Allowed, Denied)
            : SharedAdmission.Update(state, Now, evidence, pinnedIp, true, Allowed, Denied);
    }

    static void Check(string name, AdmissionEvidence evidence, bool expected,
        bool isolation = true, bool helpers = true, string pinnedIp = ApprovedPin)
    {
        foreach (var client in new[] { "Desktop", "CLI", "Browser" })
        {
            var checking = GuardState.Initial.Transition(GuardEvent.Revalidate, Start);
            var ready = Update(client, checking, ApprovedEvidence(1), ApprovedPin, true, true);
            var expectedAdmission = expected && (client != "Browser" || (isolation && helpers));
            var first = Update(client, checking, evidence, pinnedIp, isolation, helpers);
            var updated = Update(client, ready, evidence, pinnedIp, isolation, helpers);
            var expectedPhase = expectedAdmission ? GuardPhase.Ready : GuardPhase.Fault;
            if (ready.Phase != GuardPhase.Ready || first.Phase != expectedPhase || updated.Phase != expectedPhase ||
                first.CanAdmit(Now) != expectedAdmission || updated.CanAdmit(Now) != expectedAdmission)
                throw new InvalidOperationException(client + " " + name + " admission mismatch");

            if (!expectedAdmission)
            {
                var retry = Update(client, updated, ApprovedEvidence(2), ApprovedPin, true, true);
                if (retry.Phase != GuardPhase.Fault || retry.CanAdmit(Now))
                    throw new InvalidOperationException(client + " " + name + " reopened without revalidation");
            }
        }
        Console.WriteLine("PASS Desktop, CLI and Browser " + name);
    }

    static AdmissionEvidence ApprovedEvidence(int second)
    {
        return new AdmissionEvidence
        {
            ValidationId = 1,
            CheckedAt = Start.AddSeconds(second),
            ExpiresAt = Start.AddSeconds(5),
            DedicatedGatewayVerified = true,
            GatewayEnforcesPinnedEgress = true,
            ObservedIp = ApprovedPin,
            Country = "US"
        };
    }

    static int Main(string[] args)
    {
        if (args.Length != 0)
            return 2;

        var approved = ApprovedEvidence(2);
        Check("approved pinned egress", approved, true);
        Check("browser process isolation required", approved, true, isolation: false);
        Check("browser helper protection required", approved, true, helpers: false);
        Check("missing approved pin", approved, false, pinnedIp: null);

        var sample = approved;
        sample.Country = "IR";
        Check("denied country IR", sample, false);
        sample = approved;
        sample.ObservedIp = null;
        Check("unavailable egress evidence", sample, false);
        sample = approved;
        sample.CountryConflict = true;
        Check("conflicting egress evidence", sample, false);
        sample = approved;
        sample.DedicatedGatewayVerified = false;
        Check("unverified dedicated gateway", sample, false);
        sample = approved;
        sample.GatewayEnforcesPinnedEgress = false;
        Check("missing gateway enforcement", sample, false);
        sample = approved;
        sample.ObservedIp = "192.0.2.11";
        Check("changed egress IP", sample, false);
        sample = approved;
        sample.ExpiresAt = Now;
        Check("expired egress evidence", sample, false);
        sample = approved;
        sample.ValidationId = 2;
        Check("wrong validation generation", sample, false);
        return 0;
    }
}
#endif
