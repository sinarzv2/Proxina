using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;

enum ConnectLayer { AleAuthConnectV4, AleAuthConnectV6 }
enum FilterDecision { OutsideScope, Deny, Permit }

sealed class FilterPlan
{
    private readonly HashSet<string> executables;
    private readonly IPAddress proxyAddress;
    private readonly int proxyPort;
    private readonly ConnectLayer proxyLayer;

    // Executable identities are canonical Windows paths supplied by the caller.
    // Register the protected executables and their helpers in the same scope.
    public FilterPlan(IEnumerable<string> executablePaths, IPAddress proxyAddress, int proxyPort)
    {
        if (proxyAddress == null || !IPAddress.IsLoopback(proxyAddress) ||
            proxyAddress.IsIPv4MappedToIPv6 ||
            (proxyAddress.AddressFamily == AddressFamily.InterNetworkV6 && proxyAddress.ScopeId != 0))
            throw new ArgumentException("Expected a loopback proxy address.", "proxyAddress");
        if (proxyPort < 1 || proxyPort > IPEndPoint.MaxPort)
            throw new ArgumentOutOfRangeException("proxyPort");

        executables = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var executable in executablePaths)
        {
            if (String.IsNullOrWhiteSpace(executable))
                throw new ArgumentException("Expected an executable identity.", "executablePaths");
            executables.Add(executable);
        }

        this.proxyAddress = new IPAddress(proxyAddress.GetAddressBytes());
        this.proxyPort = proxyPort;
        proxyLayer = proxyAddress.AddressFamily == AddressFamily.InterNetwork
            ? ConnectLayer.AleAuthConnectV4 : ConnectLayer.AleAuthConnectV6;
    }

    public FilterDecision Evaluate(string executable, ConnectLayer layer, ProtocolType protocol,
        IPAddress destination, int port)
    {
        if (!executables.Contains(executable))
            return FilterDecision.OutsideScope;

        return layer == proxyLayer && protocol == ProtocolType.Tcp &&
            proxyAddress.Equals(destination) && port == proxyPort
            ? FilterDecision.Permit : FilterDecision.Deny;
    }
}
