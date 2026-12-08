using System.Net;
using MTMNetworkScanner.Models;

namespace MTMNetworkScanner.Services;

/// <summary>
/// Service responsible for scanning target IP addresses using SNMP v2c/v1.
/// </summary>
public interface ISnmpScanner
{
    /// <summary>
    /// Executes a sweep across all configured target IP ranges and returns discovered devices.
    /// </summary>
    Task<List<NetworkAssetDto>> ScanAllAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Probes and scans a single IP address. Returns null if device has no SNMP or fails auth.
    /// </summary>
    Task<NetworkAssetDto?> ScanDeviceAsync(IPAddress ipAddress, CancellationToken cancellationToken = default);
}
