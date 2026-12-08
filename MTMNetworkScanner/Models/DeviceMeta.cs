namespace MTMNetworkScanner.Models;

/// <summary>
/// Device metadata resolved from the GLPI sysobject.ids dictionary.
/// </summary>
public sealed class DeviceMeta
{
    /// <summary>
    /// Matched OID prefix (relative to enterprise root 1.3.6.1.4.1).
    /// </summary>
    public string OidPrefix { get; init; } = string.Empty;

    /// <summary>
    /// Hardware manufacturer / vendor (e.g., "Cisco", "Kyocera", "Fortinet").
    /// </summary>
    public string Vendor { get; init; } = string.Empty;

    /// <summary>
    /// Raw GLPI device category (e.g., "NETWORKING", "PRINTER", "STORAGE", "POWER").
    /// </summary>
    public string? RawType { get; init; }

    /// <summary>
    /// Normalized ITAM device category (e.g., "Switch / Router", "Network Printer", "IP Security Camera").
    /// </summary>
    public string? DeviceType { get; init; }

    /// <summary>
    /// Specific model name if cataloged (e.g., "Catalyst 3750-24/48", "Fortigate 60").
    /// </summary>
    public string? Model { get; init; }
}
