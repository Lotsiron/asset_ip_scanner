using System.Text.Json.Serialization;

namespace MTMNetworkScanner.Models;

/// <summary>
/// Data Transfer Object representing an agentless network asset discovered via SNMP.
/// Matches the Next.js ITAM Reconciliation Engine (Tier 2) ingestion schema.
/// </summary>
public sealed class NetworkAssetDto
{
    [JsonPropertyName("macAddress")]
    public string? MacAddress { get; set; }

    [JsonPropertyName("assetTag")]
    public string? AssetTag { get; set; }

    [JsonPropertyName("serialNumber")]
    public string? SerialNumber { get; set; }

    [JsonPropertyName("hostname")]
    public string? Hostname { get; set; }

    [JsonPropertyName("name")]
    public string? Name { get; set; }

    [JsonPropertyName("ipAddress")]
    public string? IpAddress { get; set; }

    [JsonPropertyName("manufacturer")]
    public string? Manufacturer { get; set; }

    [JsonPropertyName("modelNumber")]
    public string? ModelNumber { get; set; }

    [JsonPropertyName("deviceType")]
    public string? DeviceType { get; set; }

    [JsonPropertyName("sourceTier")]
    public int SourceTier { get; set; } = 2;

    [JsonPropertyName("sysDescr")]
    public string? SysDescr { get; set; }

    [JsonPropertyName("customData")]
    public Dictionary<string, object?> CustomData { get; set; } = new(StringComparer.OrdinalIgnoreCase);
}
