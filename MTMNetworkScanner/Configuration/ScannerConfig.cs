namespace MTMNetworkScanner.Configuration;

/// <summary>
/// Strongly-typed configuration options for MTMNetworkScanner.
/// Maps to the "ScannerConfig" section in appsettings.json.
/// </summary>
public sealed class ScannerConfig
{
    public const string SectionName = "ScannerConfig";

    /// <summary>
    /// The target Next.js API endpoint (e.g., http://localhost:3000/api/agent/sync).
    /// </summary>
    public string ServerUrl { get; set; } = "http://localhost:3000/api/agent/sync";

    /// <summary>
    /// Secret API Key sent in the X-Agent-Key header.
    /// </summary>
    public string ApiKey { get; set; } = "mtm-secret-agent-key-2026";

    /// <summary>
    /// Periodic delay between network scan cycles in hours.
    /// </summary>
    public int ScanIntervalHours { get; set; } = 12;

    /// <summary>
    /// List of target IP ranges or single IPs (e.g., "172.16.10.1-172.16.10.254", "172.16.20.1-172.16.20.50").
    /// </summary>
    public List<string> TargetIpRanges { get; set; } = [];

    /// <summary>
    /// Ordered list of SNMP community strings to attempt (e.g., ["public", "mtm-snmp-read"]).
    /// </summary>
    public List<string> CommunityStrings { get; set; } = ["public", "mtm-snmp-read"];

    /// <summary>
    /// UDP port for SNMP communication (default 161).
    /// </summary>
    public int SnmpPort { get; set; } = 161;

    /// <summary>
    /// Timeout in milliseconds per SNMP request attempt (default 2000 ms).
    /// </summary>
    public int TimeoutMs { get; set; } = 2000;

    /// <summary>
    /// Number of retries per request if no response received (default 1 retry).
    /// </summary>
    public int Retries { get; set; } = 1;

    /// <summary>
    /// Maximum concurrent IP sweep tasks (default 30).
    /// </summary>
    public int MaxDegreeOfParallelism { get; set; } = 30;

    /// <summary>
    /// ITAM Source Tier. Network Scanner is Tier 2 (agentless infrastructure discovery).
    /// </summary>
    public int SourceTier { get; set; } = 2;

    /// <summary>
    /// Relative or absolute path to the GLPI sysobject.ids hardware mapping file (default: "sysobject.ids").
    /// </summary>
    public string SysObjectDictionaryPath { get; set; } = "sysobject.ids";
}
