using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Models;

namespace MTMNetworkScanner.Services;

/// <summary>
/// GLPI-style device identification engine. Loads sysobject.ids on startup
/// and executes high-speed Longest-Prefix Matching over SNMP sysObjectID strings.
/// </summary>
public sealed class SysObjectDictionary : ISysObjectDictionary
{
    private const string EnterpriseRoot = "1.3.6.1.4.1.";

    private readonly ILogger<SysObjectDictionary> _logger;
    private readonly ScannerConfig _config;

    // Radix / Token Trie for Longest-Prefix Matching
    private readonly OidTrieNode _root = new();

    // Direct lookup dictionary for exact match shortcuts
    private readonly Dictionary<string, DeviceMeta> _exactMap = new(StringComparer.OrdinalIgnoreCase);

    public int Count => _exactMap.Count;

    public SysObjectDictionary(ILogger<SysObjectDictionary> logger, IOptions<ScannerConfig> config)
    {
        _logger = logger;
        _config = config.Value;

        LoadDictionary();
    }

    /// <inheritdoc />
    public DeviceMeta? LookupDevice(string? rawOid)
    {
        if (string.IsNullOrWhiteSpace(rawOid))
            return null;

        var normalized = NormalizeEnterpriseOid(rawOid);
        if (string.IsNullOrEmpty(normalized))
            return null;

        // 1. Check exact map first (fastest O(1) path)
        if (_exactMap.TryGetValue(normalized, out var exact))
        {
            return exact;
        }

        // 2. Longest-Prefix Matching via sub-identifier Trie traversal
        var tokens = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var current = _root;
        DeviceMeta? bestMatch = null;

        foreach (var token in tokens)
        {
            if (!current.Children.TryGetValue(token, out var next))
            {
                break;
            }
            current = next;
            if (current.Meta != null)
            {
                bestMatch = current.Meta;
            }
        }

        return bestMatch;
    }

    /// <summary>
    /// Strips leading dot and standard enterprise root (1.3.6.1.4.1.) to obtain
    /// the relative enterprise identifier (e.g. "1347.41" or "9.1.516").
    /// </summary>
    public static string NormalizeEnterpriseOid(string? rawOid)
    {
        if (string.IsNullOrWhiteSpace(rawOid))
            return string.Empty;

        var cleaned = rawOid.Trim().TrimStart('.');

        if (cleaned.StartsWith(EnterpriseRoot, StringComparison.OrdinalIgnoreCase))
        {
            cleaned = cleaned[EnterpriseRoot.Length..];
        }

        return cleaned.Trim('.');
    }

    /// <summary>
    /// Maps GLPI / FusionInventory category tags to ITAM UI categories.
    /// </summary>
    public static string MapGlpiType(string? glpiType)
    {
        if (string.IsNullOrWhiteSpace(glpiType))
            return "Network Infrastructure";

        return glpiType.Trim().ToUpperInvariant() switch
        {
            "NETWORKING" => "Switch / Router",
            "PRINTER" => "Network Printer",
            "VIDEO" => "IP Security Camera",
            "STORAGE" => "Network Storage (NAS/SAN)",
            "POWER" => "Power Device (UPS/PDU)",
            "COMPUTER" => "Server / Host",
            "PHONE" => "VoIP Phone",
            "KVM" => "KVM Switch",
            _ => glpiType.Trim()
        };
    }

    private void LoadDictionary()
    {
        var filePath = ResolveDictionaryPath();
        if (filePath == null || !File.Exists(filePath))
        {
            _logger.LogWarning("GLPI sysobject.ids dictionary file was not found. Checked default application paths. " +
                               "Device identification will fall back to sysDescr regex parsing.");
            return;
        }

        var loadedCount = 0;
        try
        {
            _logger.LogInformation("Loading GLPI hardware dictionary from: {Path}...", filePath);

            foreach (var rawLine in File.ReadLines(filePath))
            {
                var line = rawLine.Trim();
                if (string.IsNullOrWhiteSpace(line) || line.StartsWith('#'))
                    continue;

                // Typical GLPI format: ID \t Vendor \t Type [\t Model [\t Module]]
                string[] parts;
                if (line.Contains('\t'))
                {
                    parts = line.Split('\t', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                }
                else
                {
                    parts = line.Split(new[] { ' ', '\t' }, 4, StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
                }

                if (parts.Length < 2)
                    continue;

                var id = parts[0];
                var vendor = parts[1];
                var type = parts.Length > 2 ? parts[2] : null;
                var model = parts.Length > 3 ? parts[3] : null;

                InsertEntry(id, vendor, type, model);
                loadedCount++;
            }

            _logger.LogInformation("Successfully loaded {Count} GLPI SNMP sysObject hardware definitions into memory.", loadedCount);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error occurred while reading sysobject.ids dictionary from {Path}: {Message}", filePath, ex.Message);
        }
    }

    private void InsertEntry(string rawOid, string vendor, string? glpiType, string? model)
    {
        var normalized = NormalizeEnterpriseOid(rawOid);
        if (string.IsNullOrEmpty(normalized))
            return;

        var meta = new DeviceMeta
        {
            OidPrefix = normalized,
            Vendor = vendor,
            RawType = glpiType,
            DeviceType = MapGlpiType(glpiType),
            Model = string.IsNullOrWhiteSpace(model) ? null : model
        };

        // Populate Trie
        var tokens = normalized.Split('.', StringSplitOptions.RemoveEmptyEntries);
        var current = _root;

        foreach (var token in tokens)
        {
            if (!current.Children.TryGetValue(token, out var next))
            {
                next = new OidTrieNode();
                current.Children[token] = next;
            }
            current = next;
        }

        current.Meta = meta;
        _exactMap[normalized] = meta;
    }

    private string? ResolveDictionaryPath()
    {
        // 1. Configured custom path if provided
        if (!string.IsNullOrWhiteSpace(_config.SysObjectDictionaryPath))
        {
            if (File.Exists(_config.SysObjectDictionaryPath))
                return _config.SysObjectDictionaryPath;

            var configFromBase = Path.Combine(AppContext.BaseDirectory, _config.SysObjectDictionaryPath);
            if (File.Exists(configFromBase))
                return configFromBase;
        }

        // 2. Base directory (copied by msbuild)
        var pathInBase = Path.Combine(AppContext.BaseDirectory, "sysobject.ids");
        if (File.Exists(pathInBase))
            return pathInBase;

        // 3. Subdirectory "Data"
        var pathInData = Path.Combine(AppContext.BaseDirectory, "Data", "sysobject.ids");
        if (File.Exists(pathInData))
            return pathInData;

        // 4. Current working directory
        var pathInCurrent = Path.Combine(Directory.GetCurrentDirectory(), "sysobject.ids");
        if (File.Exists(pathInCurrent))
            return pathInCurrent;

        // 5. Parent project directory (for local dotnet run / test scenarios)
        var pathInProject = Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "sysobject.ids");
        if (File.Exists(pathInProject))
            return Path.GetFullPath(pathInProject);

        return null;
    }

    private sealed class OidTrieNode
    {
        public DeviceMeta? Meta { get; set; }
        public Dictionary<string, OidTrieNode> Children { get; } = new(StringComparer.Ordinal);
    }
}
