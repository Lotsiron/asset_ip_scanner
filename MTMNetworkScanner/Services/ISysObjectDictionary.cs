using MTMNetworkScanner.Models;

namespace MTMNetworkScanner.Services;

/// <summary>
/// Service that loads the GLPI sysobject.ids database into memory and performs
/// instant longest-prefix matching for SNMP sysObjectID hardware identification.
/// </summary>
public interface ISysObjectDictionary
{
    /// <summary>
    /// Looks up an SNMP sysObjectID (e.g., "1.3.6.1.4.1.9.1.516" or ".1.3.6.1.4.1.1347.41.2")
    /// and finds the longest matching prefix in the dictionary.
    /// </summary>
    /// <param name="rawOid">The raw sysObjectID string returned by SNMP GET.</param>
    /// <returns>Resolved device metadata or null if no matching enterprise prefix exists.</returns>
    DeviceMeta? LookupDevice(string? rawOid);

    /// <summary>
    /// Returns the total number of hardware OID mappings loaded in memory.
    /// </summary>
    int Count { get; }
}
