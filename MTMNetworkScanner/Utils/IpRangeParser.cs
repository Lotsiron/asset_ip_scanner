using System.Net;
using System.Text.RegularExpressions;

namespace MTMNetworkScanner.Utils;

/// <summary>
/// Utility to expand CIDR blocks, hyphenated IP ranges, and individual IP strings into lists of IPAddress.
/// </summary>
public static partial class IpRangeParser
{
    private const int MaxIpsPerEntry = 65536;

    /// <summary>
    /// Parses a collection of range strings (e.g. "172.16.10.1-172.16.10.254", "172.16.20.1-172.16.20.50", "192.168.1.0/24", "10.0.0.5").
    /// Deduplicates results while preserving discovery order.
    /// </summary>
    public static List<IPAddress> ParseRanges(IEnumerable<string>? ranges)
    {
        if (ranges == null) return [];

        var results = new List<IPAddress>();
        var seen = new HashSet<uint>();

        foreach (var range in ranges)
        {
            var parsed = ParseRange(range);
            foreach (var ip in parsed)
            {
                var uintVal = IpToUInt(ip);
                if (seen.Add(uintVal))
                {
                    results.Add(ip);
                }
            }
        }

        return results;
    }

    /// <summary>
    /// Expands a single range token into a list of IP addresses.
    /// Supports:
    /// - Full start-end: "172.16.10.1-172.16.10.254"
    /// - Octet start-end: "172.16.10.1-254"
    /// - CIDR format: "172.16.10.0/24"
    /// - Single IP: "172.16.10.45"
    /// </summary>
    public static List<IPAddress> ParseRange(string? rangeText)
    {
        var list = new List<IPAddress>();
        if (string.IsNullOrWhiteSpace(rangeText))
            return list;

        var token = rangeText.Trim();

        // 1. CIDR notation (e.g., "172.16.10.0/24")
        if (token.Contains('/'))
        {
            var parts = token.Split('/');
            if (parts.Length == 2 &&
                IPAddress.TryParse(parts[0].Trim(), out var baseIp) &&
                int.TryParse(parts[1].Trim(), out var maskBits) &&
                maskBits >= 0 && maskBits <= 32)
            {
                var baseUint = IpToUInt(baseIp);
                uint mask = maskBits == 0 ? 0 : uint.MaxValue << (32 - maskBits);
                var network = baseUint & mask;
                var broadcast = baseUint | ~mask;

                // For /31 or /32, include exact endpoints
                var start = (maskBits >= 31) ? network : network + 1;
                var end = (maskBits >= 31) ? broadcast : broadcast - 1;

                if (end < start) end = start;

                var count = (int)Math.Min(end - start + 1, MaxIpsPerEntry);
                for (var i = 0; i < count; i++)
                {
                    list.Add(UIntToIp(start + (uint)i));
                }
                return list;
            }
        }

        // 2. Hyphenated range (e.g. "172.16.10.1-172.16.10.254" or "172.16.10.1-254")
        if (token.Contains('-'))
        {
            var parts = token.Split('-');
            if (parts.Length == 2)
            {
                var startStr = parts[0].Trim();
                var endStr = parts[1].Trim();

                if (IPAddress.TryParse(startStr, out var startIp))
                {
                    // Handle "172.16.10.1-254" shorthand
                    if (!endStr.Contains('.') && int.TryParse(endStr, out var lastOctet) && lastOctet >= 0 && lastOctet <= 255)
                    {
                        var lastDot = startStr.LastIndexOf('.');
                        if (lastDot > 0)
                        {
                            endStr = $"{startStr[..lastDot]}.{lastOctet}";
                        }
                    }

                    if (IPAddress.TryParse(endStr, out var endIp))
                    {
                        var startVal = IpToUInt(startIp);
                        var endVal = IpToUInt(endIp);

                        if (startVal > endVal)
                        {
                            (startVal, endVal) = (endVal, startVal);
                        }

                        var count = (int)Math.Min(endVal - startVal + 1, MaxIpsPerEntry);
                        for (var i = 0; i < count; i++)
                        {
                            list.Add(UIntToIp(startVal + (uint)i));
                        }
                        return list;
                    }
                }
            }
        }

        // 3. Single IP (e.g. "172.16.10.45")
        if (IPAddress.TryParse(token, out var singleIp))
        {
            list.Add(singleIp);
            return list;
        }

        return list;
    }

    private static uint IpToUInt(IPAddress ip)
    {
        var bytes = ip.GetAddressBytes();
        if (bytes.Length != 4) return 0; // Only IPv4 supported for subnet sweeps

        return ((uint)bytes[0] << 24) |
               ((uint)bytes[1] << 16) |
               ((uint)bytes[2] << 8) |
               (uint)bytes[3];
    }

    private static IPAddress UIntToIp(uint value)
    {
        var bytes = new byte[4];
        bytes[0] = (byte)((value >> 24) & 0xFF);
        bytes[1] = (byte)((value >> 16) & 0xFF);
        bytes[2] = (byte)((value >> 8) & 0xFF);
        bytes[3] = (byte)(value & 0xFF);
        return new IPAddress(bytes);
    }
}
