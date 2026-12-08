using System.Collections.Concurrent;
using System.Net;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Models;
using MTMNetworkScanner.Utils;


namespace MTMNetworkScanner.Services;

/// <summary>
/// Enterprise SNMP Discovery Scanner. Sweeps target IP subnets asynchronously, queries MIB-II,
/// Entity MIB, and Printer MIB OIDs, and maps responsive devices to ITAM network assets.
/// </summary>
public sealed class SnmpScanner : ISnmpScanner
{
    private readonly ILogger<SnmpScanner> _logger;
    private readonly ScannerConfig _config;
    private readonly ISysObjectDictionary _sysObjectDictionary;

    // Standard OID constants as requested
    private static readonly ObjectIdentifier OidSysDescr = new("1.3.6.1.2.1.1.1.0");
    private static readonly ObjectIdentifier OidSysObjectID = new("1.3.6.1.2.1.1.2.0");
    private static readonly ObjectIdentifier OidSysUpTime = new("1.3.6.1.2.1.1.3.0");
    private static readonly ObjectIdentifier OidSysName = new("1.3.6.1.2.1.1.5.0");
    private static readonly ObjectIdentifier OidIfPhysAddressBase = new("1.3.6.1.2.1.2.2.1.6");
    private static readonly ObjectIdentifier OidIfPhysAddressFirst = new("1.3.6.1.2.1.2.2.1.6.1");
    private static readonly ObjectIdentifier OidDot1dBaseBridgeAddress = new("1.3.6.1.2.1.17.1.1.0");
    private static readonly ObjectIdentifier OidEntityMibSerialBase = new("1.3.6.1.2.1.47.1.1.1.1.11");
    private static readonly ObjectIdentifier OidEntityMibSerialFirst = new("1.3.6.1.2.1.47.1.1.1.1.11.1");
    private static readonly ObjectIdentifier OidPrinterMibSerialBase = new("1.3.6.1.2.1.43.5.1.1.17");
    private static readonly ObjectIdentifier OidPrinterMibSerialFirst = new("1.3.6.1.2.1.43.5.1.1.17.1");
    private static readonly ObjectIdentifier OidPrinterMibPrinterNameFirst = new("1.3.6.1.2.1.43.5.1.1.16.1");
    private static readonly ObjectIdentifier OidPrinterMibPrinterNameBase = new("1.3.6.1.2.1.43.5.1.1.16");
    private static readonly ObjectIdentifier OidSysLocation = new("1.3.6.1.2.1.1.6.0");
    private static readonly ObjectIdentifier OidKyoceraHostName = new("1.3.6.1.4.1.1347.40.10.1.1.5.1");
    private static readonly ObjectIdentifier OidKyoceraAssetTag = new("1.3.6.1.4.1.1347.43.5.1.1.29.1");
    private static readonly ObjectIdentifier OidHpHostName = new("1.3.6.1.4.1.11.2.4.3.1.2.0");
    private static readonly ObjectIdentifier OidCiscoHostName = new("1.3.6.1.4.1.9.2.1.3.0");
    private static readonly ObjectIdentifier OidFortinetHostName = new("1.3.6.1.4.1.12356.101.4.1.1.0");
    private static readonly ObjectIdentifier OidFortinetSerial = new("1.3.6.1.4.1.12356.100.1.1.1.0");
    private static readonly ObjectIdentifier OidMikroTikIdentity = new("1.3.6.1.4.1.14988.1.1.4.4.0");
    private static readonly ObjectIdentifier OidMikroTikModel = new("1.3.6.1.4.1.14988.1.1.7.1.0");
    private static readonly ObjectIdentifier OidMikroTikSerial = new("1.3.6.1.4.1.14988.1.1.7.3.0");
    private static readonly ObjectIdentifier OidApcUpsName = new("1.3.6.1.4.1.318.1.1.1.1.1.2.0");
    private static readonly ObjectIdentifier OidApcUpsModel = new("1.3.6.1.4.1.318.1.1.1.1.1.1.0");
    private static readonly ObjectIdentifier OidApcUpsSerial = new("1.3.6.1.4.1.318.1.1.1.1.2.3.0");
    private static readonly ObjectIdentifier OidCanonHostName = new("1.3.6.1.4.1.1602.1.1.1.1.0");
    private static readonly ObjectIdentifier OidXeroxHostName = new("1.3.6.1.4.1.253.8.51.10.2.1.4.1");
    private static readonly ObjectIdentifier OidRicohHostName = new("1.3.6.1.4.1.367.3.2.1.1.1.1.0");
    private static readonly ObjectIdentifier OidLexmarkHostName = new("1.3.6.1.4.1.641.2.1.2.1.2.1");
    private static readonly ObjectIdentifier OidBrotherHostName = new("1.3.6.1.4.1.2435.2.3.9.1");
    private static readonly ObjectIdentifier OidSynologyModel = new("1.3.6.1.4.1.6574.1.5.1.0");
    private static readonly ObjectIdentifier OidSynologySerial = new("1.3.6.1.4.1.6574.1.5.2.0");
    private static readonly ObjectIdentifier OidQnapSystemName = new("1.3.6.1.4.1.24681.1.2.1.0");
    private static readonly ObjectIdentifier OidQnapModel = new("1.3.6.1.4.1.24681.1.2.12.0");
    private static readonly ObjectIdentifier OidQnapSerial = new("1.3.6.1.4.1.24681.1.2.11.0");
    private static readonly ObjectIdentifier OidHikvisionSerial = new("1.3.6.1.4.1.50001.1.100.1.1.2.0");

    [DllImport("iphlpapi.dll", ExactSpelling = true)]
    private static extern int SendARP(int destIp, int srcIp, byte[] macAddr, ref int physAddrLen);

    public SnmpScanner(
        ILogger<SnmpScanner> logger,
        IOptions<ScannerConfig> config,
        ISysObjectDictionary sysObjectDictionary)
    {
        _logger = logger;
        _config = config.Value;
        _sysObjectDictionary = sysObjectDictionary;
    }

    /// <inheritdoc />
    public async Task<List<NetworkAssetDto>> ScanAllAsync(CancellationToken cancellationToken = default)
    {
        var targetIps = IpRangeParser.ParseRanges(_config.TargetIpRanges);
        _logger.LogInformation("Parsed {Count} target IP addresses from {Ranges} configured range(s).",
            targetIps.Count, _config.TargetIpRanges.Count);

        if (targetIps.Count == 0)
        {
            _logger.LogWarning("No target IPs parsed. Please verify 'TargetIpRanges' in configuration.");
            return [];
        }

        var discoveredAssets = new ConcurrentBag<NetworkAssetDto>();
        var parallelOptions = new ParallelOptions
        {
            MaxDegreeOfParallelism = Math.Max(1, _config.MaxDegreeOfParallelism),
            CancellationToken = cancellationToken
        };

        var scannedCount = 0;
        var totalIps = targetIps.Count;

        _logger.LogInformation("Beginning asynchronous SNMP sweep with MaxDegreeOfParallelism={Degree}...",
            parallelOptions.MaxDegreeOfParallelism);

        await Parallel.ForEachAsync(targetIps, parallelOptions, async (ip, token) =>
        {
            try
            {
                var asset = await ScanDeviceAsync(ip, token);
                if (asset != null)
                {
                    discoveredAssets.Add(asset);
                }
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                // Scanner stopping
            }
            catch (Exception ex)
            {
                // Silently swallow unexpected errors for individual IPs to avoid stopping the sweep
                _logger.LogTrace(ex, "Failed scanning IP {Ip}", ip);
            }
            finally
            {
                var current = Interlocked.Increment(ref scannedCount);
                if (current % 100 == 0 || current == totalIps)
                {
                    _logger.LogInformation("SNMP Sweep Progress: {Current}/{Total} IPs scanned ({Discovered} active devices found so far).",
                        current, totalIps, discoveredAssets.Count);
                }
            }
        });

        var results = discoveredAssets
            .OrderBy(a => a.IpAddress)
            .ToList();

        _logger.LogInformation("SNMP Sweep finished. Discovered {Count} active SNMP infrastructure device(s).", results.Count);
        return results;
    }

    /// <inheritdoc />
    public async Task<NetworkAssetDto?> ScanDeviceAsync(IPAddress ipAddress, CancellationToken cancellationToken = default)
    {
        var endpoint = new IPEndPoint(ipAddress, _config.SnmpPort > 0 ? _config.SnmpPort : 161);
        var communities = _config.CommunityStrings.Count > 0
            ? _config.CommunityStrings
            : ["public", "mtm-snmp-read"];

        // Try both SNMP v2c and SNMP v1 (many cameras, older switches & UPS devices speak v1 only)
        var snmpVersions = new[] { VersionCode.V2, VersionCode.V1 };

        foreach (var communityStr in communities)
        {
            var community = new OctetString(communityStr);

            foreach (var version in snmpVersions)
            {
                var isResponsive = false;
                string? sysDescr = null;

                // Retry loop: initial attempt + configured retries (default 1 retry)
                for (var attempt = 0; attempt <= _config.Retries; attempt++)
                {
                    cancellationToken.ThrowIfCancellationRequested();

                    try
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        cts.CancelAfter(_config.TimeoutMs > 0 ? _config.TimeoutMs : 2000);

                        // Primary probe: sysDescr (1.3.6.1.2.1.1.1.0)
                        var response = await Messenger.GetAsync(
                            version,
                            endpoint,
                            community,
                            new List<Variable> { new(OidSysDescr, new Null()) },
                            cts.Token);

                        if (response != null && response.Count > 0 &&
                            response[0].Data.TypeCode != SnmpType.NoSuchObject &&
                            response[0].Data.TypeCode != SnmpType.NoSuchInstance)
                        {
                            sysDescr = CleanString(response[0].Data.ToString());
                            isResponsive = true;
                            break;
                        }
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        throw;
                    }
                    catch
                    {
                        // Silently ignore timeout / connection refused / unreachable
                        // Rule: No SNMP = No Asset
                    }

                    if (attempt < _config.Retries)
                    {
                        await Task.Delay(150, cancellationToken);
                    }
                }

                // Fallback probe with sysObjectID (some cameras/firewalls restrict sysDescr)
                if (!isResponsive)
                {
                    try
                    {
                        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                        cts.CancelAfter(Math.Min(1000, _config.TimeoutMs > 0 ? _config.TimeoutMs : 2000));

                        var response = await Messenger.GetAsync(
                            version,
                            endpoint,
                            community,
                            new List<Variable> { new(OidSysObjectID, new Null()) },
                            cts.Token);

                        if (response != null && response.Count > 0 &&
                            response[0].Data.TypeCode != SnmpType.NoSuchObject &&
                            response[0].Data.TypeCode != SnmpType.NoSuchInstance)
                        {
                            isResponsive = true;
                        }
                    }
                    catch
                    {
                        // Silently ignore
                    }
                }

                if (isResponsive)
                {
                    // Device is responsive! Query all required OIDs using the negotiated SNMP version
                    return await QueryDeviceDetailsAsync(ipAddress, endpoint, community, sysDescr, version, cancellationToken);
                }
            }
        }

        // No community string matched or device not responding to SNMP
        return null;
    }

    private async Task<NetworkAssetDto> QueryDeviceDetailsAsync(
        IPAddress ipAddress,
        IPEndPoint endpoint,
        OctetString community,
        string? sysDescr,
        VersionCode version,
        CancellationToken cancellationToken)
    {
        string? hostname = null;
        string? sysObjectId = null;
        string? macAddress = null;
        string? serialNumber = null;
        string? assetTag = null;
        string? location = null;
        string? printerMibName = null;
        string? vendorModel = null;

        // 1. Query sysObjectID (1.3.6.1.2.1.1.2.0) -> GLPI Hardware Identification & Vendor Context
        try
        {
            var sysObjIdData = await GetVariableDataAsync(endpoint, community, OidSysObjectID, version, cancellationToken);
            if (sysObjIdData != null)
            {
                sysObjectId = CleanString(sysObjIdData.ToString());
            }
        }
        catch
        {
            // Silently ignore
        }

        // 2. Query sysLocation (1.3.6.1.2.1.1.6.0) -> Device Physical Location (e.g. "4.KAT")
        try
        {
            var locationData = await GetVariableDataAsync(endpoint, community, OidSysLocation, version, cancellationToken);
            if (locationData != null)
            {
                location = CleanString(locationData.ToString());
            }
        }
        catch
        {
            // Silently ignore
        }

        // Determine Enterprise SMI number and vendor context
        var enterpriseNumber = ExtractEnterpriseNumber(sysObjectId);
        var isKyocera = enterpriseNumber == 1347 ||
                        (sysDescr != null && sysDescr.Contains("kyocera", StringComparison.OrdinalIgnoreCase));
        var isHp = enterpriseNumber == 11 ||
                   (sysDescr != null && (sysDescr.Contains("hp", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("laserjet", StringComparison.OrdinalIgnoreCase)));
        var isCisco = enterpriseNumber == 9 ||
                      (sysDescr != null && sysDescr.Contains("cisco", StringComparison.OrdinalIgnoreCase));
        var isFortinet = enterpriseNumber == 12356 ||
                         (sysDescr != null && (sysDescr.Contains("fortigate", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("fortinet", StringComparison.OrdinalIgnoreCase)));
        var isMikroTik = enterpriseNumber == 14988 ||
                         (sysDescr != null && (sysDescr.Contains("mikrotik", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("routeros", StringComparison.OrdinalIgnoreCase)));
        var isCanon = enterpriseNumber == 1602 ||
                      (sysDescr != null && sysDescr.Contains("canon", StringComparison.OrdinalIgnoreCase));
        var isXerox = enterpriseNumber == 253 ||
                      (sysDescr != null && sysDescr.Contains("xerox", StringComparison.OrdinalIgnoreCase));
        var isRicoh = enterpriseNumber == 367 ||
                      (sysDescr != null && sysDescr.Contains("ricoh", StringComparison.OrdinalIgnoreCase));
        var isLexmark = enterpriseNumber == 641 ||
                        (sysDescr != null && sysDescr.Contains("lexmark", StringComparison.OrdinalIgnoreCase));
        var isBrother = enterpriseNumber == 2435 ||
                        (sysDescr != null && sysDescr.Contains("brother", StringComparison.OrdinalIgnoreCase));
        var isApc = enterpriseNumber == 318 ||
                    (sysDescr != null && (sysDescr.Contains("apc", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("smart-ups", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("schneider", StringComparison.OrdinalIgnoreCase)));
        var isSynology = enterpriseNumber == 6574 ||
                         (sysDescr != null && sysDescr.Contains("synology", StringComparison.OrdinalIgnoreCase));
        var isQnap = enterpriseNumber == 24681 ||
                     (sysDescr != null && (sysDescr.Contains("qnap", StringComparison.OrdinalIgnoreCase) || sysDescr.Contains("qts", StringComparison.OrdinalIgnoreCase)));
        var isHikvision = enterpriseNumber == 50001 ||
                          (sysDescr != null && sysDescr.Contains("hikvision", StringComparison.OrdinalIgnoreCase));

        // ---------------------------------------------------------------------------------
        // 3. Hostname Resolution Waterfall
        // ---------------------------------------------------------------------------------
        // Step 1: Query standard MIB-II sysName (1.3.6.1.2.1.1.5.0)
        try
        {
            var sysNameData = await GetVariableDataAsync(endpoint, community, OidSysName, version, cancellationToken);
            if (sysNameData != null)
            {
                hostname = CleanString(sysNameData.ToString());
            }
        }
        catch
        {
            // Silently ignore
        }

        // Step 2: Multi-Vendor Enterprise Host Name OIDs
        if (string.IsNullOrWhiteSpace(hostname))
        {
            ObjectIdentifier? vendorOid = null;
            if (isKyocera) vendorOid = OidKyoceraHostName;
            else if (isHp) vendorOid = OidHpHostName;
            else if (isCisco) vendorOid = OidCiscoHostName;
            else if (isFortinet) vendorOid = OidFortinetHostName;
            else if (isMikroTik) vendorOid = OidMikroTikIdentity;
            else if (isCanon) vendorOid = OidCanonHostName;
            else if (isXerox) vendorOid = OidXeroxHostName;
            else if (isRicoh) vendorOid = OidRicohHostName;
            else if (isLexmark) vendorOid = OidLexmarkHostName;
            else if (isBrother) vendorOid = OidBrotherHostName;
            else if (isApc) vendorOid = OidApcUpsName;
            else if (isQnap) vendorOid = OidQnapSystemName;

            if (vendorOid != null)
            {
                try
                {
                    var vendorHostData = await GetVariableDataAsync(endpoint, community, vendorOid, version, cancellationToken);
                    if (vendorHostData != null)
                    {
                        var candidate = CleanString(vendorHostData.ToString());
                        if (!string.IsNullOrWhiteSpace(candidate))
                        {
                            hostname = candidate;
                        }
                    }
                }
                catch
                {
                    // Silently ignore
                }
            }
        }

        // Step 3: Query Printer MIB prtGeneralPrinterName (1.3.6.1.2.1.43.5.1.1.16.1)
        try
        {
            var printerNameData = await GetVariableDataAsync(endpoint, community, OidPrinterMibPrinterNameFirst, version, cancellationToken);
            if (printerNameData != null)
            {
                printerMibName = CleanString(printerNameData.ToString());
            }

            if (string.IsNullOrWhiteSpace(printerMibName))
            {
                var printerNameVars = await WalkColumnAsync(endpoint, community, OidPrinterMibPrinterNameBase, version, cancellationToken);
                foreach (var v in printerNameVars)
                {
                    var candidate = CleanString(v.Data?.ToString());
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        printerMibName = candidate;
                        break;
                    }
                }
            }
        }
        catch
        {
            // Silently ignore
        }

        // Check if printerMibName is a custom hostname or just a factory model name
        if (string.IsNullOrWhiteSpace(hostname) && !string.IsNullOrWhiteSpace(printerMibName))
        {
            var looksLikeModel = Regex.IsMatch(printerMibName, @"\b(?:ECOSYS|TASKalfa|LaserJet|Color\s*LaserJet|PageWide|bizhub|iR-ADV)\b", RegexOptions.IgnoreCase);
            if (!looksLikeModel)
            {
                // It's a custom administrative hostname (e.g. "OFFICE-PRINTER")
                hostname = printerMibName;
            }
        }

        // Step 4: Reverse DNS lookup with strict 500ms timeout
        if (string.IsNullOrWhiteSpace(hostname))
        {
            hostname = await ResolveReverseDnsAsync(ipAddress, cancellationToken);
        }

        // Step 5: Final fallback to printerMibName if no hostname found anywhere else
        if (string.IsNullOrWhiteSpace(hostname) && !string.IsNullOrWhiteSpace(printerMibName))
        {
            hostname = printerMibName;
        }

        // 4. Query Asset Tag: Kyocera Command Center RX "Asset Number" (1.3.6.1.4.1.1347.43.5.1.1.29.1)
        if (isKyocera)
        {
            try
            {
                var kycAssetData = await GetVariableDataAsync(endpoint, community, OidKyoceraAssetTag, version, cancellationToken);
                if (kycAssetData != null)
                {
                    var tag = CleanString(kycAssetData.ToString());
                    if (!string.IsNullOrWhiteSpace(tag))
                    {
                        assetTag = tag;
                    }
                }
            }
            catch
            {
                // Silently ignore
            }
        }

        // 5. Query MAC Address (1.3.6.1.2.1.2.2.1.6 ifPhysAddress)
        // First try the first interface instance .1
        try
        {
            var ifPhysData = await GetVariableDataAsync(endpoint, community, OidIfPhysAddressFirst, version, cancellationToken);
            if (ifPhysData is OctetString octet)
            {
                macAddress = FormatMacAddress(octet.GetRaw());
            }

            // If not found or invalid from .1, perform a targeted walk of the ifPhysAddress column
            if (string.IsNullOrWhiteSpace(macAddress))
            {
                var ifTableVars = await WalkColumnAsync(endpoint, community, OidIfPhysAddressBase, version, cancellationToken);
                foreach (var v in ifTableVars)
                {
                    if (v.Data is OctetString oct)
                    {
                        var candidate = FormatMacAddress(oct.GetRaw());
                        if (!string.IsNullOrWhiteSpace(candidate))
                        {
                            macAddress = candidate;
                            break;
                        }
                    }
                }
            }

            // If still not found, check dot1dBaseBridgeAddress (1.3.6.1.2.1.17.1.1.0)
            if (string.IsNullOrWhiteSpace(macAddress))
            {
                var bridgeData = await GetVariableDataAsync(endpoint, community, OidDot1dBaseBridgeAddress, version, cancellationToken);
                if (bridgeData is OctetString bridgeOctet)
                {
                    macAddress = FormatMacAddress(bridgeOctet.GetRaw());
                }
            }
        }
        catch
        {
            // Silently ignore
        }

        // Fallback: If MAC is still not found, check ARP table (local subnet devices)
        if (string.IsNullOrWhiteSpace(macAddress))
        {
            macAddress = GetMacFromArp(ipAddress);
        }

        // 6. Query Serial Number (Printer MIB, Entity MIB, and Enterprise MIBs)
        // A) Printer MIB (1.3.6.1.2.1.43.5.1.1.17)
        try
        {
            var printerSerialData = await GetVariableDataAsync(endpoint, community, OidPrinterMibSerialFirst, version, cancellationToken);
            if (printerSerialData != null)
            {
                var candidate = CleanSerial(printerSerialData.ToString());
                if (!string.IsNullOrWhiteSpace(candidate))
                {
                    serialNumber = candidate;
                }
            }

            if (string.IsNullOrWhiteSpace(serialNumber))
            {
                var printerVars = await WalkColumnAsync(endpoint, community, OidPrinterMibSerialBase, version, cancellationToken);
                foreach (var v in printerVars)
                {
                    var candidate = CleanSerial(v.Data.ToString());
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        serialNumber = candidate;
                        break;
                    }
                }
            }
        }
        catch
        {
            // Silently ignore
        }

        // B) Entity MIB (1.3.6.1.2.1.47.1.1.1.1.11 entPhysicalSerialNum - Switches, Routers, Modular Chassis)
        if (string.IsNullOrWhiteSpace(serialNumber))
        {
            try
            {
                var entitySerialData = await GetVariableDataAsync(endpoint, community, OidEntityMibSerialFirst, version, cancellationToken);
                if (entitySerialData != null)
                {
                    var candidate = CleanSerial(entitySerialData.ToString());
                    if (!string.IsNullOrWhiteSpace(candidate))
                    {
                        serialNumber = candidate;
                    }
                }

                if (string.IsNullOrWhiteSpace(serialNumber))
                {
                    var entityVars = await WalkColumnAsync(endpoint, community, OidEntityMibSerialBase, version, cancellationToken);
                    foreach (var v in entityVars)
                    {
                        var candidate = CleanSerial(v.Data.ToString());
                        if (!string.IsNullOrWhiteSpace(candidate))
                        {
                            serialNumber = candidate;
                            break;
                        }
                    }
                }
            }
            catch
            {
                // Silently ignore
            }
        }

        // C) Vendor-Specific Enterprise Serials (Fortinet, QNAP, Synology, MikroTik, APC, Hikvision)
        if (string.IsNullOrWhiteSpace(serialNumber))
        {
            ObjectIdentifier? vendorSerialOid = null;
            if (isFortinet) vendorSerialOid = OidFortinetSerial;
            else if (isQnap) vendorSerialOid = OidQnapSerial;
            else if (isSynology) vendorSerialOid = OidSynologySerial;
            else if (isMikroTik) vendorSerialOid = OidMikroTikSerial;
            else if (isApc) vendorSerialOid = OidApcUpsSerial;
            else if (isHikvision) vendorSerialOid = OidHikvisionSerial;

            if (vendorSerialOid != null)
            {
                try
                {
                    var vSerialData = await GetVariableDataAsync(endpoint, community, vendorSerialOid, version, cancellationToken);
                    if (vSerialData != null)
                    {
                        var candidate = CleanSerial(vSerialData.ToString());
                        if (!string.IsNullOrWhiteSpace(candidate))
                        {
                            serialNumber = candidate;
                        }
                    }
                }
                catch
                {
                    // Silently ignore
                }
            }
        }

        // 7. Vendor-Specific Model Queries (QNAP, Synology, MikroTik, APC)
        if (isQnap)
        {
            try
            {
                var qModelData = await GetVariableDataAsync(endpoint, community, OidQnapModel, version, cancellationToken);
                if (qModelData != null) vendorModel = CleanString(qModelData.ToString());
            }
            catch { }
        }
        else if (isSynology)
        {
            try
            {
                var sModelData = await GetVariableDataAsync(endpoint, community, OidSynologyModel, version, cancellationToken);
                if (sModelData != null) vendorModel = CleanString(sModelData.ToString());
            }
            catch { }
        }
        else if (isMikroTik)
        {
            try
            {
                var mModelData = await GetVariableDataAsync(endpoint, community, OidMikroTikModel, version, cancellationToken);
                if (mModelData != null) vendorModel = CleanString(mModelData.ToString());
            }
            catch { }
        }
        else if (isApc)
        {
            try
            {
                var aModelData = await GetVariableDataAsync(endpoint, community, OidApcUpsModel, version, cancellationToken);
                if (aModelData != null) vendorModel = CleanString(aModelData.ToString());
            }
            catch { }
        }

        // Classify device category and extract manufacturer/model hints: GLPI dictionary first, sysDescr regex second
        var (manufacturer, model, deviceType) = InferDeviceMetadata(sysDescr, sysObjectId);

        // If vendor-specific model was extracted directly, prioritize it
        if (!string.IsNullOrWhiteSpace(vendorModel))
        {
            model = vendorModel;
        }

        // If dictionary/regex did not extract a specific model, fallback to printerMibName
        if (string.IsNullOrWhiteSpace(model) && !string.IsNullOrWhiteSpace(printerMibName))
        {
            model = printerMibName;
        }

        // Deterministic Asset Naming Rule: An asset must NEVER be left with a bare brand name or null!
        var resolvedName = hostname;
        if (string.IsNullOrWhiteSpace(resolvedName))
        {
            if (!string.IsNullOrWhiteSpace(model))
            {
                var combined = (!string.IsNullOrWhiteSpace(manufacturer) && !model.Contains(manufacturer, StringComparison.OrdinalIgnoreCase))
                    ? $"{manufacturer} {model}"
                    : model;
                resolvedName = $"{combined} ({ipAddress})";
            }
            else if (!string.IsNullOrWhiteSpace(manufacturer))
            {
                resolvedName = $"{manufacturer} {deviceType ?? "Device"} ({ipAddress})";
            }
            else
            {
                resolvedName = $"{deviceType ?? "Network Device"} ({ipAddress})";
            }
        }

        var assetDto = new NetworkAssetDto
        {
            IpAddress = ipAddress.ToString(),
            Hostname = hostname ?? resolvedName,
            Name = resolvedName,
            AssetTag = assetTag,
            MacAddress = macAddress,
            SerialNumber = serialNumber,
            Manufacturer = manufacturer,
            ModelNumber = model,
            DeviceType = deviceType,
            SourceTier = _config.SourceTier,
            SysDescr = sysDescr
        };

        // Populate CustomData matching the Next.js payload structure
        assetDto.CustomData["sys_descr"] = sysDescr;
        assetDto.CustomData["sys_object_id"] = sysObjectId;
        assetDto.CustomData["snmp_community"] = community.ToString();
        assetDto.CustomData["snmp_version"] = version == VersionCode.V2 ? "2c" : "1";
        assetDto.CustomData["ip_address"] = ipAddress.ToString();
        assetDto.CustomData["scanned_at"] = DateTime.UtcNow.ToString("o");

        if (!string.IsNullOrWhiteSpace(location))
        {
            assetDto.CustomData["location"] = location;
            assetDto.CustomData["sys_location"] = location;
        }

        if (!string.IsNullOrWhiteSpace(assetTag))
        {
            assetDto.CustomData["asset_number"] = assetTag;
        }

        var displayHint = manufacturer ?? deviceType ?? "Infrastructure Device";
        _logger.LogInformation("[SNMP] Found {IpAddress} ({DeviceHint}) - MAC: {MacAddress}, Serial: {SerialNumber}, Hostname: {Hostname}",
            ipAddress, displayHint, macAddress ?? "Unknown", serialNumber ?? "Unknown", hostname ?? "Unknown");

        return assetDto;
    }

    private async Task<ISnmpData?> GetVariableDataAsync(
        IPEndPoint endpoint,
        OctetString community,
        ObjectIdentifier oid,
        VersionCode version,
        CancellationToken cancellationToken)
    {
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(_config.TimeoutMs > 0 ? _config.TimeoutMs : 2000);

        var response = await Messenger.GetAsync(
            version,
            endpoint,
            community,
            new List<Variable> { new(oid, new Null()) },
            cts.Token);

        if (response != null && response.Count > 0)
        {
            var data = response[0].Data;
            if (data.TypeCode != SnmpType.NoSuchObject &&
                data.TypeCode != SnmpType.NoSuchInstance &&
                data.TypeCode != SnmpType.EndOfMibView)
            {
                return data;
            }
        }

        return null;
    }

    private async Task<List<Variable>> WalkColumnAsync(
        IPEndPoint endpoint,
        OctetString community,
        ObjectIdentifier rootOid,
        VersionCode version,
        CancellationToken cancellationToken)
    {
        var results = new List<Variable>();
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        cts.CancelAfter(Math.Max(3000, (_config.TimeoutMs > 0 ? _config.TimeoutMs : 2000) * 2));

        try
        {
            await Messenger.WalkAsync(
                version,
                endpoint,
                community,
                rootOid,
                results,
                WalkMode.WithinSubtree,
                cts.Token);
        }
        catch
        {
            // Silently swallow walk errors
        }

        return results;
    }

    public static string? FormatMacAddress(byte[]? rawBytes)
    {
        if (rawBytes == null || rawBytes.Length != 6) return null;
        if (rawBytes.All(b => b == 0) || rawBytes.All(b => b == 0xFF)) return null;

        return string.Join(":", rawBytes.Select(b => b.ToString("X2")));
    }

    public static string? CleanSerial(string? raw)
    {
        var cleaned = CleanString(raw);
        if (string.IsNullOrWhiteSpace(cleaned)) return null;

        var lower = cleaned.ToLowerInvariant();
        if (lower is "none" or "n/a" or "null" or "undefined" or "to be filled by o.e.m." or "default string")
        {
            return null;
        }

        return cleaned.Length >= 3 ? cleaned : null;
    }

    private static string? CleanString(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        var trimmed = raw.Trim().Trim('\0', '\r', '\n', '\t');
        return string.IsNullOrWhiteSpace(trimmed) ? null : trimmed;
    }

    /// <summary>
    /// Executes a reverse DNS lookup with a strict 500ms timeout to avoid hanging parallel IP sweeps.
    /// Strips domain suffix (e.g., "SEKRETERLIK-KYOCERA.mtm.local" -> "SEKRETERLIK-KYOCERA").
    /// </summary>
    public static async Task<string?> ResolveReverseDnsAsync(IPAddress ipAddress, CancellationToken cancellationToken = default)
    {
        try
        {
            using var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            cts.CancelAfter(500);

            var dnsTask = Dns.GetHostEntryAsync(ipAddress.ToString(), cts.Token);
            var completedTask = await Task.WhenAny(dnsTask, Task.Delay(500, cts.Token));

            if (completedTask == dnsTask)
            {
                var entry = await dnsTask;
                if (!string.IsNullOrWhiteSpace(entry?.HostName))
                {
                    var rawHost = entry.HostName.Trim();

                    // If DNS returned the IP string itself, skip it
                    if (IPAddress.TryParse(rawHost, out _))
                    {
                        return null;
                    }

                    // Strip domain suffix (e.g. "SEKRETERLIK-KYOCERA.mtm.local" -> "SEKRETERLIK-KYOCERA")
                    var dotIndex = rawHost.IndexOf('.');
                    var shortName = dotIndex > 0 ? rawHost[..dotIndex] : rawHost;
                    return CleanString(shortName);
                }
            }
        }
        catch
        {
            // Silently catch SocketException, TimeoutException, OperationCanceledException, etc.
        }

        return null;
    }

    private static string? GetMacFromArp(IPAddress ipAddress)
    {
        if (!RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
            return null;

        try
        {
            var destIp = BitConverter.ToInt32(ipAddress.GetAddressBytes(), 0);
            var macBytes = new byte[6];
            var macLen = macBytes.Length;

            var result = SendARP(destIp, 0, macBytes, ref macLen);
            if (result == 0 && macLen == 6)
            {
                return FormatMacAddress(macBytes);
            }
        }
        catch
        {
            // Silently ignore P/Invoke issues
        }

        return null;
    }

    private (string? Manufacturer, string? Model, string? DeviceType) InferDeviceMetadata(
        string? sysDescr,
        string? sysObjectId)
    {
        // 1. Try GLPI sysobject dictionary first
        DeviceMeta? dictMeta = null;
        if (!string.IsNullOrWhiteSpace(sysObjectId))
        {
            dictMeta = _sysObjectDictionary.LookupDevice(sysObjectId);
        }

        // If the sysObjectID successfully resolves Manufacturer, DeviceType, and Model, use it immediately
        if (dictMeta != null &&
            !string.IsNullOrWhiteSpace(dictMeta.Vendor) &&
            !string.IsNullOrWhiteSpace(dictMeta.Model) &&
            !string.IsNullOrWhiteSpace(dictMeta.DeviceType))
        {
            return (dictMeta.Vendor, dictMeta.Model, dictMeta.DeviceType);
        }

        // 2. Fall back to / enrich with sysDescr regex & keyword analysis
        var (regexMfg, regexModel, regexType) = InferFromSysDescrRegex(sysDescr);

        if (dictMeta != null)
        {
            var manufacturer = !string.IsNullOrWhiteSpace(dictMeta.Vendor) ? dictMeta.Vendor : regexMfg;
            var deviceType = !string.IsNullOrWhiteSpace(dictMeta.DeviceType) ? dictMeta.DeviceType : regexType;
            var model = !string.IsNullOrWhiteSpace(dictMeta.Model) ? dictMeta.Model : regexModel;
            return (manufacturer, model, deviceType);
        }

        return (regexMfg, regexModel, regexType);
    }

    public static (string? Manufacturer, string? Model, string? DeviceType) InferFromSysDescrRegex(string? sysDescr)
    {
        if (string.IsNullOrWhiteSpace(sysDescr))
            return (null, null, "Network Device");

        var text = sysDescr.ToLowerInvariant();
        string? manufacturer = null;
        string? model = null;
        string? deviceType = null;

        // Detect Manufacturer
        if (text.Contains("kyocera")) manufacturer = "Kyocera";
        else if (text.Contains("cisco")) manufacturer = "Cisco";
        else if (text.Contains("fortinet") || text.Contains("fortigate")) manufacturer = "Fortinet";
        else if (text.Contains("hewlett-packard") || text.Contains("hp ") || text.Contains("laserjet")) manufacturer = "HP";
        else if (text.Contains("hikvision")) manufacturer = "Hikvision";
        else if (text.Contains("dahua")) manufacturer = "Dahua";
        else if (text.Contains("axis")) manufacturer = "Axis";
        else if (text.Contains("qnap")) manufacturer = "QNAP";
        else if (text.Contains("synology")) manufacturer = "Synology";
        else if (text.Contains("apc") || text.Contains("smart-ups") || text.Contains("schneider")) manufacturer = "APC";
        else if (text.Contains("eaton") || text.Contains("powerware")) manufacturer = "Eaton";
        else if (text.Contains("dell") || text.Contains("powerconnect") || text.Contains("idrac")) manufacturer = "Dell";
        else if (text.Contains("lexmark")) manufacturer = "Lexmark";
        else if (text.Contains("canon")) manufacturer = "Canon";
        else if (text.Contains("epson")) manufacturer = "Epson";
        else if (text.Contains("brother")) manufacturer = "Brother";
        else if (text.Contains("ricoh")) manufacturer = "Ricoh";
        else if (text.Contains("zebra")) manufacturer = "Zebra";
        else if (text.Contains("aruba") || text.Contains("procurve")) manufacturer = "Aruba";
        else if (text.Contains("juniper")) manufacturer = "Juniper";
        else if (text.Contains("mikrotik") || text.Contains("routeros")) manufacturer = "MikroTik";
        else if (text.Contains("ubiquiti") || text.Contains("unifi") || text.Contains("edgeswitch")) manufacturer = "Ubiquiti";

        // Detect Model hint if recognizable pattern
        var modelMatch = Regex.Match(sysDescr, @"\b(?:ECOSYS|TASKalfa|LaserJet|Catalyst|FortiGate|UniFi|DiskStation|RackStation|PowerConnect|Smart-UPS)\s+[A-Za-z0-9\-_/+]+", RegexOptions.IgnoreCase);
        if (modelMatch.Success)
        {
            model = modelMatch.Value.Trim();
        }

        // Detect Device Type
        if (Regex.IsMatch(text, @"laserjet|printer|kyocera|lexmark|zebra|epson|ricoh|brother|yazıcı", RegexOptions.IgnoreCase))
        {
            deviceType = "Network Printer";
        }
        else if (Regex.IsMatch(text, @"hikvision|dahua|camera|kamera|axis|uniview|cctv|ipcam|hanwha|mobotix|vivotek|tiandy", RegexOptions.IgnoreCase))
        {
            deviceType = "IP Security Camera";
        }
        else if (Regex.IsMatch(text, @"qnap|synology|nas|storage|readynas|truenas|diskstation|rackstation", RegexOptions.IgnoreCase))
        {
            deviceType = "Network Storage (NAS/SAN)";
        }
        else if (Regex.IsMatch(text, @"ups|pdu|powerware|apc|smart-ups|eaton|socomec|liebert|riello|cyberpower", RegexOptions.IgnoreCase))
        {
            deviceType = "Power Device (UPS/PDU)";
        }
        else if (Regex.IsMatch(text, @"switch|cisco|router|fortigate|firewall|aruba|juniper|mikrotik|ubiquiti|procurve|catalyst|edgeswitch", RegexOptions.IgnoreCase))
        {
            deviceType = "Switch / Router";
        }
        else
        {
            deviceType = "Network Infrastructure";
        }

        return (manufacturer, model, deviceType);
    }

    /// <summary>
    /// Extracts the IANA Private Enterprise Number (PEN) from an enterprise OID (e.g. 1.3.6.1.4.1.1347.41 -> 1347).
    /// </summary>
    public static int? ExtractEnterpriseNumber(string? sysObjectId)
    {
        if (string.IsNullOrWhiteSpace(sysObjectId)) return null;

        var clean = sysObjectId.Trim().TrimStart('.');
        if (clean.StartsWith("1.3.6.1.4.1."))
        {
            clean = clean["1.3.6.1.4.1.".Length..];
        }

        var dotIndex = clean.IndexOf('.');
        var part = dotIndex > 0 ? clean[..dotIndex] : clean;
        return int.TryParse(part, out var num) ? num : null;
    }
}