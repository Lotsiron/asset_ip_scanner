using System.Net;
using System.Text.Json;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.Extensions.Options;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Models;
using MTMNetworkScanner.Services;
using MTMNetworkScanner.Utils;
using Xunit;

namespace MTMNetworkScanner.Tests;

public class ScannerTests
{
    [Fact]
    public void IpRangeParser_ExpandsTargetSubnets_Correctly()
    {
        // Arrange
        var inputRanges = new List<string>
        {
            "172.16.10.1-172.16.10.254",
            "172.16.20.1-172.16.20.50"
        };

        // Act
        var result = IpRangeParser.ParseRanges(inputRanges);

        // Assert: 254 + 50 = 304 unique IPs
        Assert.Equal(304, result.Count);
        Assert.Equal("172.16.10.1", result.First().ToString());
        Assert.Equal("172.16.10.254", result[253].ToString());
        Assert.Equal("172.16.20.1", result[254].ToString());
        Assert.Equal("172.16.20.50", result.Last().ToString());
    }

    [Fact]
    public void IpRangeParser_SupportsShorthand_And_Cidr()
    {
        var shorthand = IpRangeParser.ParseRange("172.16.10.1-50");
        Assert.Equal(50, shorthand.Count);
        Assert.Equal("172.16.10.1", shorthand.First().ToString());
        Assert.Equal("172.16.10.50", shorthand.Last().ToString());

        var cidr = IpRangeParser.ParseRange("192.168.1.0/24");
        Assert.Equal(254, cidr.Count);
        Assert.Equal("192.168.1.1", cidr.First().ToString());
        Assert.Equal("192.168.1.254", cidr.Last().ToString());

        var single = IpRangeParser.ParseRange("10.0.0.5");
        Assert.Single(single);
        Assert.Equal("10.0.0.5", single[0].ToString());
    }

    [Fact]
    public void SnmpScanner_FormatMacAddress_FormatsProperHex()
    {
        var validBytes = new byte[] { 0x00, 0x11, 0x22, 0xAA, 0xBB, 0xCC };
        var mac = SnmpScanner.FormatMacAddress(validBytes);
        Assert.Equal("00:11:22:AA:BB:CC", mac);

        // All zeroes should be filtered as invalid/loopback
        var zeroBytes = new byte[] { 0, 0, 0, 0, 0, 0 };
        Assert.Null(SnmpScanner.FormatMacAddress(zeroBytes));

        // All FF should be filtered as broadcast
        var broadcastBytes = new byte[] { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
        Assert.Null(SnmpScanner.FormatMacAddress(broadcastBytes));

        // Invalid length
        Assert.Null(SnmpScanner.FormatMacAddress(new byte[] { 1, 2, 3 }));
    }

    [Fact]
    public void SnmpScanner_CleanSerial_FiltersNoisePlaceholders()
    {
        Assert.Equal("VND12345", SnmpScanner.CleanSerial("  VND12345  "));
        Assert.Null(SnmpScanner.CleanSerial("None"));
        Assert.Null(SnmpScanner.CleanSerial("N/A"));
        Assert.Null(SnmpScanner.CleanSerial("To be filled by O.E.M."));
        Assert.Null(SnmpScanner.CleanSerial("AB")); // Under 3 characters
        Assert.Null(SnmpScanner.CleanSerial(""));
    }

    [Fact]
    public void NetworkAssetDto_Serializes_MatchingNextJsSchema()
    {
        var dto = new NetworkAssetDto
        {
            MacAddress = "00:11:22:33:44:55",
            SerialNumber = "SN-987654",
            Hostname = "SW-CORE-01",
            Name = "SW-CORE-01",
            IpAddress = "172.16.10.1",
            Manufacturer = "Cisco",
            ModelNumber = "C2960",
            DeviceType = "Switch / Router",
            SourceTier = 2,
            SysDescr = "Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M)"
        };
        dto.CustomData["sys_descr"] = dto.SysDescr;
        dto.CustomData["snmp_community"] = "mtm-snmp-read";

        var json = JsonSerializer.Serialize(dto);
        using var doc = JsonDocument.Parse(json);
        var root = doc.RootElement;

        Assert.Equal("00:11:22:33:44:55", root.GetProperty("macAddress").GetString());
        Assert.Equal("SN-987654", root.GetProperty("serialNumber").GetString());
        Assert.Equal("SW-CORE-01", root.GetProperty("hostname").GetString());
        Assert.Equal("SW-CORE-01", root.GetProperty("name").GetString());
        Assert.Equal("172.16.10.1", root.GetProperty("ipAddress").GetString());
        Assert.Equal(2, root.GetProperty("sourceTier").GetInt32());

        // Check customData.sys_descr
        var customData = root.GetProperty("customData");
        Assert.Equal("Cisco IOS Software, C2960 Software (C2960-LANBASEK9-M)",
            customData.GetProperty("sys_descr").GetString());
    }

    [Fact]
    public async Task ApiSyncService_Includes_RequiredHeaders_And_SourceTier()
    {
        HttpRequestMessage? capturedRequest = null;

        var handler = new TestHttpMessageHandler(req =>
        {
            capturedRequest = req;
            return new HttpResponseMessage(HttpStatusCode.OK)
            {
                Content = new StringContent(@"{""success"":true,""summary"":{""processedDevices"":1}}")
            };
        });

        var client = new HttpClient(handler);
        var config = Options.Create(new ScannerConfig
        {
            ServerUrl = "http://localhost:3000/api/agent/sync",
            ApiKey = "mtm-secret-agent-key-2026"
        });

        var service = new ApiSyncService(NullLogger<ApiSyncService>.Instance, config, client);

        var assets = new List<NetworkAssetDto>
        {
            new()
            {
                MacAddress = "AA:BB:CC:DD:EE:FF",
                Hostname = "KYOCERA-PRINTER",
                IpAddress = "172.16.10.45",
                SourceTier = 2
            }
        };

        var success = await service.SyncAssetsAsync(assets);

        Assert.True(success);
        Assert.NotNull(capturedRequest);

        // Verify CRITICAL HEADERS
        Assert.True(capturedRequest!.Headers.Contains("X-Agent-Key"));
        Assert.Equal("mtm-secret-agent-key-2026", capturedRequest.Headers.GetValues("X-Agent-Key").First());

        Assert.True(capturedRequest.Headers.Contains("x-source-tier"));
        Assert.Equal("2", capturedRequest.Headers.GetValues("x-source-tier").First());
    }

    [Fact]
    public void SysObjectDictionary_LoadsDictionary_AndReturnsCount()
    {
        var config = Options.Create(new ScannerConfig { SysObjectDictionaryPath = "sysobject.ids" });
        var dictionary = new SysObjectDictionary(NullLogger<SysObjectDictionary>.Instance, config);

        Assert.True(dictionary.Count > 9000, $"Expected > 9000 entries, but got {dictionary.Count}");
    }

    [Fact]
    public void SysObjectDictionary_ExactMatch_ResolvesDevice()
    {
        var config = Options.Create(new ScannerConfig { SysObjectDictionaryPath = "sysobject.ids" });
        var dictionary = new SysObjectDictionary(NullLogger<SysObjectDictionary>.Instance, config);

        // 9.1.516 -> Cisco | NETWORKING | Catalyst 3750-24/48
        var meta = dictionary.LookupDevice("1.3.6.1.4.1.9.1.516");
        Assert.NotNull(meta);
        Assert.Equal("Cisco", meta.Vendor);
        Assert.Equal("Switch / Router", meta.DeviceType);
        Assert.Equal("Catalyst 3750-24/48", meta.Model);

        // 12356.15.60 -> Fortinet | NETWORKING | Fortigate 60
        var fortinet = dictionary.LookupDevice(".1.3.6.1.4.1.12356.15.60");
        Assert.NotNull(fortinet);
        Assert.Equal("Fortinet", fortinet.Vendor);
        Assert.Equal("Switch / Router", fortinet.DeviceType);
        Assert.Equal("Fortigate 60", fortinet.Model);
    }

    [Fact]
    public void SysObjectDictionary_LongestPrefixMatch_ResolvesDevice()
    {
        var config = Options.Create(new ScannerConfig { SysObjectDictionaryPath = "sysobject.ids" });
        var dictionary = new SysObjectDictionary(NullLogger<SysObjectDictionary>.Instance, config);

        // Device returns a specific sub-OID: 1.3.6.1.4.1.1347.41.2
        // In dictionary, 1347.41 exists (Kyocera | PRINTER)
        var meta = dictionary.LookupDevice("1.3.6.1.4.1.1347.41.2");
        Assert.NotNull(meta);
        Assert.Equal("Kyocera", meta.Vendor);
        Assert.Equal("Network Printer", meta.DeviceType);
        Assert.Equal("1347.41", meta.OidPrefix);

        // Sub-variant of Cisco 9.1.516
        var subCisco = dictionary.LookupDevice("1.3.6.1.4.1.9.1.516.99.1");
        Assert.NotNull(subCisco);
        Assert.Equal("Cisco", subCisco.Vendor);
        Assert.Equal("Switch / Router", subCisco.DeviceType);
        Assert.Equal("Catalyst 3750-24/48", subCisco.Model);

        // Uncataloged model under Cisco enterprise (9.9999.1) -> matches root "9"
        var genericCisco = dictionary.LookupDevice("1.3.6.1.4.1.9.9999.1");
        Assert.NotNull(genericCisco);
        Assert.Equal("Cisco", genericCisco.Vendor);
        Assert.Equal("Switch / Router", genericCisco.DeviceType);
        Assert.Null(genericCisco.Model);
    }

    [Fact]
    public void SysObjectDictionary_NormalizesEnterpriseOids()
    {
        Assert.Equal("1347.41", SysObjectDictionary.NormalizeEnterpriseOid("1.3.6.1.4.1.1347.41"));
        Assert.Equal("1347.41", SysObjectDictionary.NormalizeEnterpriseOid(".1.3.6.1.4.1.1347.41"));
        Assert.Equal("1347.41", SysObjectDictionary.NormalizeEnterpriseOid("1347.41"));
        Assert.Equal("", SysObjectDictionary.NormalizeEnterpriseOid(""));
        Assert.Equal("", SysObjectDictionary.NormalizeEnterpriseOid(null));
    }

    [Fact]
    public void SysObjectDictionary_MapsGlpiTypes_ToItamCategories()
    {
        Assert.Equal("Switch / Router", SysObjectDictionary.MapGlpiType("NETWORKING"));
        Assert.Equal("Network Printer", SysObjectDictionary.MapGlpiType("PRINTER"));
        Assert.Equal("IP Security Camera", SysObjectDictionary.MapGlpiType("VIDEO"));
        Assert.Equal("Network Storage (NAS/SAN)", SysObjectDictionary.MapGlpiType("STORAGE"));
        Assert.Equal("Power Device (UPS/PDU)", SysObjectDictionary.MapGlpiType("POWER"));
        Assert.Equal("Server / Host", SysObjectDictionary.MapGlpiType("COMPUTER"));
        Assert.Equal("VoIP Phone", SysObjectDictionary.MapGlpiType("PHONE"));
        Assert.Equal("KVM Switch", SysObjectDictionary.MapGlpiType("KVM"));
        Assert.Equal("Network Infrastructure", SysObjectDictionary.MapGlpiType(null));
    }

    [Fact]
    public void ResolutionHierarchy_PrioritizesDictionary_WithRegexFallback()
    {
        var config = Options.Create(new ScannerConfig { SysObjectDictionaryPath = "sysobject.ids" });
        var dictionary = new SysObjectDictionary(NullLogger<SysObjectDictionary>.Instance, config);

        // Case 1: Exact dictionary match with Model -> Instant resolution, no regex needed
        var ciscoMeta = dictionary.LookupDevice("1.3.6.1.4.1.9.1.516");
        Assert.NotNull(ciscoMeta);
        Assert.Equal("Cisco", ciscoMeta.Vendor);
        Assert.Equal("Catalyst 3750-24/48", ciscoMeta.Model);

        // Case 2: Dictionary resolves Vendor & Type (Kyocera PRINTER from 1347.41), model comes from sysDescr
        var kyoceraMeta = dictionary.LookupDevice("1.3.6.1.4.1.1347.41.2");
        Assert.NotNull(kyoceraMeta);
        Assert.Equal("Kyocera", kyoceraMeta.Vendor);
        Assert.Null(kyoceraMeta.Model);

        // Regex fallback extracts the model
        var (mfg, model, type) = SnmpScanner.InferFromSysDescrRegex("Kyocera ECOSYS M2040dn");
        Assert.Equal("Kyocera", mfg);
        Assert.Equal("ECOSYS M2040dn", model);
        Assert.Equal("Network Printer", type);

        // Case 3: Unknown sysObjectID -> Full regex fallback
        var unknownOidMeta = dictionary.LookupDevice("1.3.6.1.4.1.999999.1");
        Assert.Null(unknownOidMeta);

        var (camMfg, camModel, camType) = SnmpScanner.InferFromSysDescrRegex("Hikvision IP Camera DS-2CD2043G0-I");
        Assert.Equal("Hikvision", camMfg);
        Assert.Equal("IP Security Camera", camType);

        // Case 4: Storage & Power infrastructure classification
        var (qnapMfg, _, qnapType) = SnmpScanner.InferFromSysDescrRegex("QNAP Turbo NAS QTS 5.1.0");
        Assert.Equal("QNAP", qnapMfg);
        Assert.Equal("Network Storage (NAS/SAN)", qnapType);

        var (synMfg, synModel, synType) = SnmpScanner.InferFromSysDescrRegex("Synology DiskStation DS920+ DSM 7.2");
        Assert.Equal("Synology", synMfg);
        Assert.Equal("DiskStation DS920+", synModel);
        Assert.Equal("Network Storage (NAS/SAN)", synType);

        var (apcMfg, apcModel, apcType) = SnmpScanner.InferFromSysDescrRegex("APC Smart-UPS 3000 RM");
        Assert.Equal("APC", apcMfg);
        Assert.Equal("Smart-UPS 3000", apcModel);
        Assert.Equal("Power Device (UPS/PDU)", apcType);

        var (fortiMfg, fortiModel, fortiType) = SnmpScanner.InferFromSysDescrRegex("Fortinet FortiGate 100F v7.2.5");
        Assert.Equal("Fortinet", fortiMfg);
        Assert.Equal("FortiGate 100F", fortiModel);
        Assert.Equal("Switch / Router", fortiType);
    }

    [Fact]
    public async Task ResolveReverseDnsAsync_StripsDomainSuffix_AndEnforcesTimeout()
    {
        // 1. Loopback 127.0.0.1 should resolve quickly without domain or suffix issues
        var loopbackName = await SnmpScanner.ResolveReverseDnsAsync(IPAddress.Loopback);
        if (loopbackName != null)
        {
            // Must not contain dots (domain stripped)
            Assert.DoesNotContain(".", loopbackName);
        }

        // 2. Unreachable / non-routable IP (TEST-NET-1: 192.0.2.1) must not hang beyond 500ms
        var stopwatch = System.Diagnostics.Stopwatch.StartNew();
        var timeoutResult = await SnmpScanner.ResolveReverseDnsAsync(IPAddress.Parse("192.0.2.1"));
        stopwatch.Stop();

        Assert.Null(timeoutResult);
        // Assert it returned within reasonable bound (500ms timeout + small scheduler tolerance)
        Assert.True(stopwatch.ElapsedMilliseconds < 1500, $"Expected timeout around 500ms, took {stopwatch.ElapsedMilliseconds}ms");
    }

    [Fact]
    public void SnmpScanner_ExtractEnterpriseNumber_ParsesCorrectly()
    {
        Assert.Equal(1347, SnmpScanner.ExtractEnterpriseNumber("1.3.6.1.4.1.1347.41"));
        Assert.Equal(1347, SnmpScanner.ExtractEnterpriseNumber(".1.3.6.1.4.1.1347.41.2"));
        Assert.Equal(1347, SnmpScanner.ExtractEnterpriseNumber("1347.41"));
        Assert.Equal(9, SnmpScanner.ExtractEnterpriseNumber("1.3.6.1.4.1.9.1.516"));
        Assert.Equal(11, SnmpScanner.ExtractEnterpriseNumber("1.3.6.1.4.1.11.2.3.9"));
        Assert.Equal(12356, SnmpScanner.ExtractEnterpriseNumber("1.3.6.1.4.1.12356.101.1"));
        Assert.Null(SnmpScanner.ExtractEnterpriseNumber(null));
        Assert.Null(SnmpScanner.ExtractEnterpriseNumber(""));
        Assert.Null(SnmpScanner.ExtractEnterpriseNumber("invalid"));
    }

    private sealed class TestHttpMessageHandler(Func<HttpRequestMessage, HttpResponseMessage> handler)
        : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            return Task.FromResult(handler(request));
        }
    }
}
