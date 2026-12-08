using System.Net;
using Lextm.SharpSnmpLib;
using Lextm.SharpSnmpLib.Messaging;
using Xunit;
using Xunit.Abstractions;

namespace MTMNetworkScanner.Tests;

public class LiveDiagnosticTest(ITestOutputHelper output)
{
    [Fact]
    public async Task VerifyCompleteKyoceraExtraction()
    {
        var ip = IPAddress.Parse("172.16.19.29");
        var endpoint = new IPEndPoint(ip, 161);
        var community = new OctetString("public");

        var oids = new List<Variable>
        {
            new(new ObjectIdentifier("1.3.6.1.2.1.1.5.0"), new Null()),                 // sysName
            new(new ObjectIdentifier("1.3.6.1.4.1.1347.40.10.1.1.5.1"), new Null()),    // Kyocera Host Name
            new(new ObjectIdentifier("1.3.6.1.2.1.1.6.0"), new Null()),                 // sysLocation
            new(new ObjectIdentifier("1.3.6.1.4.1.1347.43.5.1.1.29.1"), new Null()),    // Kyocera Asset Tag
            new(new ObjectIdentifier("1.3.6.1.2.1.43.5.1.1.16.1"), new Null()),        // prtGeneralPrinterName (Model)
            new(new ObjectIdentifier("1.3.6.1.2.1.43.5.1.1.17.1"), new Null())         // prtGeneralSerialNumber
        };

        using var cts = new CancellationTokenSource(2000);
        var response = await Messenger.GetAsync(VersionCode.V2, endpoint, community, oids, cts.Token);

        output.WriteLine("Extracted values:");
        foreach (var v in response)
        {
            output.WriteLine($"  {v.Id} => '{v.Data}'");
        }

        Assert.Equal("MUHASEBE-KYOCERA", response[1].Data.ToString());
        Assert.Equal("4.KAT", response[2].Data.ToString());
        Assert.Equal("MTM-P-40003", response[3].Data.ToString());
        Assert.Equal("ECOSYS M3645idn", response[4].Data.ToString());
        Assert.Equal("R4T0217725", response[5].Data.ToString());
    }
}
