using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using MTMNetworkScanner;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Services;

var builder = Host.CreateApplicationBuilder(args);

// Enable running as a Windows Service when installed via sc.exe or PowerShell
builder.Services.AddWindowsService(options =>
{
    options.ServiceName = "MTMNetworkScanner";
});

// Bind strongly-typed ScannerConfig
builder.Services.Configure<ScannerConfig>(builder.Configuration.GetSection(ScannerConfig.SectionName));

// Configure HttpClient for Next.js API sync
builder.Services.AddHttpClient<IApiSyncService, ApiSyncService>(client =>
{
    client.Timeout = TimeSpan.FromSeconds(60);
});

// Register GLPI sysObject Identification Dictionary
builder.Services.AddSingleton<ISysObjectDictionary, SysObjectDictionary>();

// Register SNMP Discovery Scanner
builder.Services.AddSingleton<ISnmpScanner, SnmpScanner>();

// Register Background Worker Service
builder.Services.AddHostedService<Worker>();

var host = builder.Build();
host.Run();
