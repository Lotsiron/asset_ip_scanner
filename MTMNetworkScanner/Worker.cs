using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Services;

namespace MTMNetworkScanner;

/// <summary>
/// Long-running background worker service that orchestrates periodic SNMP subnet sweeping
/// and synchronizes discovered infrastructure devices to the Next.js ITAM engine.
/// </summary>
public sealed class Worker : BackgroundService
{
    private readonly ILogger<Worker> _logger;
    private readonly ISnmpScanner _snmpScanner;
    private readonly IApiSyncService _apiSyncService;
    private readonly IOptions<ScannerConfig> _config;

    public Worker(
        ILogger<Worker> logger,
        ISnmpScanner snmpScanner,
        IApiSyncService apiSyncService,
        IOptions<ScannerConfig> config)
    {
        _logger = logger;
        _snmpScanner = snmpScanner;
        _apiSyncService = apiSyncService;
        _config = config;
    }

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        _logger.LogInformation("==================================================");
        _logger.LogInformation("MTMNetworkScanner (Tier 2 Agentless SNMP Service) Started");
        _logger.LogInformation("Target Server: {Url}", _config.Value.ServerUrl);
        _logger.LogInformation("Scan Interval: {Hours} hours", _config.Value.ScanIntervalHours);
        _logger.LogInformation("Configured Subnets: {Ranges}", string.Join(", ", _config.Value.TargetIpRanges));
        _logger.LogInformation("==================================================");

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                _logger.LogInformation("[Cycle Start] Beginning scheduled SNMP network sweep at {Time} (UTC)...", DateTimeOffset.UtcNow);

                var discoveredAssets = await _snmpScanner.ScanAllAsync(stoppingToken);

                if (discoveredAssets.Count > 0)
                {
                    _logger.LogInformation("[SNMP] Discovered {Count} active network infrastructure asset(s). Starting API sync...",
                        discoveredAssets.Count);

                    var syncResult = await _apiSyncService.SyncAssetsAsync(discoveredAssets, stoppingToken);
                    if (syncResult)
                    {
                        _logger.LogInformation("[API Sync] Successfully synced {Count} assets to Reconciliation Engine.",
                            discoveredAssets.Count);
                    }
                    else
                    {
                        _logger.LogWarning("[API Sync] Asset synchronization failed or returned errors. Will retry on next cycle.");
                    }
                }
                else
                {
                    _logger.LogInformation("[SNMP] No responsive SNMP infrastructure devices were discovered in this sweep.");
                }
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                _logger.LogInformation("MTMNetworkScanner stopping token received. Exiting background loop gracefully.");
                break;
            }
            catch (Exception ex)
            {
                // Top-level crash protection: Never crash the Worker Service process on network/IO failures
                _logger.LogError(ex, "Unhandled exception in MTMNetworkScanner sweep cycle: {Message}", ex.Message);
            }

            var intervalHours = Math.Max(1, _config.Value.ScanIntervalHours);
            _logger.LogInformation("[Cycle End] Next SNMP network sweep scheduled in {Hours} hour(s). Waiting...", intervalHours);

            try
            {
                await Task.Delay(TimeSpan.FromHours(intervalHours), stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
        }

        _logger.LogInformation("MTMNetworkScanner background service stopped.");
    }
}
