using System.Net.Http.Headers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using MTMNetworkScanner.Configuration;
using MTMNetworkScanner.Models;

namespace MTMNetworkScanner.Services;

/// <summary>
/// Sync engine that transmits agentless SNMP discovery payloads to the central Next.js Reconciliation Engine.
/// Sends critical authorization and Tier 2 headers to safeguard Tier 1 Windows endpoint data.
/// </summary>
public sealed class ApiSyncService : IApiSyncService
{
    private readonly ILogger<ApiSyncService> _logger;
    private readonly ScannerConfig _config;
    private readonly HttpClient _httpClient;

    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull
    };

    public ApiSyncService(
        ILogger<ApiSyncService> logger,
        IOptions<ScannerConfig> config,
        HttpClient httpClient)
    {
        _logger = logger;
        _config = config.Value;
        _httpClient = httpClient;
    }

    /// <inheritdoc />
    public async Task<bool> SyncAssetsAsync(IEnumerable<NetworkAssetDto> assets, CancellationToken cancellationToken = default)
    {
        var assetList = assets.ToList();
        if (assetList.Count == 0)
        {
            _logger.LogInformation("No network assets provided to sync. Skipping API request.");
            return true;
        }

        if (string.IsNullOrWhiteSpace(_config.ServerUrl))
        {
            _logger.LogWarning("ServerUrl is not configured in ScannerConfig. Skipping API sync.");
            return false;
        }

        try
        {
            var jsonPayload = JsonSerializer.Serialize(assetList, JsonOptions);

            using var request = new HttpRequestMessage(HttpMethod.Post, _config.ServerUrl)
            {
                Content = new StringContent(jsonPayload, Encoding.UTF8, "application/json")
            };

            // Standard headers
            request.Headers.Accept.Clear();
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            // CRITICAL HEADER 1: Headless Agent Key for RBAC authorization
            if (!string.IsNullOrWhiteSpace(_config.ApiKey))
            {
                request.Headers.Add("X-Agent-Key", _config.ApiKey);
            }

            // CRITICAL HEADER 2: Mandatory Tier 2 header for Reconciliation Engine.
            // Tells Next.js to apply MAC-based matching and protect Tier 1 Windows OS telemetry.
            request.Headers.Add("x-source-tier", "2");

            _logger.LogInformation("Transmitting {Count} network asset(s) to Reconciliation Engine at {Url} (Tier 2)...",
                assetList.Count, _config.ServerUrl);

            using var response = await _httpClient.SendAsync(request, cancellationToken);
            var responseBody = await response.Content.ReadAsStringAsync(cancellationToken);

            if (!response.IsSuccessStatusCode)
            {
                _logger.LogWarning("API Sync rejected by server (HTTP {StatusCode} {ReasonPhrase}): {Body}",
                    (int)response.StatusCode, response.ReasonPhrase, responseBody);
                return false;
            }

            _logger.LogInformation("API Sync completed successfully (HTTP {StatusCode}): {Body}",
                (int)response.StatusCode, responseBody);

            return true;
        }
        catch (HttpRequestException ex)
        {
            _logger.LogWarning("Network error connecting to Next.js API ({Url}): {Message}",
                _config.ServerUrl, ex.Message);
            return false;
        }
        catch (TaskCanceledException ex) when (!cancellationToken.IsCancellationRequested)
        {
            _logger.LogWarning("API Sync timed out connecting to {Url}: {Message}",
                _config.ServerUrl, ex.Message);
            return false;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Unexpected error occurred during network asset synchronization to {Url}: {Message}",
                _config.ServerUrl, ex.Message);
            return false;
        }
    }
}
