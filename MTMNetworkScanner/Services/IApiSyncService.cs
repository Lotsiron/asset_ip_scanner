using MTMNetworkScanner.Models;

namespace MTMNetworkScanner.Services;

/// <summary>
/// Service responsible for transmitting discovered network assets to the central Next.js ITAM Reconciliation Engine.
/// </summary>
public interface IApiSyncService
{
    /// <summary>
    /// Posts the list of discovered network assets to the configured central ServerUrl.
    /// </summary>
    Task<bool> SyncAssetsAsync(IEnumerable<NetworkAssetDto> assets, CancellationToken cancellationToken = default);
}
