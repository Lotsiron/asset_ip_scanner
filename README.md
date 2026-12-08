# MTMNetworkScanner (ITAM Architecture — Phase 2)

Centralized Agentless SNMP Discovery Scanner implemented as a .NET Worker Service. Sweeps static IP subnets, discovers network infrastructure devices (printers, switches, routers, and IP cameras), and synchronizes inventory to the Next.js Reconciliation Engine with Tier 2 protection.

## Quick Start

### Build & Run Locally
```powershell
dotnet build MTMNetworkScanner.sln
dotnet test MTMNetworkScanner.sln

cd MTMNetworkScanner
dotnet run
```

### Configuration
Edit `MTMNetworkScanner/appsettings.json`:
```json
{
  "ScannerConfig": {
    "ServerUrl": "http://localhost:3000/api/agent/sync",
    "ApiKey": "mtm-secret-agent-key-2026",
    "ScanIntervalHours": 12,
    "TargetIpRanges": ["172.16.10.1-172.16.10.254", "172.16.20.1-172.16.20.50"],
    "CommunityStrings": ["public"]
  }
}
```

For complete architectural details, MIB OID mappings, Windows Service installation, and Tier 2 reconciliation mechanics, see [DOCUMENTATION.md](DOCUMENTATION.md).
