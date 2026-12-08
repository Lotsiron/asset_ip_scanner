# MTMNetworkScanner — Technical Architecture & Operations Guide (PHASE 2)

## 1. Executive Summary

**MTMNetworkScanner** represents **PHASE 2** of the MTM IT Asset Management (ITAM) platform. It functions as a centralized, agentless infrastructure discovery scanner running as a high-performance **.NET 10 Worker Service**. 

Unlike Tier 1 endpoints (laptops and desktops running the local `MTMAgent`), network infrastructure devices—including managed switches, routers, firewalls, network printers, and IP security cameras—cannot run host software agents. The **MTMNetworkScanner** sweeps target IP subnets periodically, interrogates online devices using **SNMP (v2c / v1)** on UDP Port 161, extracts critical hardware telemetry (MAC address, serial number, hostname, system description), and synchronizes the results to the central Next.js Reconciliation Engine (`/api/agent/sync`).

---

## 2. Multi-Tier ITAM Architecture & Tier 2 Protection

```
┌────────────────────────────────────────────────────────────┐
│                    ITAM CENTRAL SERVER                     │
│               Next.js Reconciliation Engine                │
│                 POST /api/agent/sync                       │
└───────────────▲────────────────────────────▲───────────────┘
                │                            │
   Tier 1 Telemetry (Deep)      Tier 2 Telemetry (Agentless)
   Header: None / Tier 1        Header: x-source-tier: "2"
   • Hostname / UUID            • MAC Address matching
   • Windows Registry & WMI     • Protects OS & Software telemetry
   • Installed Software Catalog • Updates Network / IP mapping only
                │                            │
 ┌──────────────┴───────────────┐ ┌──────────┴──────────────────┐
 │       MTMAgent (Tier 1)      │ │   MTMNetworkScanner (Tier 2)│
 │ Installed on Windows Laptops │ │ Centralized SNMP Sweeper    │
 └──────────────────────────────┘ └──────────┬──────────────────┘
                                             │
                             SNMP GET/WALK (UDP Port 161)
                                             │
                     ┌───────────────────────┼───────────────────────┐
                     ▼                       ▼                       ▼
            [Printers / MFPs]      [Switches / Routers]      [IP CCTV Cameras]
             Kyocera, HP, etc.       Cisco, Fortinet, etc.    Hikvision, Dahua
```

### Critical Ingestion Headers:
- **`X-Agent-Key`**: Secret token authorizing headless ingestion without interactive user sessions.
- **`x-source-tier: "2"`**: **MANDATORY.** Instructs the Next.js Reconciliation Engine that this data originates from an agentless SNMP scanner. When matching existing records via MAC address:
  - If the device was originally inventoried by a Tier 1 Windows agent, the server **only updates network mapping (IP address / last seen)** and **strictly preserves** all OS-level hardware specs, serials, and software catalogs.
  - If the device is an infrastructure asset (Printer, Switch, Camera), it establishes or updates the hardware asset record in the appropriate infrastructure category.

---

## 3. Project Structure

```
AssetScanner/
├── MTMNetworkScanner.sln             # Solution file
├── README.md                         # Quick-start instructions
├── DOCUMENTATION.md                  # Comprehensive technical specification
├── MTMNetworkScanner/
│   ├── Configuration/
│   │   └── ScannerConfig.cs          # Strongly-typed configuration model
│   ├── Models/
│   │   ├── DeviceMeta.cs             # GLPI resolved device metadata
│   │   └── NetworkAssetDto.cs        # Ingestion payload DTO matching Next.js schema
│   ├── Services/
│   │   ├── ISysObjectDictionary.cs   # GLPI dictionary interface
│   │   ├── SysObjectDictionary.cs    # Longest-prefix Trie dictionary engine (9500+ OIDs)
│   │   ├── ISnmpScanner.cs           # Scanner interface
│   │   ├── SnmpScanner.cs            # Multi-threaded SharpSnmpLib discovery engine
│   │   ├── IApiSyncService.cs        # API sync interface
│   │   └── ApiSyncService.cs         # Resilient HTTP client with retry and error handling
│   ├── Utils/
│   │   └── IpRangeParser.cs          # Subnet range, shorthand, and CIDR parser
│   ├── sysobject.ids                 # GLPI/FusionInventory hardware identification DB
│   ├── appsettings.json              # Primary service configuration
│   ├── appsettings.Development.json  # Development overrides
│   ├── MTMNetworkScanner.csproj      # .NET 10 Worker Service project
│   ├── Program.cs                    # Dependency Injection and Windows Service host
│   └── Worker.cs                     # BackgroundService loop with crash protection
└── MTMNetworkScanner.Tests/
    ├── MTMNetworkScanner.Tests.csproj# xUnit Test project
    ├── sysobject.ids                 # Embedded test copy
    └── ScannerTests.cs               # Full test suite (12 tests passing)
```

---

## 4. OID Reference Table

The scanner probes responsive devices with `sysDescr` (1.3.6.1.2.1.1.1.0) using configured community strings (`public`, `mtm-snmp-read`). Once authenticated, it extracts:

| MIB Specification | Object Identifier (OID) | Target Field | Extraction & Normalization Logic |
| :--- | :--- | :--- | :--- |
| **RFC 1213 (MIB-II)** | `1.3.6.1.2.1.1.2.0` | `sysObjectID` / `customData.sys_object_id` | Queried for GLPI dictionary longest-prefix matching (`Vendor`, `DeviceType`, `Model`). |
| **RFC 1213 (MIB-II)** | `1.3.6.1.2.1.1.5.0` | `hostname` (Step 1) | Strips control characters, trailing whitespace, and null terminators. |
| **Kyocera Enterprise MIB** | `1.3.6.1.4.1.1347.40.10.1.1.5.1` | `hostname` (Step 2A) | Kyocera Command Center RX configured Host Name (e.g. `MUHASEBE-KYOCERA`). |
| **HP JetDirect MIB** | `1.3.6.1.4.1.11.2.4.3.1.2.0` | `hostname` (Step 2B) | HP JetDirect configured system hostname. |
| **Cisco Systems MIB** | `1.3.6.1.4.1.9.2.1.3.0` | `hostname` (Step 2C) | Cisco chassis / system hostname. |
| **Fortinet MIB** | `1.3.6.1.4.1.12356.101.4.1.1.0` / `.100.1.1.1.0` | `hostname` / `serialNumber` | FortiGate administrative host name and hardware serial number. |
| **QNAP NAS MIB** | `1.3.6.1.4.1.24681.1.2.1.0` / `.12.0` / `.11.0` | `hostname` / `modelNumber` / `serialNumber` | QNAP NAS System Name, Model string, and Hardware Serial. |
| **Synology NAS MIB** | `1.3.6.1.4.1.6574.1.5.1.0` / `.5.2.0` | `modelNumber` / `serialNumber` | Synology DiskStation model and serial number. |
| **MikroTik RouterOS MIB** | `1.3.6.1.4.1.14988.1.1.4.4.0` / `.7.1.0` / `.7.3.0` | `hostname` / `modelNumber` / `serialNumber` | RouterOS System Identity, Board Model, and Board Serial. |
| **APC / Schneider UPS MIB** | `1.3.6.1.4.1.318.1.1.1.1.1.2.0` / `.1.1.0` / `.2.3.0` | `hostname` / `modelNumber` / `serialNumber` | APC Smart-UPS ident name, model number, and serial number. |
| **Hikvision Camera MIB** | `1.3.6.1.4.1.50001.1.100.1.1.2.0` | `serialNumber` | Hikvision IP camera hardware serial number. |
| **RFC 3805 (Printer MIB)**| `1.3.6.1.2.1.43.5.1.1.16.1`| `hostname` / `modelNumber` (Step 3) | Printer MIB `prtGeneralPrinterName`. Distinguishes custom hostnames from factory model strings. |
| **Reverse DNS (Fallback)**| DNS PTR (`Dns.GetHostEntryAsync`) | `hostname` (Step 4) | Reverse DNS lookup with strict 500ms timeout and domain suffix stripping. |
| **RFC 1213 (MIB-II)** | `1.3.6.1.2.1.1.6.0` | `customData.location` / `sys_location` | Physical location configured on device (e.g. `4.KAT`). |
| **Kyocera Enterprise MIB** | `1.3.6.1.4.1.1347.43.5.1.1.29.1` | `assetTag` / `customData.asset_number` | Kyocera Command Center RX Asset Number (e.g. `MTM-P-40003`). |
| **RFC 1213 (MIB-II)** | `1.3.6.1.2.1.1.1.0` | `sysDescr` / `customData.sys_descr` | Full description string. Also used for regex fallback/enrichment. |
| **RFC 1213 (IF-MIB)** | `1.3.6.1.2.1.2.2.1.6` (`.1` / walk) | `macAddress` | Hex bytes converted to canonical standard format `AA:BB:CC:DD:EE:FF`. Filters out `00:00:00:00:00:00` and `FF:FF:FF:FF:FF:FF`. |
| **RFC 1493 (BRIDGE-MIB)**| `1.3.6.1.2.1.17.1.1.0` | `macAddress` (fallback) | Base bridge MAC address for managed switches lacking standard ifTable MACs. |
| **RFC 4133 (Entity MIB)**| `1.3.6.1.2.1.47.1.1.1.1.11` | `serialNumber` | Queried on switches, routers, and modular hardware chassis. |
| **RFC 3805 (Printer MIB)**| `1.3.6.1.2.1.43.5.1.1.17` | `serialNumber` | Queried on network printers (Kyocera, HP, Lexmark, Epson, etc.). |
| **Win32 ARP (Fallback)**| `SendARP` API | `macAddress` (fallback) | Local ARP table resolution if an SNMP device does not expose physical MACs. |

---

## 5. GLPI Device Identification Engine & Resolution Hierarchy

### Longest-Prefix Matching Architecture
The scanner embeds the GLPI/FusionInventory `sysobject.ids` flat file containing over 9,500 enterprise OID definitions. On service startup, `SysObjectDictionary` constructs an in-memory sub-identifier token **Trie**:
1. Strips leading dots and the standard enterprise root `1.3.6.1.4.1.` (e.g., `1.3.6.1.4.1.9.1.516` becomes `9.1.516`).
2. Performs $O(k)$ token-by-token longest prefix matching. If a device returns `1.3.6.1.4.1.1347.41.2` (Kyocera printer variant) and the dictionary defines `1347.41`, it cleanly matches the `1347.41` prefix without false positive substring collisions.
3. Automatically maps GLPI categories to ITAM UI types:
   - `NETWORKING` $\rightarrow$ `Switch / Router`
   - `PRINTER` $\rightarrow$ `Network Printer`
   - `VIDEO` $\rightarrow$ `IP Security Camera`
   - `STORAGE` $\rightarrow$ `Network Storage (NAS/SAN)`
   - `POWER` $\rightarrow$ `Power Device (UPS/PDU)`
   - `COMPUTER` $\rightarrow$ `Server / Host`
   - `PHONE` $\rightarrow$ `VoIP Phone`
   - `KVM` $\rightarrow$ `KVM Switch`

### Resolution Hierarchy
```
┌──────────────────────────────────────────────┐
│       Query Device: sysObjectID + sysDescr   │
└──────────────────────┬───────────────────────┘
                       │
       [1] GLPI sysObject Dictionary Lookup
                       │
          ┌────────────┴────────────┐
          ▼                         ▼
   Exact Model Match?         Partial / Missing?
 (Vendor, Model, Type)      (Generic Enterprise OID)
          │                         │
          │                         ▼
          │               [2] sysDescr Regex
          │               Extract specific Model
          │               (e.g., "ECOSYS M2040dn")
          │                         │
          └────────────┬────────────┘
                       ▼
         Resolved Asset Metadata
      (Manufacturer, Model, DeviceType)
```

1. **Dictionary First**: If `sysObjectID` returns a match with `Vendor`, `DeviceType`, and `Model`, it is returned immediately with zero regex overhead.
2. **Hybrid Enrichment**: If `sysObjectID` returns a vendor and device type (e.g. `Kyocera` + `Network Printer`), but no specific model, the scanner enriches the record by extracting the model from `sysDescr` (e.g. `ECOSYS M2040dn`).
3. **Regex Fallback**: If `sysObjectID` is uncataloged or missing, the scanner seamlessly falls back to full `sysDescr` keyword/regex classification.

---

## 6. Hostname Resolution Waterfall (Asset Name Guarantee)

To prevent assets from appearing with only a generic vendor/brand name or factory model number in the ITAM dashboard, `SnmpScanner` resolves device names via a prioritized multi-tier waterfall:

```
┌────────────────────────────────────────────────────────────┐
│              Step 1: MIB-II sysName                        │
│              OID: 1.3.6.1.2.1.1.5.0                        │
└─────────────────────────────┬──────────────────────────────┘
                              │ (If null or empty)
                              ▼
┌────────────────────────────────────────────────────────────┐
│              Step 2: Multi-Vendor Enterprise Host Name OIDs│
│              • Kyocera:  1.3.6.1.4.1.1347.40.10.1.1.5.1    │
│              • HP:       1.3.6.1.4.1.11.2.4.3.1.2.0        │
│              • Cisco:    1.3.6.1.4.1.9.2.1.3.0             │
│              • Fortinet: 1.3.6.1.4.1.12356.101.4.1.1.0     │
│              • MikroTik: 1.3.6.1.4.1.14988.1.1.4.4.0       │
│              • Canon:    1.3.6.1.4.1.1602.1.1.1.1.0        │
│              • Xerox:    1.3.6.1.4.1.253.8.51.10.2.1.4.1   │
│              • Ricoh:    1.3.6.1.4.1.367.3.2.1.1.1.1.0     │
│              • Lexmark:  1.3.6.1.4.1.641.2.1.2.1.2.1       │
│              • Brother:  1.3.6.1.4.1.2435.2.3.9.1          │
│              • APC UPS:  1.3.6.1.4.1.318.1.1.1.1.1.2.0     │
└─────────────────────────────┬──────────────────────────────┘
                              │ (If null or empty)
                              ▼
┌────────────────────────────────────────────────────────────┐
│              Step 3: Reverse DNS Lookup                    │
│              Dns.GetHostEntryAsync(ipAddress)              │
│              • Strict 500ms timeout                        │
│              • Domain suffix stripped ("A.domain" -> "A")  │
└─────────────────────────────┬──────────────────────────────┘
                              │ (If null or empty)
                              ▼
┌────────────────────────────────────────────────────────────┐
│              Step 4: Printer MIB prtGeneralPrinterName     │
│              OID: 1.3.6.1.2.1.43.5.1.1.16.1 (and walk)     │
│              • Demotes factory model strings               │
└─────────────────────────────┬──────────────────────────────┘
                              │ (If still null or empty)
                              ▼
┌────────────────────────────────────────────────────────────┐
│              Step 5: Deterministic ITAM Fallback Name      │
│              "${Manufacturer} ${Model} (${IP})"            │
│              • Prevents bare brand names like "Kyocera"    │
└─────────────────────────────┬──────────────────────────────┘
                              │
                              ▼
                 Assigned to: Hostname & Name
```

1. **`sysName` (1.3.6.1.2.1.1.5.0)**: Standard MIB-II host identifier.
2. **Multi-Vendor Enterprise Host Name Matrix**: Extracts the SMI Private Enterprise Number (PEN) from `sysObjectID` and queries the vendor's dedicated administrative hostname OID (Kyocera, HP, Cisco, Fortinet, MikroTik, Canon, Xerox, Ricoh, Lexmark, Brother, APC UPS).
3. **Reverse DNS (`Dns.GetHostEntryAsync`)**: Queries the local DNS server with a strict 500ms timeout (enforced via `Task.WhenAny` / `CancellationTokenSource`). Strips domain suffixes (e.g., `SEKRETERLIK-KYOCERA.mtm.local` $\rightarrow$ `SEKRETERLIK-KYOCERA`).
4. **Smart Model Demotion**: Printer MIB `prtGeneralPrinterName` strings matching factory model patterns are demoted to `ModelNumber` so they do not mask administrative hostnames.
5. **Deterministic Asset Naming Guarantee ("No Bare Brands")**: If a device has no hostname configured anywhere in DNS or SNMP, the scanner constructs an unambiguous descriptor: `"{Manufacturer} {Model ?? DeviceType} ({IP})"`. Assets are never registered as just `"Kyocera"` or `"Cisco"`.
6. **Location & Asset Tag Ingestion**: Physical location (`sysLocation` `1.3.6.1.2.1.1.6.0`, e.g. `4.KAT`) and Kyocera Asset Number (`1.3.6.1.4.1.1347.43.5.1.1.29.1`, e.g. `MTM-P-40003`) are extracted and populated into `assetTag` and `customData`.

---

## 7. Configuration (`appsettings.json`)

```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft.Hosting.Lifetime": "Information",
      "System.Net.Http.HttpClient": "Warning"
    }
  },
  "ScannerConfig": {
    "ServerUrl": "http://localhost:3000/api/agent/sync",
    "ApiKey": "mtm-secret-agent-key-2026",
    "ScanIntervalHours": 12,
    "TargetIpRanges": [
      "172.16.10.1-172.16.10.254",
      "172.16.20.1-172.16.20.50"
    ],
    "CommunityStrings": [
      "public",
      "mtm-snmp-read"
    ]
  }
}
```

### Supported IP Range Formats:
- **Full Range**: `"172.16.10.1-172.16.10.254"`
- **Octet Shorthand**: `"172.16.10.1-254"`
- **CIDR Subnets**: `"192.168.1.0/24"` (expands to `.1` through `.254`)
- **Single Host IP**: `"172.16.10.45"`

---

## 8. Installation & Deployment Guide

### A. Run in Standalone Console Mode (Development / Testing)
```powershell
cd "c:\Users\a.pekdemir\Desktop\Asset Tracking\AssetScanner\MTMNetworkScanner"
dotnet run
```

### B. Run Test Suite
```powershell
cd "c:\Users\a.pekdemir\Desktop\Asset Tracking\AssetScanner"
dotnet test
```

### C. Publish as Single-File Windows Service Binary
```powershell
dotnet publish "MTMNetworkScanner\MTMNetworkScanner.csproj" -c Release -r win-x64 --self-contained true -p:PublishSingleFile=true -o "C:\MTMNetworkScanner"
```

### D. Register and Start as a Windows Service
Run PowerShell as Administrator:
```powershell
# Create Windows Service
New-Service -Name "MTMNetworkScanner" `
            -BinaryPathName "C:\MTMNetworkScanner\MTMNetworkScanner.exe" `
            -DisplayName "MTM ITAM Network Scanner Service" `
            -Description "Discovers SNMP infrastructure assets (printers, switches, cameras) and syncs to Next.js ITAM Engine" `
            -StartupType Automatic

# Start the Service
Start-Service -Name "MTMNetworkScanner"

# Check Status
Get-Service -Name "MTMNetworkScanner"
```

### E. Service Uninstallation
```powershell
Stop-Service -Name "MTMNetworkScanner" -Force
sc.exe delete "MTMNetworkScanner"
```

---

## 9. Verification & Safety Guarantees

1. **Noise Filtering (Rule: No SNMP = No Asset)**:
   Any IP address that does not acknowledge SNMP GET within 2000 ms (after 1 retry) is silently discarded. No empty or ghost assets are ever created.
2. **Crash Resilience**:
   All sweeps and sync operations in `Worker.cs` are wrapped in top-level try/catch blocks. Network outages, socket timeouts, or server down-time will never crash the host service.
3. **High-Concurrency Parallelism**:
   Sweeping utilizes `Parallel.ForEachAsync` with a controlled `MaxDegreeOfParallelism` (default: 30 threads). A full `/24` subnet (254 addresses) sweeps in under 20 seconds.
4. **Data Integrity Guarantee**:
   The mandatory `x-source-tier: "2"` header guarantees that network infrastructure sweeps never overwrite high-fidelity hardware, OS, or software inventories gathered by Tier 1 endpoint agents.
