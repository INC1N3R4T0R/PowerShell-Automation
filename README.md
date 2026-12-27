# PowerShell-Automation

PowerShell scripts for IT professionals to deploy through an RMM platform for Windows device monitoring, inventory, and remediation. The scripts are written with **Datto RMM (CentraStage)** conventions in mind, but most of the logic works in any RMM that can run PowerShell as SYSTEM.

## Contents

| Script | Type | Purpose | Writes UDF | Alerts (exit 1) when |
|---|---|---|---|---|
| [Active NICs](#active-nics) | Check | Lists network adapters that are up | - | Never |
| [Current AV](#current-av) | Check | Detects installed AV/EDR products | `Custom24` | Never |
| [Check DHCP on All NICs](#check-dhcp-on-all-nics) | Monitor | Flags static IP configuration | `Custom19` | A static IP is found |
| [.OST Size](#ost-size) | Monitor | Flags oversized Outlook data files | - | A file is over 50 GB |
| [Block Specific Apps](#block-specific-apps) | Remediation | Removes AnyDesk | - | AnyDesk was found and removed |
| [Full System Report](#full-system-report) | Script | Belarc-style printable inventory | - | - |
| [Re-map Network Drives](#re-map-network-drives) | Script | Refreshes mapped drives without reboot or logoff | - | - |
| [Locate Specific Local Files](#locate-specific-local-files) | Script | Searches for file patterns across the system | - | - |
| [Windows 11 Chris Titus Debloat](#windows-11-chris-titus-debloat) | Script | Combined debloat and optimization tasks | - | - |
| [Wireguard Install](#wireguard-install) | Script | Installs Wireguard VPN client | - | - |
| [Wireguard Config Import](#wireguard-config-import) | Script | Automates Wireguard VPN config import | - | - |

## How these work with an RMM

- **Result markers:** Output between `<-Start Result->` and `<-End Result->` is what Datto RMM captures as the monitor result.
- **Exit codes:** Monitors exit `0` when healthy and `1` when an alert should be raised. Configure the alert trigger on the exit code or the captured result.
- **UDFs:** Several scripts write to `HKLM:\SOFTWARE\CentraStage` as `Custom19` and `Custom24`. These map to Datto RMM user-defined fields. Change the value names to match your own UDF layout.
- **Run context:** Run as SYSTEM with the 64-bit PowerShell host. Several scripts need admin rights (registry writes, BitLocker, TPM, all user profiles).

## Scripts

### Active NICs
Returns all network adapters currently in the `Up` state.

```powershell
Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
```

**Example output:**

```
Name                           Status  MacAddress           LinkSpeed
----                           ------  ----------           -----------
Ethernet0  Up       00:1A:2B:3C:4D:5E   1 Gbps
Ethernet1  Up       00:1A:2B:3C:4D:5F   2.5 Gbps
Wi-Fi      Up       00:1A:2B:3C:4D:60   5 Gbps
```

Each adapter shows the name, link status, MAC address, and negotiated link speed. Only adapters with `Status` equal to `Up` are returned.

### Current AV

**Goal:** Detect multiple AV/EDR products running simultaneously on a PC (e.g., AV left on by previous IT, expired subscriptions, or pre-installed AVs like Windows Defender variants).

Checks services and processes for Trend Micro, Avast, Datto EDR, Bitdefender, Sophos, Malwarebytes, McAfee, and Symantec. It also checks for Datto EDR install folders (`C:\ProgramData\CentraStage\AEMAgent\RMM.AdvancedThreatDetection` and `C:\Program Files\infocyte\agent`). Detected products are written as a comma-separated list to `Custom24`, or `No AV found` if nothing matches.

**Example output:**

```
Trend, Avast, Datto EDR
```

**How to add another AV vendor:**

1. Add a detection flag at the top (e.g., `$foundNorton = $false`)
2. Add a `Check-AV` call with the vendor name and match pattern:
   ```powershell
   Check-AV -VendorName "Norton" -MatchPattern "Norton|Symantec Endpoint Protection" -FoundFlag ([ref]$foundNorton)
   ```
3. Add the flag to the final output list:
   ```powershell
   if ($foundNorton) { $avList += "Norton" }
   ```
4. Update the match pattern to cover the vendor's services and processes (check their official documentation for service names).

**Full script:**

```powershell
#==============================================================================
# Current AV Detection Script
# Purpose: Detect multiple AV/EDR products running simultaneously on a PC
# Writes results to Custom24 UDF and outputs comma-separated list
#==============================================================================

# ==============================================================================
# INITIALIZATION: Detection Flags
# ==============================================================================
$foundAvast = $false
$foundTrend = $false
$foundDatto = $false
$foundBitdefender = $false
$foundSophos = $false
$foundMalwarebytes = $false
$foundMcAfee = $false
$foundSymantec = $false

# ==============================================================================
# FUNCTION: Check-AV
# Purpose: Check for services and processes for a given AV vendor
# ==============================================================================
function Check-AV {
    param (
        [string]$VendorName,
        [string]$MatchPattern,
        [ref]$FoundFlag
    )

    Write-Host "`nChecking for $VendorName..."

    # Check services
    $services = Get-Service | Where-Object { $_.DisplayName -match $MatchPattern -or $_.Name -match $MatchPattern }
    if ($services) {
        Write-Host "$VendorName services detected:"
        $services | Format-Table -AutoSize Name, DisplayName, Status
        $FoundFlag.Value = $true
    } else {
        Write-Host "No $VendorName services found."
    }

    # Check processes
    $processes = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $MatchPattern }
    if ($processes) {
        Write-Host "$VendorName processes found:"
        $processes | Format-Table -AutoSize Name, Id
        $FoundFlag.Value = $true
    } else {
        Write-Host "No $VendorName processes found."
    }
}

# ==============================================================================
# MAIN: Run Checks for Each AV Vendor
# ==============================================================================
Check-AV -VendorName "Trend Micro" -MatchPattern "Trend" -FoundFlag ([ref]$foundTrend)
Check-AV -VendorName "Avast" -MatchPattern "Avast" -FoundFlag ([ref]$foundAvast)
Check-AV -VendorName "Datto EDR" -MatchPattern "SentinelOne|DattoEDR|Datto EDR Agent|HUNTAgent|agent" -FoundFlag ([ref]$foundDatto)
Check-AV -VendorName "Bitdefender" -MatchPattern "Bitdefender|Bitdefender Endpoint Protected Service|Bitdefender Endpoint Integration Service|Bitdefender Endpoint Security Service" -FoundFlag ([ref]$foundBitdefender)
Check-AV -VendorName "Sophos" -MatchPattern "Sophos" -FoundFlag ([ref]$foundSophos)
Check-AV -VendorName "Malwarebytes" -MatchPattern "Malwarebytes|MBAM" -FoundFlag ([ref]$foundMalwarebytes)
Check-AV -VendorName "McAfee" -MatchPattern "McAfee|McShield" -FoundFlag ([ref]$foundMcAfee)
Check-AV -VendorName "Symantec Endpoint Protection" -MatchPattern "Symantec|SepMasterService|Symantec Endpoint Protection|Symantec Endpoint Protection Hardening|Symantec Network Access Control" -FoundFlag ([ref]$foundSymantec)

# ==============================================================================
# ADDITIONAL: Check for Datto EDR Install Folders
# ==============================================================================
# Check for Datto EDR folder in first location (additional detection)
$dattoFolder = "C:\ProgramData\CentraStage\AEMAgent\RMM.AdvancedThreatDetection"
if (Test-Path $dattoFolder) {
    Write-Host "Datto EDR folder found at: $dattoFolder"
    $foundDatto = $true
} else {
    Write-Host "Datto EDR folder not found at: $dattoFolder"
}

# Check for Datto EDR folder in second location
$dattoFolder = "C:\Program Files\infocyte\agent"
if (Test-Path $dattoFolder) {
    Write-Host "Datto EDR folder found at: $dattoFolder"
    $foundDatto = $true
} else {
    Write-Host "Datto EDR folder not found at: $dattoFolder"
}

# ==============================================================================
# FINAL: Build Output List and Write to UDF
# ==============================================================================
$avList = @()
if ($foundAvast) { $avList += "Avast" }
if ($foundTrend) { $avList += "Trend" }
if ($foundDatto) { $avList += "Datto EDR" }
if ($foundBitdefender) { $avList += "Bitdefender" }
if ($foundSophos) { $avList += "Sophos" }
if ($foundMalwarebytes) { $avList += "Malwarebytes" }
if ($foundMcAfee) { $avList += "McAfee" }
if ($foundSymantec) { $avList += "Symantec Endpoint Protection" }

if ($avList.Count -gt 0) {
    $result = ($avList -join ", ")
    Write-Host $result
    Write-Host '<-Start Result->'
    New-ItemProperty -Path "HKLM:\SOFTWARE\CentraStage" -Name "Custom24" -PropertyType "String" -Value $result -Force
    Write-Host '<-End Result->'
} else {
    Write-Host "No AV found"
    Write-Host '<-Start Result->'
    New-ItemProperty -Path "HKLM:\SOFTWARE\CentraStage" -Name "Custom24" -PropertyType "String" -Value "No AV found" -Force
    Write-Host '<-End Result->'
}
```

### Check DHCP on All NICs

**Goal:** Monitor all devices on the network to identify those with static IP configurations (common legacy issues from previous IT, expired subscriptions, or pre-installed configurations). Flags the first static IP found and exits `1` to alert admins.

**Example output:**

```
NIC: Realtek PCIe GBE Family Controller, IP:192.168.1.100, DNS: 8.8.8.8, 8.8.4.4
```

Or if all adapters use DHCP:

```
DHCP
```

**Full script:**

```powershell
#==============================================================================
# Check DHCP on All NICs
# Purpose: Monitor for static IP configurations on network adapters
# Writes results to Custom19 UDF and exits 1 if static IP is found
# Skips VPN|Tailscale|SonicWALL adapters
#==============================================================================

# ==============================================================================
# STEP 1: Get all active NICs (excluding VPN/Tailscale/SonicWALL)
# ==============================================================================
$adapters = Get-CimInstance Win32_NetworkAdapterConfiguration | Where-Object {
    $_.IPEnabled -eq $true -and
    $_.Description -notmatch "VPN|Tailscale|SonicWALL"
}

# ==============================================================================
# STEP 2: Check for Static IP Configuration
# ==============================================================================
$staticIPFound = $false
$custom19Value = ""

foreach ($adapter in $adapters) {
    if ($adapter.DHCPEnabled -ne $true) {
        # Static IP detected - capture details
        $ipAddress = $adapter.IPAddress -join ', '
        $dnsServers = $adapter.DNSServerSearchOrder -join ', '
        $custom19Value = "NIC: $($adapter.Description), IP:$ipAddress, DNS: $dnsServers"
        $staticIPFound = $true
        break  # We only log the first static adapter found
    }
}

# ==============================================================================
# STEP 3: Write Result to Custom19 UDF
# ==============================================================================
if (-not $staticIPFound) {
    $custom19Value = "DHCP"
}

Write-Host '<-Start Result->'
New-ItemProperty -Path "HKLM:\SOFTWARE\CentraStage" -Name "Custom19" -PropertyType "String" -Value $custom19Value -Force
Write-Host "Wrote to Custom19: $custom19Value"
Write-Host '<-End Result->'

# Final exit based on whether static IP was found
if ($staticIPFound) {
    exit 1
} else {
    exit 0
}
```

### .OST Size

**Goal:** Monitor Outlook OST file sizes on user local PCs to identify oversized data files that may indicate sync issues or need for archival. Default threshold is 50 GB, configurable for Exchange Online Plan 2 licenses (100 GB threshold). This only works for Outlook Classic (obsolete for New Outlook).

**Example output:**

```
STATUS=User1 has OST file outlook.ost (52.5 GB) - Threshold: 50 GB - Domain: customerdomain.local
```

**Full script:**

```powershell
#==============================================================================
# OST Size Monitor Script
# Purpose: Flag oversized Outlook OST files (>50GB default, >100GB for TEST domain)
# Writes RMM output and exits 1 when large OST is found
# Only works for Outlook Classic (not New Outlook)
#==============================================================================

# Get the list of user folders in C:\Users
$users = Get-ChildItem -Path 'C:\Users' | Where-Object {
    $_.PSIsContainer -and !(($_.Name -eq "Public") -or ($_.Name -eq "Default") -or ($_.Name -eq "Default User"))
}

# Thresholds
$SizeThresholdGB     = 45   # Default threshold
$TestDomainThreshold = 95   # Threshold for domain 'TEST'
$TestDomainName      = 'customerdomain.local'

# Get the PC's domain name
try {
    $ComputerDomain = (Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop).Domain
}
catch {
    $ComputerDomain = ""
}

# Tracking variables
$FoundLargeOST = $false
$AffectedUser = ""
$AffectedFile = ""
$AffectedFileSizeGB = 0
$ThresholdUsed = $SizeThresholdGB

foreach ($user in $users) {

    # Define the path to the Outlook folder for the user
    $outlookFolderPath = Join-Path -Path $user.FullName -ChildPath 'AppData\Local\Microsoft\Outlook'

    if (Test-Path -Path $outlookFolderPath) {
        try {
            # Get OST/PST files
            $ostFiles = Get-ChildItem -Path $outlookFolderPath -Recurse -File -Include "*.ost","*.pst" -ErrorAction Stop

            foreach ($file in $ostFiles) {
                $fileSizeGB = [math]::Round($file.Length / 1GB, 2)

                # First check: file is over the 45 GB baseline
                if ($fileSizeGB -gt $SizeThresholdGB) {

                    # Second check: if domain is TEST, compare against 95 GB instead
                    if ($ComputerDomain -eq $TestDomainName) {
                        $ThresholdUsed = $TestDomainThreshold
                        $FoundLargeOST = ($fileSizeGB -gt $TestDomainThreshold)
                    }
                    else {
                        $ThresholdUsed = $SizeThresholdGB
                        $FoundLargeOST = $true
                    }

                    if ($FoundLargeOST) {
                        $AffectedUser = $user.Name
                        $AffectedFile = $file.Name
                        $AffectedFileSizeGB = $fileSizeGB
                        break
                    }
                }
            }
        }
        catch {
            continue
        }
    }

    if ($FoundLargeOST) { break }
}

# RMM Output
if ($FoundLargeOST) {
    write-host '<-Start Result->'
    write-host "STATUS=$AffectedUser has OST file $AffectedFile ($AffectedFileSizeGB GB) - Threshold: $ThresholdUsed GB - Domain: $ComputerDomain"
    write-host '<-End Result->'
    exit 1
}
else {
    write-host '<-Start Result->'
    if ($ComputerDomain -eq $TestDomainName) {
        write-host "STATUS=NO OST FILE OVER $TestDomainThreshold GB FOUND (Domain: $ComputerDomain)"
    }
    else {
        write-host "STATUS=NO OST FILE OVER $SizeThresholdGB GB FOUND"
    }
    write-host '<-End Result->'
    exit 0
}
```

### Block Specific Apps

**Goal:** Remove specific applications that should not be installed on managed devices. This is a remediation script that forcefully removes the application from the system.

**Note:** This is obviously unrealistic since there are AV systems that keep running in the background. I mentioned them here anyway cause I thought about it on my own :-|

**Example output (AnyDesk removal):**

```
STATUS=ProcessKilled=1; ServiceStopped=1; InstalledRemoved=1
```

**Full script (AnyDesk removal):**

```powershell
#==============================================================================
# Block Specific Apps - AnyDesk Removal Script
# Purpose: Forcefully remove AnyDesk from the system
# WARNING: This is destructive and forced. Test on a single device first.
# The pattern can be reused for other applications by changing the match strings and folder paths.
#==============================================================================

$processKilled = 0
$serviceStopped = 0
$installedRemoved = 0

# Kill AnyDesk processes
$procs = Get-Process -ErrorAction SilentlyContinue | Where-Object { $_.ProcessName -match "anydesk" }
if ($procs) { $processKilled = 1 }
foreach ($p in $procs) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }

# Stop & delete AnyDesk services
$services = Get-Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -match "anydesk" -or $_.DisplayName -match "anydesk" }
if ($services) { $serviceStopped = 1 }
foreach ($svc in $services) {
    Stop-Service -Name $svc.Name -Force -ErrorAction SilentlyContinue
    sc.exe delete $svc.Name | Out-Null
}

# Delete AnyDesk folders & uninstall entries
$folders = @(
    "$env:ProgramFiles\AnyDesk",
    "$env:ProgramFiles (x86)\AnyDesk",
    "$env:AppData\AnyDesk",
    "$env:LocalAppData\AnyDesk",
    "$env:ProgramData\AnyDesk"
)
$foundFolder = $false
foreach ($folder in $folders) {
    if (Test-Path $folder) {
        Remove-Item $folder -Recurse -Force -ErrorAction SilentlyContinue
        $foundFolder = $true
    }
}

$uninstallPaths = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall",
    "HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
)
$foundUninstall = $false
foreach ($path in $uninstallPaths) {
    Get-ChildItem $path -ErrorAction SilentlyContinue | ForEach-Object {
        $name = (Get-ItemProperty $_.PSPath -ErrorAction SilentlyContinue).DisplayName
        if ($name -match "AnyDesk") {
            Remove-Item $_.PSPath -Recurse -Force -ErrorAction SilentlyContinue
            $foundUninstall = $true
        }
    }
}

if ($foundFolder -or $foundUninstall) { $installedRemoved = 1 }

# Output results
if ($processKilled -eq 0 -and $serviceStopped -eq 0 -and $installedRemoved -eq 0) {
    Write-Host "No instances found"
    exit 0
} else {
    Write-Host '<-Start Result->'
    Write-Host "STATUS=ProcessKilled=$processKilled; ServiceStopped=$serviceStopped; InstalledRemoved=$installedRemoved"
    Write-Host '<-End Result->'
    exit 1
}
```

### Full System Report

**Goal:** Generate a comprehensive Belarc-style system inventory report for documentation and auditing purposes.

**Note:** The 'FORVAN' part has been removed and made ambiguous.

**Example output:**

```
System Summary
--------------
Device Manufacturer:  Dell Inc.
Device Model:         Precision 5570
Device Language:      English (United States)
Serial Number:        1234567890
Operating System:     Microsoft Windows 11 Pro 22H2 (10.0.22621)
Architecture:         64-Bit Operating System
Boot Device:          DeviceHardDisk0:1
Local Device Time:    12/26/2026 10:30:00 AM
Install Date:         
Boot Type:            UEFI
BitLocker Status:     Fully Encrypted
Processor:            Intel(R) Core(TM) i7-13700H CPU @ 2.70GHz
Installed RAM:        32.00 GB
Motherboard Manufacturer:  Quanta
Motherboard Product Name:  0DCH2
Motherboard Serial Number: ABC123
Motherboard Version:      1.0
```

**Full script:**

```powershell
#==============================================================================
# Full System Report Script
# Purpose: Generate a comprehensive Belarc-style system inventory report
# Report saved to: C:\Deployment\SystemReport_YYYYMMDD_HHMMSS.txt
#==============================================================================

# ======================================
# Deployment-Style Printable System Report
# ======================================
$ReportPath = "C:\Deployment"
$ReportFile = Join-Path $ReportPath "SystemReport_$(Get-Date -Format 'yyyyMMdd_HHmmss').txt"

# Ensure folder exists
if (-not (Test-Path $ReportPath)) {
    New-Item -ItemType Directory -Path $ReportPath | Out-Null
}

Start-Transcript -Path $ReportFile -Force

$cs   = Get-CimInstance Win32_ComputerSystem
$os   = Get-CimInstance Win32_OperatingSystem
$bios = Get-CimInstance Win32_BIOS
$cpu  = Get-CimInstance Win32_Processor
$motherboard = Get-CimInstance -ClassName Win32_BaseBoard
$bitLocker = (Get-BitLockerVolume -MountPoint C:).VolumeStatus

function Line {
    param($Char='-', $Len=80)
    $Char * $Len
}

function Section {
    param($Title)
    Line
    "{0,-80}" -f $Title.ToUpper()
    Line
}

# Function for fetching NIC STATUS
function Get-NetStatus {
    param($status)
    switch ($status) {
        2 { "Connected" }      # Connected
        0 { "Not Connected" }  # Disconnected
        default { "Unknown" }  # Any other status
    }
}

Write-Output ""
Write-Output (Line '=')

Write-Output (Section "System Security Profile")
"Generated:    : $(Get-Date)"
"Hostname:     : $env:COMPUTERNAME"
"Domain        : $((Get-CimInstance Win32_ComputerSystem).Domain)"
"Current User  : $((Get-CimInstance Win32_ComputerSystem).UserName)"
"Last Reboot   : $($os.LastBootUpTime)"
"Uptime        : $((Get-Date) - $os.LastBootUpTime | ForEach-Object { '{0}d {1}h {2}m' -f $_.Days, $_.Hours, $_.Minutes })"

Write-Output (Line '=')
Write-Output ""

# ---------------------------
# SYSTEM SUMMARY
# ---------------------------
Write-Output (Section "System Summary")

"{0,-25}: {1}" -f "Device Manufacturer", $cs.Manufacturer
"{0,-25}: {1}" -f "Device Model", $cs.Model
"{0,-25}: {1}" -f "Device Language", (Get-Culture).DisplayName
"{0,-25}: {1}" -f "Serial Number", $bios.SerialNumber
"{0,-25}: {1}" -f "Operating System", $(
    (Get-CimInstance Win32_OperatingSystem).Caption + ' ' +
    (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion').DisplayVersion + 
    ' (' + (Get-CimInstance Win32_OperatingSystem).Version + ')'
)
"{0,-25}: {1}" -f "Architecture", $os.OSArchitecture
"{0,-25}: {1}" -f "Boot Device", $os.BootDevice
"{0,-25}: {1}" -f "Local Device Time", $os.LocalDateTime
"{0,-25}: {1}" -f "Install Date", (Get-CimInstance Win32_OperatingSystem).InstallDate
"{0,-25}: {1}" -f "Boot Type", $bootType
"{0,-25}: {1}" -f "BitLocker Status", $bitLocker

"{0,-25}: {1}" -f "Processor", $cpu.Name
"{0,-25}: {1} GB" -f "Installed RAM", [math]::Round($cs.TotalPhysicalMemory / 1GB, 2)

"{0,-25}: {1}" -f "Motherboard Manufacturer", $motherboard.manufacturer
"{0,-25}: {1}" -f "Motherboard Product Name", $motherboard.product
"{0,-25}: {1}" -f "Motherboard Serial Number", $motherboard.serialNumber
"{0,-25}: {1}" -f "Motherboard Version", $motherboard.version

Write-Output ""

# ---------------------------
# LOCAL USERS
# ---------------------------
Write-Output (Section "Local Users")

"{0,-20} {1,-10}" -f "Username", "Enabled"
Line

Get-LocalUser | ForEach-Object {
    "{0,-20} {1,-10}" -f $_.Name, $_.Enabled
}

Write-Output ""

# ---------------------------
# LOCAL ADMINISTRATORS
# ---------------------------
Write-Output (Section "Local Administrators")

Get-LocalGroupMember Administrators | ForEach-Object {
    " - $($_.Name)"
}

Write-Output ""

# ---------------------------
# WINDOWS 11 COMPATIBILITY STATS
# ---------------------------
Write-Output (Section "Windows 11 Upgradability Stats")

$secureBootEnabled = Confirm-SecureBootUEFI
$secureBootSupport = (Get-CimInstance Win32_ComputerSystem).FirmwareType -eq 2
$secureBootPolicy = Get-SecureBootPolicy
$tpmInfo = Get-Tpm
$bootType = (Get-Disk | Where-Object IsBoot -eq $true).PartitionStyle

"{0,-25}: {1}" -f "Secure Boot Status", $secureBootEnabled
"{0,-25}: {1}" -f "Secure Boot Support", $secureBootEnabled
"{0,-25}: {1}" -f "Secure Boot Policy", $secureBootEnabled

"{0,-25}: {1}" -f "TPM Present", $tpmInfo.TpmPresent
"{0,-25}: {1}" -f "TPM Enabled", $tpmInfo.TpmPresent
"{0,-25}: {1}" -f "TPM Activated", $tpmInfo.TpmActivated
"{0,-25}: {1}" -f "TPM Manufacturer", $tpmInfo.ManufacturerId
"{0,-25}: {1}" -f "TPM Version", $tpmInfo.ManufacturerVersionFull20
"{0,-25}: {1}" -f "Boot partition (MBR/GPT)", $bootType

Write-Output ""
# ---------------------------
# RAM INFORMATION
# ---------------------------
Write-Output (Section "MEMORY/RAM INFORMATION")

$ramArray   = Get-CimInstance Win32_PhysicalMemoryArray
$ramModules = Get-CimInstance Win32_PhysicalMemory

$totalSlots = $ramArray.MemoryDevices
$usedSlots  = $ramModules.Count

"{0,-25}: {1}" -f "RAM Slots (Total)", $totalSlots
"{0,-25}: {1}" -f "RAM Slots (Used)",  $usedSlots
"{0,-25}: {1}" -f "RAM Slots (Free)",  ($totalSlots - $usedSlots)

# Helper function to normalize manufacturer
function Get-RamManufacturer {
    param ($ram)

    if ($ram.Manufacturer -and $ram.Manufacturer -notmatch '^(0|Unknown|Undefined)$') {
        return $ram.Manufacturer.Trim()
    }

    if ($ram.PartNumber) {
        return ($ram.PartNumber -split '[- ]')[0].Trim()
    }

    return "Unknown"
}

# Output all slots
for ($i = 0; $i -lt $totalSlots; $i++) {

    $ram = $ramModules[$i]

    if ($ram) {
        $manufacturer = Get-RamManufacturer $ram

        "{0,-25}: Slot {1}" -f "RAM Slot", ($i + 1)
        "{0,-25}: {1}" -f "  Status", "Populated"
        "{0,-25}: {1}" -f "  Location", $ram.DeviceLocator
        "{0,-25}: {1:N0} GB" -f "  Capacity", ($ram.Capacity / 1GB)
        "{0,-25}: {1} MHz" -f "  Speed", $ram.Speed
        "{0,-25}: {1}" -f "  Manufacturer", $manufacturer
        "{0,-25}: {1}" -f "  Part Number", $ram.PartNumber
        "{0,-25}: {1}" -f "  Serial Number", $ram.SerialNumber
    }
    else {
        "{0,-25}: Slot {1}" -f "RAM Slot", ($i + 1)
        "{0,-25}: {1}" -f "  Status", "Empty"
    }
}

Write-Output ""

# ---------------------------
# DISK DRIVES
# ---------------------------
Write-Output (Section "Disk Drives")

$physicalDisks = Get-Disk
$diskDrives    = Get-CimInstance Win32_DiskDrive

foreach ($disk in $physicalDisks) {

    # Match Get-Disk to Win32_DiskDrive (for serial/firmware)
    $wmiDisk = $diskDrives | Where-Object {
        $_.Index -eq $disk.Number
    }

    $serial = if ($wmiDisk -and $wmiDisk.SerialNumber) {
        $wmiDisk.SerialNumber.Trim()
    } else {
        "Not Available"
    }

    $firmware = if ($wmiDisk -and $wmiDisk.FirmwareRevision) {
        $wmiDisk.FirmwareRevision.Trim()
    } else {
        "Not Available"
    }

    "{0,-25}: Disk {1}" -f "Physical Disk", $disk.Number
    "{0,-25}: {1}" -f "  Model", $disk.FriendlyName
    "{0,-25}: {1}" -f "  Manufacturer", $disk.Manufacturer
    "{0,-25}: {1}" -f "  Serial Number", $serial
    "{0,-25}: {1}" -f "  Firmware Version", $firmware
    "{0,-25}: {1:N2} GB" -f "  Size", ($disk.Size / 1GB)
    "{0,-25}: {1}" -f "  Bus Type", $disk.BusType
    "{0,-25}: {1}" -f "  Media Type", $disk.MediaType
    "{0,-25}: {1}" -f "  Partition Style", $disk.PartitionStyle
    "{0,-25}: {1}" -f "  Boot Disk", ($disk.IsBoot -or $disk.IsSystem)
    "{0,-25}: {1}" -f "  Health Status", $disk.HealthStatus
    "{0,-25}: {1}" -f "  Operational Status", ($disk.OperationalStatus -join ", ")
    "{0,-25}: {1}" -f "  Location", $wmiDisk.PNPDeviceID

    Write-Output ""
}

# ---- Logical volumes ----
"{0,-10} {1,10} {2,10} {3,8}" -f "Drive", "Size(GB)", "Free(GB)", "FS"
Line

Get-CimInstance Win32_LogicalDisk -Filter "DriveType=3" | ForEach-Object {
    "{0,-10} {1,10:N2} {2,10:N2} {3,8}" -f $_.DeviceID,
        ($_.Size / 1GB),
        ($_.FreeSpace / 1GB),
        $_.FileSystem
}

Write-Output ""

# ---------------------------
# NETWORK CONFIGURATION
# ---------------------------
Write-Output (Section "Network Configuration")

# Get all adapters
$adapters = Get-CimInstance Win32_NetworkAdapter |
            Where-Object { $_.PhysicalAdapter -eq $true }

$configs = Get-CimInstance Win32_NetworkAdapterConfiguration

foreach ($adapter in $adapters) {

    $config = $configs | Where-Object { $_.Index -eq $adapter.Index }

    Write-Output "Adapter Name : $($adapter.Name)"
    Write-Output "Description  : $($adapter.Description)"
    Write-Output "Manufacturer : $($adapter.Manufacturer)"
    Write-Output "Type         : $($adapter.AdapterType)"
    Write-Output "Status       : $(Get-NetStatus $adapter.NetConnectionStatus)"
    Write-Output "Enabled      : $($adapter.NetEnabled)"
    Write-Output "MAC Address  : $($adapter.MACAddress)"
    Write-Output "Speed        : $([Math]::Round($adapter.Speed / 1MB, 2)) Mbps"

    if ($config) {
        Write-Output "DHCP Enabled : $($config.DHCPEnabled)"
        Write-Output "IP Address   : $($config.IPAddress -join ', ')"
        Write-Output "Subnet Mask  : $($config.IPSubnet -join ', ')"
        Write-Output "Gateway      : $($config.DefaultIPGateway -join ', ')"
        Write-Output "DNS Servers  : $($config.DNSServerSearchOrder -join ', ')"
    }
    else {
        Write-Output "IP Info      : Not configured"
    }

    Line
}

Write-Output ""

# ---------------------------
# SAVED WIFI PROFILES
# ---------------------------
Write-Output (Section "Saved Wi-Fi Networks")

# Helper to print info neatly
function Print-WifiProfile {
    param (
        [string]$Property,
        [string]$Value
    )
    "{0,-30}: {1}" -f $Property, $Value
}

# Get list of saved Wi-Fi profiles
$profilesRaw = netsh wlan show profiles
$profiles = @()
foreach ($line in $profilesRaw) {
    if ($line -match "All User Profile\s*:\s*(.+)$") {
        $profiles += $matches[1].Trim()
    }
}

if ($profiles.Count -eq 0) {
    Print-WifiProfile -Property "Saved Wi-Fi" -Value "No profiles found"
} else {
    foreach ($profile in $profiles) {

        Print-WifiProfile -Property "SSID" -Value $profile

        # Optional: get more details including key if needed
        $profileDetails = netsh wlan show profile name="$profile" key=clear | ForEach-Object { $_.Trim() }
        $auth = ($profileDetails | Where-Object { $_ -match "Authentication" } | ForEach-Object { ($_ -split ":\s+")[1] }) -join ", "
        $cipher = ($profileDetails | Where-Object { $_ -match "Cipher" } | ForEach-Object { ($_ -split ":\s+")[1] }) -join ", "
        $key = ($profileDetails | Where-Object { $_ -match "Key Content" } | ForEach-Object { ($_ -split ":\s+")[1] }) -join ", "

        Print-WifiProfile -Property "  Authentication" -Value ($auth -or "Unknown")
        Print-WifiProfile -Property "  Encryption" -Value ($cipher -or "Unknown")
        if ($key) {
            Print-WifiProfile -Property "  Saved Key" -Value $key
        }

        Write-Output ""
    }
}

Write-Output ""

# ---------------------------
# LICENSED SOFTWARE
# ---------------------------


# ---------------------------
# INSTALLED SOFTWARE
# ---------------------------
Write-Output (Section "Installed Software")

"{0,-45} {1,-15} {2,-15}" -f "Name", "Version", "Publisher"
Line

$apps = Get-ItemProperty `
    HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\* ,
    HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\* `
    -ErrorAction SilentlyContinue |
    Where-Object DisplayName |
    Sort-Object DisplayName

foreach ($app in $apps) {
    "{0,-45} {1,-15} {2,-15}" -f `
        ($app.DisplayName.Substring(0,[Math]::Min(45,$app.DisplayName.Length))),
        $app.DisplayVersion,
        ($app.Publisher.Substring(0,[Math]::Min(15,$app.Publisher.Length)))
}

Write-Output ""

# ---------------------------
# INSTALLED PRINTERS
# ---------------------------
Write-Output (Section "Installed Printers")

$printers = Get-Printer

foreach ($printer in $printers) {

    $status = switch ($printer.PrinterStatus) {
        0 {"Other"}
        1 {"Unknown"}
        2 {"Idle"}
        3 {"Printing"}
        4 {"Warmup"}
        5 {"Stopped"}
        Default { $printer.PrinterStatus }
    }

    "{0,-25}: {1}" -f "Printer Name", $printer.Name
    "{0,-25}: {1}" -f "Port", $printer.PortName
    "{0,-25}: {1}" -f "Driver", $printer.DriverName
    "{0,-25}: {1}" -f "Default Printer", ($printer.Default -replace 'True','Yes' -replace 'False','No')
    "{0,-25}: {1}" -f "Status", $status

    Line
}

Write-Output ""

# ---------------------------
# SECURITY STATUS
# ---------------------------
Write-Output (Section "Security Status")
Write-Output ""
Write-Output "ANTIVIRUS STATUS"
Line

try {
    $defender = Get-MpComputerStatus

    "{0,-25}: {1}" -f "Product Name", "Windows Defender"
    "{0,-25}: {1}" -f "Antivirus Enabled", $defender.AntivirusEnabled
    "{0,-25}: {1}" -f "Antispyware Enabled", $defender.AntispywareEnabled
    "{0,-25}: {1}" -f "Real-Time Protection", $defender.RealTimeProtectionEnabled
    "{0,-25}: {1}" -f "Definitions Version", $defender.AntivirusSignatureVersion
    $fullScanDays = if ($defender.FullScanAge -eq 4294967295) { "Never" } else { $defender.FullScanAge }
    "{0,-25}: {1}" -f "Last Full Scan (Days ago)", $fullScanDays
} catch {
    "{0,-25}: {1}" -f "Windows Defender", "Not detected or unavailable"
}

Write-Output ""
Write-Output "FIREWALL STATUS"
Line

Get-NetFirewallProfile | ForEach-Object {
    "{0,-25}: {1}" -f "Firewall ($($_.Name))", $_.Enabled
    "{0,-25}: {1}" -f "  Default Inbound Action", $_.DefaultInboundAction
    "{0,-25}: {1}" -f "  Default Outbound Action", $_.DefaultOutboundAction
    "{0,-25}: {1}" -f "  Logging Enabled", $_.LogAllowed
}

Write-Output ""
# ---------------------------
# HARDWARE DEVICES
# ---------------------------
Write-Output (Section "Hardware Devices")

# Helper to filter out generic devices
function Is-GenericDevice {
    param ($name)

    $genericPatterns = @(
        "Generic",
        "Standard",
        "Microsoft",
        "Remote Desktop",
        "Basic Display",
        "Root Enumerator"
    )

    foreach ($pattern in $genericPatterns) {
        if ($name -match $pattern) { return $true }
    }
    return $false
}

# ---------------------------
# STORAGE CONTROLLERS
# ---------------------------
Write-Output "STORAGE CONTROLLERS"
Line

# Fetch all storage-related PnP devices
$storageControllers = Get-CimInstance Win32_PnPEntity |
Where-Object {
    $_.Name -and
    -not (Is-GenericDevice $_.Name) -and
    ($_.PNPClass -eq "DiskController" -or $_.Name -match "(RAID|SATA|NVMe|AHCI|SCSI)")
}

if ($storageControllers) {
    $storageControllers | ForEach-Object {
        "{0,-25}: {1}" -f "Controller", $_.Name
        "{0,-25}: {1}" -f "  Manufacturer", $_.Manufacturer
        "{0,-25}: {1}" -f "  PNP Device ID", $_.PNPDeviceID
        Write-Output ""
    }
} else {
    Write-Output "No storage controllers found."
    Write-Output ""
}

# ---------------------------
# BUS / SYSTEM ADAPTERS
# ---------------------------
Write-Output "BUS / SYSTEM ADAPTERS"
Line

Get-CimInstance Win32_SystemDriver |
Where-Object { $_.State -eq "Running" -and $_.DisplayName } |
Select-Object -First 15 |
ForEach-Object {
    "{0,-25}: {1}" -f "Driver", $_.DisplayName
}

Write-Output ""

# ---------------------------
# DISPLAY DEVICES (GPU)
# ---------------------------
Write-Output "DISPLAY DEVICES (GPU)"
Line

Get-CimInstance Win32_VideoController |
ForEach-Object {
    "{0,-25}: {1}" -f "Graphics Adapter", $_.Name
    "{0,-25}: {1:N0} MB" -f "  VRAM", ($_.AdapterRAM / 1MB)
    "{0,-25}: {1}" -f "  Driver Version", $_.DriverVersion
    "{0,-25}: {1}" -f "  Resolution", "$($_.CurrentHorizontalResolution)x$($_.CurrentVerticalResolution)"
    Write-Output ""
}

# ---------------------------
# MONITORS
# ---------------------------
Write-Output "MONITORS"
Line

Get-CimInstance -Namespace root\wmi -ClassName WmiMonitorID |
ForEach-Object {
    $Manufacturer = ([System.Text.Encoding]::ASCII.GetString($_.ManufacturerName)).Trim([char]0)
    $Model        = ([System.Text.Encoding]::ASCII.GetString($_.UserFriendlyName)).Trim([char]0)
    $Serial       = ([System.Text.Encoding]::ASCII.GetString($_.SerialNumberID)).Trim([char]0)

    "{0,-25}: {1}" -f "Monitor", $Model
    "{0,-25}: {1}" -f "  Manufacturer", $Manufacturer
    "{0,-25}: {1}" -f "  Serial Number", $Serial
    Write-Output ""
}

# ---------------------------
# AUDIO DEVICES
# ---------------------------
Write-Output "AUDIO DEVICES"
Line

Get-CimInstance Win32_SoundDevice |
Where-Object { $_.Name -and -not (Is-GenericDevice $_.Name) } |
ForEach-Object {
    "{0,-25}: {1}" -f "Audio Device", $_.Name
    "{0,-25}: {1}" -f "  Manufacturer", $_.Manufacturer
    "{0,-25}: {1}" -f "  Status", $_.Status
    Write-Output ""
}

# ---------------------------
# OTHER NON-GENERIC DEVICES
# ---------------------------
Write-Output "OTHER NON-GENERIC DEVICES"
Line

Get-CimInstance Win32_PnPEntity |
Where-Object {
    $_.Name -and
    -not (Is-GenericDevice $_.Name)
} |
Select-Object -First 15 |
ForEach-Object {
    "{0,-25}: {1}" -f "Device", $_.Name
    "{0,-25}: {1}" -f "  Class", $_.PNPClass
    "{0,-25}: {1}" -f "  Manufacturer", $_.Manufacturer
    Write-Output ""
}

Write-Output ""

Write-Output ""
Write-Output (Line '=')
"END OF REPORT"
Write-Output (Line '=')

Stop-Transcript

### Re-map Network Drives

**Goal:** Refresh mapped network drives without requiring a reboot or logoff. Useful for applying new drive mappings after changes to file servers.

**Example output:**

```
Mapped drive S: to \\FILESERVER1\Fullpath\
Mapped drive I: to \\FILESERVER2\Fullpath\
```

**Full script:**

```powershell
#==============================================================================
# Re-map Network Drives Script
# Purpose: Refresh mapped drives without reboot or logoff
# Useful for applying new drive mappings after file server changes
#==============================================================================

# Delete existing mappings
net use S: /delete 
net use I: /delete 

# Force policy update
gpupdate /force

# Map new drives
net use S: \\FILESERVER1\Fullpath\
net use I: \\FILESERVER2\Fullpath\
```

### Locate Specific Local Files

**Title:** Locate specific LOCAL Files  
**Goal:** This might be useful for when you're looking for a specific file pattern on multiple PCs. Had to use this to detect the AKIRA ransomware leftover files on multiple PCs.

**Example output:**

```
Found: C:\Users\User1\AppData\Local\akira_readme.txt
Found: C:\Users\User2\Desktop\akira_readme.txt
```

**Full script:**

```powershell
#==============================================================================
# Locate Specific Local Files Script
# Purpose: Search for specific file patterns across the system
# Useful for detecting ransomware leftovers or specific file patterns
#==============================================================================

$targetFile = "akira_readme.txt"
$targetDirectory = "C:\"

Get-ChildItem -Path $targetDirectory -Recurse -File -Filter $targetFile -ErrorAction SilentlyContinue | ForEach-Object {
    Write-Host "Found: $($_.FullName)"
}
```

### Windows 11 Chris Titus Debloat

**Title:** Windows 11 Chris Titus debloat  
**Goal:** Chris Titus' scripts combined basically so they can run all at once

**Example output:**

```
================ Script Started ==============
Starting Restore Point Creation
Restore Point Created Successfully
Disabling Activity History
Activity History Disabled
Disabling Consumer Features
Consumer Features Disabled
Cleaning Temp Files
Temp Cleanup Finished
================ Script Finished Successfully ==============
```

**Full script:**

```powershell
<#
    Windows 11 Debloat / Optimization Script
    Optimized for Datto RMM deployment

    Changes:
    - Extensive logging
    - Better error handling
    - DISM monitoring
    - Safer restore point creation
    - Proper service validation
#>

# =====================================================================
# LOGGING
# =====================================================================

$LogFile = "$env:ProgramData\Win11Debloat.log"

function Write-Log {
    param(
        [string]$Message
    )

    $Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $Line = "$Timestamp : $Message"

    Write-Host $Line
    Add-Content -Path $LogFile -Value $Line
}

Write-Log "================ Script Started ================"

# =====================================================================
# CREATE SYSTEM RESTORE POINT
# =====================================================================
#
# Allows multiple restore points per day and attempts to create one.
# If System Restore is unavailable, the script continues.
#
# =====================================================================

try {

    Write-Log "Starting Restore Point Creation"

    $RestoreRegPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore"

    if (-not (Test-Path $RestoreRegPath)) {
        New-Item -Path $RestoreRegPath -Force | Out-Null
    }

    Set-ItemProperty `
        -Path $RestoreRegPath `
        -Name SystemRestorePointCreationFrequency `
        -Value 0 `
        -Type DWord

    try {
        Enable-ComputerRestore -Drive "$($env:SystemDrive)\" -ErrorAction Stop
    }
    catch {
        Write-Log "System Restore may already be enabled."
    }

    try {
        Checkpoint-Computer `
            -Description "Pre-Debloat Restore Point" `
            -RestorePointType MODIFY_SETTINGS `
            -ErrorAction Stop

        Write-Log "Restore Point Created Successfully"
    }
    catch {
        Write-Log "Restore Point Creation Failed: $_"
    }
}
catch {
    Write-Log "Restore Point Section Failed: $_"
}

# =====================================================================
# DISABLE ACTIVITY HISTORY
# =====================================================================
#
# Prevents Windows Timeline / Activity History tracking.
#
# =====================================================================

try {

    Write-Log "Disabling Activity History"

    $RegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\System"

    if (-not (Test-Path $RegPath)) {
        New-Item $RegPath -Force | Out-Null
    }

    Set-ItemProperty $RegPath EnableActivityFeed 0 -Type DWord
    Set-ItemProperty $RegPath PublishUserActivities 0 -Type DWord
    Set-ItemProperty $RegPath UploadUserActivities 0 -Type DWord

    Write-Log "Activity History Disabled"
}
catch {
    Write-Log "Activity History Section Failed: $_"
}

# =====================================================================
# DISABLE CONSUMER FEATURES
# =====================================================================
#
# Prevents automatic Microsoft Store promotional apps
# from being installed for users.
#
# =====================================================================

try {

    Write-Log "Disabling Consumer Features"

    $RegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\CloudContent"

    if (-not (Test-Path $RegPath)) {
        New-Item $RegPath -Force | Out-Null
    }

    Set-ItemProperty `
        -Path $RegPath `
        -Name DisableWindowsConsumerFeatures `
        -Value 1 `
        -Type DWord

    Write-Log "Consumer Features Disabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# CLEAN TEMP FILES
# =====================================================================
#
# Deletes temporary files from User and Windows Temp folders.
# Locked files are skipped.
#
# =====================================================================

try {

    Write-Log "Cleaning Temp Files"

    Get-ChildItem $env:TEMP -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Get-ChildItem "$env:windir\Temp" -Force -ErrorAction SilentlyContinue |
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

    Write-Log "Temp Cleanup Finished"
}
catch {
    Write-Log $_
}

# =====================================================================
# DISABLE DELIVERY OPTIMIZATION
# =====================================================================
#
# Prevents the machine from uploading Windows Updates
# to other computers.
#
# =====================================================================

try {

    Write-Log "Disabling Delivery Optimization"

    $RegPath = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization"

    if (-not (Test-Path $RegPath)) {
        New-Item $RegPath -Force | Out-Null
    }

    Set-ItemProperty `
        -Path $RegPath `
        -Name DODownloadMode `
        -Value 0 `
        -Type DWord

    Write-Log "Delivery Optimization Disabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# COMPONENT STORE CLEANUP
# =====================================================================
#
# Performs Windows component store cleanup.
# Uses StartComponentCleanup only (no ResetBase).
# If DISM runs longer than 60 minutes, it is terminated and
# the script continues to avoid Datto RMM timeouts.
#
# =====================================================================

try {

    Write-Log "Starting DISM Component Cleanup"

    $StartTime = Get-Date

    $Process = Start-Process `
        -FilePath "DISM.exe" `
        -ArgumentList "/Online","/Cleanup-Image","/StartComponentCleanup" `
        -PassThru

    # Wait up to 60 minutes (3,600,000 ms)
    $Finished = $Process.WaitForExit(3600000)

    if ($Finished) {

        $Duration = (Get-Date) - $StartTime

        Write-Log "DISM completed successfully."
        Write-Log "DISM Exit Code: $($Process.ExitCode)"
        Write-Log "Runtime: $Duration"
    }
    else {

        Write-Log "DISM exceeded 60 minutes. Stopping process and continuing."

        try {

            Stop-Process `
                -Id $Process.Id `
                -Force `
                -ErrorAction Stop

            Write-Log "DISM process terminated due to timeout."
        }
        catch {
            Write-Log "Failed to terminate DISM process: $_"
        }
    }
}
catch {
    Write-Log "DISM Cleanup Failed: $_"
}
# =====================================================================
# ENABLE TASKBAR END TASK OPTION
# =====================================================================
#
# Adds End Task option to right-click taskbar menus.
#
# =====================================================================

try {

    Write-Log "Enabling Taskbar End Task"

    $RegPath = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced\TaskbarDeveloperSettings"

    if (-not (Test-Path $RegPath)) {
        New-Item $RegPath -Force | Out-Null
    }

    Set-ItemProperty `
        -Path $RegPath `
        -Name TaskbarEndTask `
        -Value 1 `
        -Type DWord

    Write-Log "Taskbar End Task Enabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# DISABLE FOLDER TYPE DISCOVERY
# =====================================================================
#
# Prevents Explorer from auto-detecting folder templates.
#
# =====================================================================

try {

    Write-Log "Resetting Explorer Bag Settings"

    $bags = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags"
    $bagMRU = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\BagMRU"
    $allFolders = "HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\Shell\Bags\AllFolders\Shell"

    Remove-Item $bags -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Item $bagMRU -Recurse -Force -ErrorAction SilentlyContinue

    if (-not (Test-Path $allFolders)) {
        New-Item $allFolders -Force | Out-Null
    }

    New-ItemProperty `
        -Path $allFolders `
        -Name FolderType `
        -Value NotSpecified `
        -PropertyType String `
        -Force | Out-Null

    Write-Log "Folder Template Discovery Disabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# TELEMETRY REDUCTION
# =====================================================================

try {

    Write-Log "Applying Telemetry Settings"

    Set-MpPreference -SubmitSamplesConsent 2 -ErrorAction SilentlyContinue

    if (Get-Service DiagTrack -ErrorAction SilentlyContinue) {
        Set-Service DiagTrack -StartupType Disabled
    }

    if (Get-Service WerSvc -ErrorAction SilentlyContinue) {
        Set-Service WerSvc -StartupType Disabled
    }

    :SetEnvironmentVariable(
        "POWERSHELL_TELEMETRY_OPTOUT",
        "1",
        "Machine"
    )

    Write-Log "Telemetry Section Completed"
}
catch {
    Write-Log $_
}

# =====================================================================
# DISABLE LOCATION SERVICES
# =====================================================================

try {

    Write-Log "Disabling Location Services"

    if (Get-Service lfsvc -ErrorAction SilentlyContinue) {

        Stop-Service `
            -Name lfsvc `
            -Force `
            -ErrorAction SilentlyContinue

        Set-Service `
            -Name lfsvc `
            -StartupType Disabled `
            -ErrorAction SilentlyContinue
    }

    Write-Log "Location Services Disabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# DISABLE WPBT EXECUTION
# =====================================================================
#
# Prevents OEM software from auto-injecting itself
# during boot via WPBT.
#
# =====================================================================

try {

    Write-Log "Disabling WPBT"

    Set-ItemProperty `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager" `
        -Name DisableWpbtExecution `
        -Value 1 `
        -Type DWord `
        -Force

    Write-Log "WPBT Disabled"
}
catch {
    Write-Log $_
}

# =====================================================================
# SERVICE OPTIMIZATION
# =====================================================================

try {

    Write-Log "Configuring Services"

    $Services = @(
        "CscService",
        "DiagTrack",
        "MapsBroker",
        "StorSvc",
        "SharedAccess"
    )

    foreach ($Service in $Services) {

        if (Get-Service $Service -ErrorAction SilentlyContinue) {

            switch ($Service) {

                "MapsBroker" {
                    Set-Service $Service -StartupType Manual
                }

                "StorSvc" {
                    Set-Service $Service -StartupType Manual
                }

                default {
                    Set-Service $Service -StartupType Disabled
                }
            }
        }
    }

    $MemoryKB = (
        Get-CimInstance Win32_PhysicalMemory |
        Measure-Object Capacity -Sum
    ).Sum / 1KB

    Set-ItemProperty `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control" `
        -Name SvcHostSplitThresholdInKB `
        -Value ([int64]$MemoryKB)

    Write-Log "SvcHostSplitThreshold Updated"
}
catch {
    Write-Log $_
}

# =====================================================================
# COMPLETE
# =====================================================================

Write-Log "================ Script Finished Successfully ================"
```

### Wireguard Install

**Title:** Wireguard Install  
**Goal:** Install the Wireguard VPN client on a target machine.

**Example output:**

```
STATUS=Wireguard installation completed or skipped
```

**Full script:**

```powershell
#==============================================================================
# Wireguard Install Script
# Purpose: Install Wireguard VPN client on target machines
# Can be deployed remotely via RMM
#==============================================================================

# Part to install Wireguard if its not installed
cd C:\Deployment\deploytest
msiexec /i "wireguard-amd64-1.1.1.msi" DO_NOT_LAUNCH=1 /qn

Write-Host '<-Start Result->'
$wireguardInstalled = Test-Path "$env:ProgramFiles\WireGuard"
if ($wireguardInstalled) {
    Write-Host "STATUS=Wireguard already installed"
} else {
    Write-Host "STATUS=Wireguard installation completed or skipped"
}
Write-Host '<-End Result->'
exit 0
```

### Wireguard Config Import

**Title:** Wireguard Config Import  
**Goal:** Fully automate Wireguard VPN setup by importing a configuration file into the Wireguard app without requiring user interaction. This script can be deployed remotely via RMM and will automatically attach the config to the Wireguard application, optionally activating it as a Windows service.

**How it works:**
- Finds Wireguard config files in `C:\Deployment\DEPLOYTEST` (or your configured path)
- Imports the config into Wireguard's native configuration manager
- Optionally activates the tunnel as a Windows service
- Optionally deletes the plaintext config after import (for security)

**Example output:**

```
Using config: C:\Deployment\DEPLOYTEST\WIREGUARD-CONFIGURATION-VPN.conf
Copied config to C:\Program Files\WireGuard\Data\Configurations\VPN.conf
Imported 'VPN'.
Tunnel 'VPN' activated.
```

**Optional variables:**
- `ConfigFile` - Specific config file name (default: auto-detects `WIREGUARD-CONFIGURATION-*`)
- `TunnelName` - Name shown in Wireguard app (default: derived from filename)
- `Activate` - `true` to install/start the tunnel as a Windows service
- `DeleteSource` - `true` to delete the plaintext config after import

**Full script:**

```powershell
<#
  Datto RMM component: import a WireGuard config from C:\Deployment\DEPLOYTEST into the WireGuard for Windows app.

  Optional component variables:
    ConfigFile    (String)   file name inside C:\Deployment\DEPLOYTEST. Default: the single file matching WIREGUARD-CONFIGURATION-*
    TunnelName    (String)   name shown in the app. Default: file name minus the "WIREGUARD-CONFIGURATION-" prefix
    Activate      (Boolean)  "true" to also install/start the tunnel as a Windows service
    DeleteSource  (Boolean)  "true" to delete the plaintext config from C:\Deployment\DEPLOYTEST after import
#>

$ErrorActionPreference = 'Stop'

try {
    # ==============================================================================
    # CONFIGURATION
    # ==============================================================================
    # IMPORTANT: Replace the path below with your actual deployment folder
    $srcDir  = 'C:\Deployment\DEPLOYTEST'
    $prefix  = 'WIREGUARD-CONFIGURATION-'
    $wgDir   = Join-Path $env:ProgramFiles 'WireGuard'
    $wgExe   = Join-Path $wgDir 'wireguard.exe'
    $confDir = Join-Path $wgDir 'Data\Configurations'

    # ==============================================================================
    # STEP 1: Validate Prerequisites
    # ==============================================================================
    if (-not (Test-Path $wgExe))  { throw "WireGuard is not installed at $wgDir." }
    if (-not (Test-Path $srcDir)) { throw "Source folder not found: $srcDir" }

    # ==============================================================================
    # STEP 2: Locate the config file
    # ==============================================================================
    if ($env:ConfigFile) {
        $src = Get-Item (Join-Path $srcDir $env:ConfigFile) -ErrorAction Stop
    } else {
        $found = @(Get-ChildItem -Path $srcDir -File -Filter "$prefix*" |
                   Where-Object { $_.Extension -in '', '.conf' })
        if ($found.Count -eq 0) { throw "No file matching $prefix* found in $srcDir." }
        if ($found.Count -gt 1) {
            throw "Multiple configs found ($($found.Name -join ', ')). Set the ConfigFile variable."
        }
        $src = $found[0]
    }
    Write-Host "Using config: $($src.FullName)"

    # ==============================================================================
    # STEP 3: Derive the tunnel name
    # ==============================================================================
    if ($env:TunnelName) {
        $name = $env:TunnelName
    } else {
        $name = [IO.Path]::GetFileNameWithoutExtension($src.Name) -replace "^(?i)$([regex]::Escape($prefix))", ''
    }
    if ($name -notmatch '^[a-zA-Z0-9_=+.-]{1,32}$') {
        throw "Invalid tunnel name '$name' (1-32 chars: letters, digits, _ = + . -). Set the TunnelName variable."
    }

    # ==============================================================================
    # STEP 4: Sanity check the config contents
    # ==============================================================================
    $content = Get-Content $src.FullName -Raw
    if ($content -notmatch '\[Interface\]' -or $content -notmatch 'PrivateKey\s*=') {
        throw "File doesn't look like a valid WireGuard config."
    }

    # ==============================================================================
    # STEP 5: Import config into WireGuard
    # ==============================================================================
    New-Item -ItemType Directory -Path $confDir -Force | Out-Null
    $dest      = Join-Path $confDir "$name.conf"
    $destDpapi = "$dest.dpapi"

    if (Test-Path $destDpapi) {
        Write-Host "Tunnel '$name' already imported. Nothing to do."
    }
    else {
        Copy-Item $src.FullName $dest -Force
        Write-Host "Copied config to $dest"

        # The manager service encrypts plaintext configs when it starts
        $svc = Get-Service -Name 'WireGuardManager' -ErrorAction SilentlyContinue
        if ($svc) { Restart-Service WireGuardManager -Force }
        else      { Write-Warning "WireGuardManager service not found." }

        $waited = 0
        while (-not (Test-Path $destDpapi) -and $waited -lt 15) { Start-Sleep 1; $waited++ }
        if (-not (Test-Path $destDpapi)) { throw "Config was copied but WireGuard did not encrypt it." }

        Write-Host "Imported '$name'."
    }

    # ==============================================================================
    # STEP 6: Optionally activate the tunnel as a service
    # ==============================================================================
    if ($env:Activate -eq 'true') {
        if (Get-Service -Name "WireGuardTunnel`$$name" -ErrorAction SilentlyContinue) {
            Write-Host "Tunnel service for '$name' already installed."
        } else {
            & $wgExe /installtunnelservice $destDpapi
            if ($LASTEXITCODE -ne 0) { throw "installtunnelservice failed ($LASTEXITCODE)." }
            Write-Host "Tunnel '$name' activated."
        }
    }

    # ==============================================================================
    # STEP 7: Optionally delete the source config
    # ==============================================================================
    if ($env:DeleteSource -eq 'true') {
        Remove-Item $src.FullName -Force
        Write-Host "Deleted $($src.FullName)"
    }
    
    Write-Host '<-Start Result->'
    Write-Host "STATUS=WireGuard config '$name' imported successfully"
    Write-Host '<-End Result->'
    exit 0
}
catch {
    Write-Host "ERROR: $($_.Exception.Message)"
    Write-Host '<-Start Result->'
    Write-Host "STATUS=ERROR: $($_.Exception.Message)"
    Write-Host '<-End Result->'
    exit 1
}
```
