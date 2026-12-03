<#
.SYNOPSIS
    Ultimate Optimizer - hardware auditor, performance tuner, network latency tuner and safe cleanup
    for Windows 10 / Windows 11. Single file, no downloads, no third-party code.

.DESCRIPTION
    Runs on the in-box Windows PowerShell 5.1 with a WPF interface and a small embedded C# helper
    (compiled by the .NET Framework that ships with Windows).

    Safety model
      * Before the first change of a session a System Restore point is created.
      * Every registry key is exported to a timestamped folder on the Desktop before it is touched.
      * Every change (registry, services, scheduled tasks, power plans, adapter properties, TCP globals,
        DNS servers) is written to a journal (%ProgramData%\UltimateOptimizer\journal.json) holding the
        ORIGINAL value. "Undo all changes" replays that journal newest-first.
      * Nothing is changed until you press an Apply / Clean / Remove button.

.NOTES
    Run:  powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\UltimateOptimizer.ps1
    The script re-launches itself elevated (UAC prompt) and in an STA Windows PowerShell host if needed.
#>
[CmdletBinding()]
param()

Set-StrictMode -Off
$ErrorActionPreference = 'Continue'

#region ---------------------------------------------------------------- elevation / host check
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$isAdmin   = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$isWinPS   = $PSVersionTable.PSEdition -ne 'Core'
$isSta     = [Threading.Thread]::CurrentThread.GetApartmentState() -eq [Threading.ApartmentState]::STA

if (-not ($isAdmin -and $isWinPS -and $isSta)) {
    if (-not $PSCommandPath) {
        Write-Host 'Save this script as UltimateOptimizer.ps1 and run the file (it cannot self-elevate when pasted).' -ForegroundColor Yellow
        return
    }
    $psExe   = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
    $argLine = '-NoProfile -ExecutionPolicy Bypass -STA -File "{0}"' -f $PSCommandPath
    try   { Start-Process -FilePath $psExe -ArgumentList $argLine -Verb RunAs | Out-Null }
    catch { Write-Host 'Administrator rights are required - the elevation prompt was cancelled.' -ForegroundColor Red }
    return
}
#endregion

Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Xaml

#region ---------------------------------------------------------------- embedded C#
$CSharp = @'
using System;
using System.IO;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace UO
{
    public abstract class Notify : INotifyPropertyChanged
    {
        public event PropertyChangedEventHandler PropertyChanged;
        protected void Set<T>(ref T field, T value, string name)
        {
            field = value;
            PropertyChangedEventHandler h = PropertyChanged;
            if (h != null) h(this, new PropertyChangedEventArgs(name));
        }
    }

    public class AuditItem
    {
        public string Status { get; set; }
        public string Category { get; set; }
        public string Check { get; set; }
        public string Detail { get; set; }
    }

    public class CheckItem : Notify
    {
        bool _sel; string _size;
        public bool Selected { get { return _sel; } set { Set(ref _sel, value, "Selected"); } }
        public string Size { get { return _size; } set { Set(ref _size, value, "Size"); } }
        public string Key { get; set; }
        public string Name { get; set; }
        public string Detail { get; set; }
    }

    public class DnsItem : Notify
    {
        string _ping = "...", _query = "...", _status = "";
        public string Provider { get; set; }
        public string Primary { get; set; }
        public string Secondary { get; set; }
        public string Ping { get { return _ping; } set { Set(ref _ping, value, "Ping"); } }
        public string Query { get { return _query; } set { Set(ref _query, value, "Query"); } }
        public string Status { get { return _status; } set { Set(ref _status, value, "Status"); } }
    }

    public class RowItem
    {
        public string A { get; set; }
        public string B { get; set; }
        public string C { get; set; }
        public string D { get; set; }
        public string E { get; set; }
    }

    public static class FileOps
    {
        // Size of a folder tree. Never follows junctions / symlinks.
        public static long GetSize(string root)
        {
            long total = 0;
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return 0;
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                try
                {
                    DirectoryInfo di = new DirectoryInfo(dir);
                    foreach (FileInfo f in di.GetFiles()) { try { total += f.Length; } catch { } }
                    foreach (DirectoryInfo d in di.GetDirectories())
                        if ((d.Attributes & FileAttributes.ReparsePoint) == 0) stack.Push(d.FullName);
                }
                catch { }
            }
            return total;
        }

        // Deletes the CONTENTS of root (root itself is kept). Files in use are skipped.
        // Returns { bytesFreed, filesDeleted, filesSkipped }.
        public static long[] DeleteContents(string root)
        {
            long freed = 0, ok = 0, fail = 0;
            if (string.IsNullOrEmpty(root) || !Directory.Exists(root)) return new long[] { 0, 0, 0 };
            List<string> dirs = new List<string>();
            Stack<string> stack = new Stack<string>();
            stack.Push(root);
            while (stack.Count > 0)
            {
                string dir = stack.Pop();
                DirectoryInfo di;
                try { di = new DirectoryInfo(dir); } catch { continue; }
                FileInfo[] files;
                try { files = di.GetFiles(); } catch { files = new FileInfo[0]; }
                foreach (FileInfo f in files)
                {
                    try
                    {
                        long len = f.Length;
                        if ((f.Attributes & FileAttributes.ReadOnly) != 0) f.Attributes = FileAttributes.Normal;
                        f.Delete();
                        freed += len; ok++;
                    }
                    catch { fail++; }
                }
                DirectoryInfo[] subs;
                try { subs = di.GetDirectories(); } catch { subs = new DirectoryInfo[0]; }
                foreach (DirectoryInfo d in subs)
                {
                    if ((d.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                    stack.Push(d.FullName);
                    dirs.Add(d.FullName);
                }
            }
            dirs.Sort(delegate (string x, string y) { return y.Length.CompareTo(x.Length); });
            foreach (string d in dirs) { try { Directory.Delete(d, false); } catch { } }
            return new long[] { freed, ok, fail };
        }
    }

    public class StartupItem : Notify
    {
        bool _enabled; bool _changed;
        public bool Original { get; set; }
        public bool Enabled { get { return _enabled; } set { Set(ref _enabled, value, "Enabled"); Changed = (value != Original); } }
        public bool Changed { get { return _changed; } set { Set(ref _changed, value, "Changed"); } }
        public string Name { get; set; }
        public string Command { get; set; }
        public string Publisher { get; set; }
        public string Source { get; set; }
        public string ApprovedKey { get; set; }
        public string ValueName { get; set; }
    }

    // Memory statistics and the documented memory-list commands (the same ones Sysinternals RAMMap uses).
    public static class Mem
    {
        [StructLayout(LayoutKind.Sequential)]
        class MEMORYSTATUSEX
        {
            public uint dwLength = (uint)Marshal.SizeOf(typeof(MEMORYSTATUSEX));
            public uint dwMemoryLoad;
            public ulong ullTotalPhys, ullAvailPhys, ullTotalPageFile, ullAvailPageFile, ullTotalVirtual, ullAvailVirtual, ullAvailExtendedVirtual;
        }
        [DllImport("kernel32.dll", SetLastError = true)] static extern bool GlobalMemoryStatusEx([In, Out] MEMORYSTATUSEX buf);
        [DllImport("kernel32.dll")] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
        [DllImport("ntdll.dll")] static extern int NtSetSystemInformation(int infoClass, ref int info, int length);
        [DllImport("ntdll.dll")] static extern int RtlAdjustPrivilege(int privilege, bool enable, bool currentThread, out bool wasEnabled);
        [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(int access, bool inherit, int pid);
        [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
        [DllImport("kernel32.dll", EntryPoint = "K32EmptyWorkingSet")] static extern bool EmptyWorkingSet(IntPtr h);

        static long pIdle, pKernel, pUser;

        // { totalPhys, availPhys, commitLimit, commitAvail }
        public static ulong[] Status()
        {
            MEMORYSTATUSEX s = new MEMORYSTATUSEX();
            GlobalMemoryStatusEx(s);
            return new ulong[] { s.ullTotalPhys, s.ullAvailPhys, s.ullTotalPageFile, s.ullAvailPageFile };
        }

        // Whole-system CPU % since the previous call.
        public static double CpuPercent()
        {
            long i, k, u;
            if (!GetSystemTimes(out i, out k, out u)) return 0;
            long di = i - pIdle, dk = k - pKernel, du = u - pUser;
            bool first = pKernel == 0;
            pIdle = i; pKernel = k; pUser = u;
            long total = dk + du;
            if (first || total <= 0) return 0;
            return Math.Max(0.0, Math.Min(100.0, (total - di) * 100.0 / total));
        }

        // SystemMemoryListInformation (80): 2 = empty all working sets, 3 = flush modified list,
        // 4 = purge standby list, 5 = purge low-priority standby list. Returns NTSTATUS (0 = success).
        public static int ListCommand(int command)
        {
            bool was;
            RtlAdjustPrivilege(13, true, false, out was);   // SeProfileSingleProcessPrivilege
            RtlAdjustPrivilege(5, true, false, out was);    // SeIncreaseQuotaPrivilege
            int c = command;
            return NtSetSystemInformation(80, ref c, 4);
        }

        public static bool TrimProcess(int pid)
        {
            IntPtr h = OpenProcess(0x0100 | 0x0400, false, pid);   // SET_QUOTA | QUERY_INFORMATION
            if (h == IntPtr.Zero) return false;
            try { return EmptyWorkingSet(h); } finally { CloseHandle(h); }
        }
    }

    public static class Native
    {
        [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr h, int attr, ref int val, int size);
        [DllImport("kernel32.dll")] static extern IntPtr GetConsoleWindow();
        [DllImport("user32.dll")] static extern bool ShowWindow(IntPtr h, int cmd);

        public static void StyleTitleBar(IntPtr hwnd, bool dark, int colorRef)
        {
            int on = dark ? 1 : 0;
            try { if (DwmSetWindowAttribute(hwnd, 20, ref on, 4) != 0) DwmSetWindowAttribute(hwnd, 19, ref on, 4); } catch { }
            try { DwmSetWindowAttribute(hwnd, 35, ref colorRef, 4); } catch { }   // caption colour (Win11)
        }
        public static void HideConsole()
        {
            IntPtr h = GetConsoleWindow();
            if (h != IntPtr.Zero) ShowWindow(h, 0);
        }
    }
}
'@
if (-not ('UO.FileOps' -as [type])) { Add-Type -TypeDefinition $CSharp -Language CSharp }
#endregion

#region ---------------------------------------------------------------- shared state
$AppRoot = Join-Path $env:ProgramData 'UltimateOptimizer'
New-Item -ItemType Directory -Path $AppRoot -Force | Out-Null

$Sync = [hashtable]::Synchronized(@{})
$Sync.AppRoot                  = $AppRoot
$Sync.JournalPath              = Join-Path $AppRoot 'journal.json'
$Sync.LogFile                  = Join-Path $AppRoot 'optimizer.log'
$Sync.SettingsPath             = Join-Path $AppRoot 'settings.json'
$Sync.Queue                    = New-Object 'System.Collections.Concurrent.ConcurrentQueue[object]'
$Sync.JournalLock              = New-Object object
$Sync.FileLock                 = New-Object object
$Sync.ExportedKeys             = [hashtable]::Synchronized(@{})
$Sync.BackupDir                = $null
$Sync.RestorePointDone         = $false
$Sync.AllowWithoutRestorePoint = $false
#endregion

#region ---------------------------------------------------------------- ENGINE (runs in UI and in background runspaces)
$EngineCode = @'
$GuidRx = '[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}'

# ============================================================ messaging
function Write-Log {
    param([string]$Message, [ValidateSet('INFO','OK','WARN','ERROR')][string]$Level = 'INFO')
    $tag = switch ($Level) { 'OK' { 'ok  ' } 'WARN' { 'warn' } 'ERROR' { 'err ' } default { '    ' } }
    $line = '{0:HH:mm:ss} {1} {2}' -f (Get-Date), $tag, $Message
    $Sync.Queue.Enqueue([pscustomobject]@{ Type = 'log'; Channel = $global:LogChannel; Text = $line })
    [Threading.Monitor]::Enter($Sync.FileLock)
    try   { [IO.File]::AppendAllText($Sync.LogFile, ('{0:yyyy-MM-dd} [{1}] {2}' -f (Get-Date), $global:LogChannel, $line) + "`r`n") }
    catch { }
    finally { [Threading.Monitor]::Exit($Sync.FileLock) }
}
function Send-UI       { param([string]$Name, $Data) $Sync.Queue.Enqueue([pscustomobject]@{ Type = 'ui'; Name = $Name; Data = $Data }) }
function Send-Progress { param([double]$Value, [string]$Text) $Sync.Queue.Enqueue([pscustomobject]@{ Type = 'progress'; Value = $Value; Text = $Text }) }

function Format-Bytes {
    param([double]$Bytes)
    if ($Bytes -ge 1GB) { return '{0:N2} GB' -f ($Bytes / 1GB) }
    if ($Bytes -ge 1MB) { return '{0:N1} MB' -f ($Bytes / 1MB) }
    if ($Bytes -ge 1KB) { return '{0:N0} KB' -f ($Bytes / 1KB) }
    return '{0:N0} B' -f $Bytes
}

# ============================================================ journal (original values for undo)
function Read-Journal {
    if (-not (Test-Path -LiteralPath $Sync.JournalPath)) { return @() }
    try {
        $raw = Get-Content -LiteralPath $Sync.JournalPath -Raw -ErrorAction Stop
        if (-not $raw -or -not $raw.Trim()) { return @() }
        $j = ConvertFrom-Json -InputObject $raw
        return @($j)
    } catch { return @() }
}
function Save-Journal {
    param([object[]]$Entries)
    if (-not $Entries -or $Entries.Count -eq 0) {
        Remove-Item -LiteralPath $Sync.JournalPath -Force -ErrorAction SilentlyContinue
        return
    }
    $json = ConvertTo-Json -InputObject @($Entries) -Depth 6
    [IO.File]::WriteAllText($Sync.JournalPath, $json, (New-Object Text.UTF8Encoding($false)))
    if ($Sync.BackupDir -and (Test-Path -LiteralPath $Sync.BackupDir)) {
        Copy-Item -LiteralPath $Sync.JournalPath -Destination (Join-Path $Sync.BackupDir 'journal.json') -Force -ErrorAction SilentlyContinue
    }
}
# Records the ORIGINAL state once. A later change to the same target keeps the first original.
function Add-JournalEntry {
    param([hashtable]$Entry)
    [Threading.Monitor]::Enter($Sync.JournalLock)
    try {
        $j = @(Read-Journal)
        foreach ($e in $j) { if ($e.Id -eq $Entry.Id) { return $false } }
        $Entry.Time = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        $j += [pscustomobject]$Entry
        Save-Journal $j
        Send-UI 'journal' $null
        return $true
    } finally { [Threading.Monitor]::Exit($Sync.JournalLock) }
}

# ============================================================ safety net
function Get-BackupDir {
    if (-not $Sync.BackupDir) {
        $desk = [Environment]::GetFolderPath('Desktop')
        if (-not $desk -or -not (Test-Path -LiteralPath $desk)) { $desk = $Sync.AppRoot }
        $dir = Join-Path $desk ('UltimateOptimizer_Backup_{0:yyyyMMdd_HHmmss}' -f (Get-Date))
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
        $Sync.BackupDir = $dir
        Send-UI 'backupdir' $dir
    }
    return $Sync.BackupDir
}

function Initialize-SafetyNet {
    param([string]$Reason = 'Optimizer change', [switch]$Force)
    $null = Get-BackupDir
    if ($Sync.RestorePointDone -and -not $Force) { return $true }

    Write-Log 'Creating a System Restore point (can take up to a minute)...'
    $ok = $false
    try { Enable-ComputerRestore -Drive ("{0}\" -f $env:SystemDrive) -ErrorAction Stop } catch { Write-Log "Could not enable System Protection on $($env:SystemDrive): $($_.Exception.Message)" 'WARN' }

    # Windows silently skips restore points created < 24h apart; lift that limit for this call only.
    $srKey = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore'
    $prev  = (Get-ItemProperty -Path $srKey -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue).SystemRestorePointCreationFrequency
    try {
        New-ItemProperty -Path $srKey -Name SystemRestorePointCreationFrequency -Value 0 -PropertyType DWord -Force | Out-Null
        $warn = $null
        Checkpoint-Computer -Description "UltimateOptimizer - $Reason" -RestorePointType MODIFY_SETTINGS -ErrorAction Stop -WarningVariable warn -WarningAction SilentlyContinue
        if ($warn) { Write-Log "Restore point warning: $warn" 'WARN' } else { $ok = $true }
    } catch {
        Write-Log "Restore point failed: $($_.Exception.Message)" 'ERROR'
    } finally {
        if ($null -eq $prev) { Remove-ItemProperty -Path $srKey -Name SystemRestorePointCreationFrequency -ErrorAction SilentlyContinue }
        else { New-ItemProperty -Path $srKey -Name SystemRestorePointCreationFrequency -Value $prev -PropertyType DWord -Force | Out-Null }
    }

    if ($ok) {
        $Sync.RestorePointDone = $true
        Write-Log 'Restore point created.' 'OK'
        return $true
    }
    if ($Sync.AllowWithoutRestorePoint) {
        Write-Log 'Continuing without a restore point (allowed on the Safety page). Registry backups and the undo journal are still made.' 'WARN'
        return $true
    }
    Write-Log 'Stopped: no restore point could be made, so nothing was changed. Turn on System Protection (sysdm.cpl > System Protection) or allow changes without a restore point on the Safety page.' 'ERROR'
    return $false
}

function ConvertTo-NativeRegPath {
    param([string]$Path)
    return ($Path -replace '^HKLM:\\', 'HKEY_LOCAL_MACHINE\' -replace '^HKCU:\\', 'HKEY_CURRENT_USER\')
}
function Backup-RegistryKey {
    param([string]$Path)
    $native = ConvertTo-NativeRegPath $Path
    if ($Sync.ExportedKeys.ContainsKey($native)) { return }
    $Sync.ExportedKeys[$native] = $true
    if (-not (Test-Path -LiteralPath $Path)) { return }
    $dir  = Get-BackupDir
    $name = ($native -replace '[\\/:*?"<>|&]', '_')
    if ($name.Length -gt 150) { $name = $name.Substring(0, 120) + '_' + [Math]::Abs($native.GetHashCode()) }
    $file = Join-Path $dir ($name + '.reg')
    $null = & reg.exe export $native $file /y 2>&1
}

# ============================================================ journaled change primitives
function Set-RegValue {
    param(
        [Parameter(Mandatory)][string]$Path,
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)]$Value,
        [ValidateSet('DWord','QWord','String','ExpandString','Binary','MultiString')][string]$Type = 'DWord',
        [string]$Description
    )
    Backup-RegistryKey $Path
    $existed = $false; $orig = $null; $kind = $null
    if (Test-Path -LiteralPath $Path) {
        $k = Get-Item -LiteralPath $Path
        if ($k.GetValueNames() -contains $Name) {
            $existed = $true
            $kind = $k.GetValueKind($Name).ToString()
            $orig = $k.GetValue($Name, $null, 'DoNotExpandEnvironmentNames')
            if ($orig -is [byte[]]) { $orig = [Convert]::ToBase64String($orig) }
        }
    }
    if (-not $Description) { $Description = "$Path\$Name" }
    $null = Add-JournalEntry @{ Id = "Reg|$Path|$Name"; Type = 'Registry'; Path = $Path; Name = $Name; Existed = $existed; Kind = $kind; Original = $orig; Description = $Description }
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
    New-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
    $shown = if ($Value -is [byte[]]) { ($Value | ForEach-Object { '{0:X2}' -f $_ }) -join ' ' } else { "$Value" }
    Write-Log "  $Name = $shown   ($Path)" 'OK'
}

function Get-RegValue {
    param([string]$Path, [string]$Name)
    if (-not (Test-Path -LiteralPath $Path)) { return $null }
    $v = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    # keep byte[] / string[] intact - PowerShell would otherwise unroll them into object[]
    if ($v -is [array]) { return , $v }
    return $v
}

function Set-ServiceStartJournaled {
    param([string]$Name, [ValidateSet('Automatic','Manual','Disabled')][string]$Mode, [string]$Description)
    $svc = Get-CimInstance Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
    if (-not $svc) { Write-Log "  service $Name not present - skipped"; return $false }
    $delayed = (Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Services\$Name" 'DelayedAutostart') -eq 1
    $orig = switch ($svc.StartMode) {
        'Auto'     { if ($delayed) { 'delayed-auto' } else { 'auto' } }
        'Manual'   { 'demand' }
        'Disabled' { 'disabled' }
        default    { 'demand' }
    }
    Backup-RegistryKey "HKLM:\SYSTEM\CurrentControlSet\Services\$Name"
    $null = Add-JournalEntry @{ Id = "Svc|$Name"; Type = 'Service'; Name = $Name; Original = $orig; WasRunning = ($svc.State -eq 'Running'); Description = $(if ($Description) { $Description } else { "Service $Name" }) }
    $sc = @{ Automatic = 'auto'; Manual = 'demand'; Disabled = 'disabled' }[$Mode]
    $null = & sc.exe config $Name start= $sc
    if ($Mode -eq 'Disabled' -and $svc.State -eq 'Running') { Stop-Service -Name $Name -Force -ErrorAction SilentlyContinue }
    Write-Log "  service $Name : $orig -> $sc" 'OK'
    return $true
}

function Disable-TaskJournaled {
    param($Task)
    $null = Add-JournalEntry @{ Id = "Task|$($Task.TaskPath)$($Task.TaskName)"; Type = 'Task'; TaskPath = $Task.TaskPath; TaskName = $Task.TaskName; WasEnabled = ("$($Task.State)" -ne 'Disabled'); Description = "Scheduled task $($Task.TaskName)" }
    Disable-ScheduledTask -TaskPath $Task.TaskPath -TaskName $Task.TaskName -ErrorAction Stop | Out-Null
    Write-Log "  scheduled task $($Task.TaskName) disabled" 'OK'
}

# ============================================================ power helpers
function Get-ActiveSchemeGuid {
    return [regex]::Match((powercfg /getactivescheme | Out-String), $GuidRx).Value.ToLower()
}
function Get-ActiveSchemeName {
    $o = powercfg /getactivescheme | Out-String
    return [regex]::Match($o, '\(([^)]+)\)').Groups[1].Value
}
# Returns @{AC; DC} from powercfg /qh. Locale-independent: the last two hex values are AC then DC.
function Get-PowerSettingValues {
    param([string]$Sub, [string]$Setting, [string]$Scheme = 'SCHEME_CURRENT')
    $o = powercfg /qh $Scheme $Sub $Setting 2>$null | Out-String
    $m = [regex]::Matches($o, '0x([0-9a-fA-F]{8})')
    if ($m.Count -ge 2) {
        return @{ AC = [Convert]::ToInt32($m[$m.Count - 2].Groups[1].Value, 16); DC = [Convert]::ToInt32($m[$m.Count - 1].Groups[1].Value, 16) }
    }
    return $null
}
function Set-PowerValue {
    param([string]$Sub, [string]$Setting, [int]$AC, $DC = $null, [string]$Description)
    $scheme = Get-ActiveSchemeGuid
    $cur = Get-PowerSettingValues $Sub $Setting $scheme
    if (-not $cur) { Write-Log "  $Description : setting not exposed on this system - skipped" 'WARN'; return }
    if ($cur.AC -eq $AC -and ($null -eq $DC -or $cur.DC -eq [int]$DC)) { Write-Log "  $Description : already set"; return }
    $null = Add-JournalEntry @{ Id = "Pwr|$scheme|$Sub|$Setting"; Type = 'PowerSetting'; Scheme = $scheme; Sub = $Sub; Setting = $Setting; AC = $cur.AC; DC = $cur.DC; Description = "$Description (plan $scheme)" }
    $null = & powercfg /setacvalueindex $scheme $Sub $Setting $AC
    if ($null -ne $DC) { $null = & powercfg /setdcvalueindex $scheme $Sub $Setting ([int]$DC) }
    $null = & powercfg /setactive $scheme
    Write-Log ("  {0} : AC {1} -> {2}" -f $Description, $cur.AC, $AC) 'OK'
}

# ============================================================ hardware inventory
function Get-HardwareProfile {
    $hw = @{}
    $cs   = Get-CimInstance Win32_ComputerSystem
    $cpus = @(Get-CimInstance Win32_Processor)
    $cpu  = $cpus[0]
    $hw.CpuName  = ($cpu.Name -replace '\s+', ' ').Trim()
    $hw.CpuVendor = if ($cpu.Architecture -eq 12 -or $hw.CpuName -match 'Snapdragon|Qualcomm|Microsoft SQ') { 'ARM' }
                    elseif ($cpu.Manufacturer -match 'Intel' -or $hw.CpuName -match 'Intel') { 'Intel' }
                    elseif ($cpu.Manufacturer -match 'AMD' -or $hw.CpuName -match 'AMD|Ryzen') { 'AMD' }
                    else { 'Unknown' }
    $hw.Cores    = [int](($cpus | Measure-Object NumberOfCores -Sum).Sum)
    $hw.Threads  = [int](($cpus | Measure-Object NumberOfLogicalProcessors -Sum).Sum)
    $hw.BaseMHz  = [int]$cpu.MaxClockSpeed
    $hw.VirtFirmware      = [bool]$cpu.VirtualizationFirmwareEnabled
    $hw.HypervisorPresent = [bool]$cs.HypervisorPresent
    $hw.TotalRamGB = [Math]::Round($cs.TotalPhysicalMemory / 1GB, 1)

    $battery = @(Get-CimInstance Win32_Battery -ErrorAction SilentlyContinue)
    $chassis = @((Get-CimInstance Win32_SystemEnclosure -ErrorAction SilentlyContinue).ChassisTypes)
    $portable = @($chassis | Where-Object { $_ -in 8, 9, 10, 11, 12, 14, 18, 21, 30, 31, 32 })
    $hw.IsLaptop = ($battery.Count -gt 0) -or ($portable.Count -gt 0)

    $gpus = New-Object System.Collections.ArrayList
    foreach ($vc in @(Get-CimInstance Win32_VideoController -ErrorAction SilentlyContinue)) {
        $pnp = "$($vc.PNPDeviceID)"
        if ($pnp -notmatch 'VEN_' -and $vc.Name -match 'Microsoft Basic|Remote|Virtual|Parsec|Citrix|DisplayLink|Meta') { continue }
        $vendor = switch -Regex ($pnp) {
            'VEN_10DE'             { 'NVIDIA'; break }
            'VEN_1002|VEN_1022'    { 'AMD'; break }
            'VEN_8086'             { 'Intel'; break }
            'VEN_QCOM|VEN_4D4F4351' { 'Qualcomm'; break }
            default {
                if     ($vc.AdapterCompatibility -match 'NVIDIA') { 'NVIDIA' }
                elseif ($vc.AdapterCompatibility -match 'AMD|Advanced Micro|ATI') { 'AMD' }
                elseif ($vc.AdapterCompatibility -match 'Intel') { 'Intel' }
                else { "$($vc.AdapterCompatibility)" }
            }
        }
        $classKey = $null
        if ($pnp) { $classKey = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Enum\$pnp" 'Driver' }
        $vram = $null
        if ($classKey) {
            $q = Get-RegValue "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$classKey" 'HardwareInformation.qwMemorySize'
            if ($q -is [byte[]]) { $b = New-Object byte[] 8; [Array]::Copy($q, $b, [Math]::Min(8, $q.Length)); $q = [BitConverter]::ToUInt64($b, 0) }
            if ($q) { $vram = [Math]::Round([double]$q / 1GB, 1) }
        }
        if (-not $vram -and $vc.AdapterRAM -gt 0) { $vram = [Math]::Round([double]$vc.AdapterRAM / 1GB, 1) }
        $integrated = switch ($vendor) {
            'NVIDIA' { $false }
            'Intel'  { $vc.Name -notmatch 'Arc(\(TM\))? [AB]\d{3}' }
            'AMD'    { $vc.Name -notmatch 'RX\s?\d|Radeon Pro|Radeon VII|Vega (56|64)|W\d{4}' }
            default  { $true }
        }
        [void]$gpus.Add([pscustomobject]@{
            Name = "$($vc.Name)".Trim(); Vendor = $vendor; PnpId = $pnp; ClassKey = $classKey; VramGB = $vram
            DriverVersion = "$($vc.DriverVersion)"; DriverDate = $vc.DriverDate; Integrated = [bool]$integrated
        })
    }
    $hw.GPUs = @($gpus)

    $adapters = New-Object System.Collections.ArrayList
    foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue)) {
        $wifi = ($a.NdisPhysicalMedium -eq 9) -or ("$($a.PhysicalMediaType)" -match '802\.11') -or ($a.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11')
        [void]$adapters.Add([pscustomobject]@{ Name = $a.Name; Description = $a.InterfaceDescription; Kind = $(if ($wifi) { 'Wi-Fi' } else { 'Ethernet' }); Speed = "$($a.LinkSpeed)"; Status = "$($a.Status)" })
    }
    $hw.Adapters = @($adapters)
    return $hw
}

function Get-NvidiaBar1MiB {
    $smi = @("$env:SystemRoot\System32\nvidia-smi.exe", "$env:ProgramFiles\NVIDIA Corporation\NVSMI\nvidia-smi.exe") | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
    if (-not $smi) { return $null }
    $o = & $smi -q -d MEMORY 2>$null | Out-String
    $m = [regex]::Match($o, 'BAR1 Memory Usage\s*[\r\n]+\s*Total\s*:\s*(\d+)\s*MiB')
    if ($m.Success) { return [int]$m.Groups[1].Value }
    return $null
}

# ============================================================ TAB 1 - audit
function New-Check { param($Category, $Check, $Status, $Detail) [pscustomobject]@{ Category = $Category; Check = $Check; Status = $Status; Detail = $Detail } }

function Invoke-HardwareAudit {
    $R = New-Object System.Collections.ArrayList
    Write-Log 'Reading hardware inventory (CIM/WMI)...'
    $hw = Get-HardwareProfile
    $laptop = $hw.IsLaptop
    $os = Get-CimInstance Win32_OperatingSystem

    # ---------- system
    [void]$R.Add((New-Check 'System' 'Windows' 'INFO' ("{0} {1}, build {2}" -f $os.Caption, $os.OSArchitecture, $os.BuildNumber)))
    [void]$R.Add((New-Check 'System' 'Form factor' 'INFO' $(if ($laptop) { 'Laptop / portable - battery-aware recommendations are used.' } else { 'Desktop - full-performance recommendations are used.' })))
    $up = (Get-Date) - $os.LastBootUpTime
    if ($up.TotalDays -gt 7) { [void]$R.Add((New-Check 'System' 'Uptime' 'WARNING' ("{0:N0} days since last restart. Fast Startup keeps the kernel alive across shutdowns; a real restart clears pending updates and driver state." -f $up.TotalDays))) }
    else { [void]$R.Add((New-Check 'System' 'Uptime' 'PASS' ("{0:N1} days" -f $up.TotalDays))) }

    # ---------- CPU
    Write-Log 'Checking CPU, power plan and parking...'
    [void]$R.Add((New-Check 'CPU' 'Processor' 'INFO' ("{0} | {1} cores / {2} threads | base {3:N2} GHz | vendor {4}" -f $hw.CpuName, $hw.Cores, $hw.Threads, ($hw.BaseMHz / 1000), $hw.CpuVendor)))
    $perf = Get-CimInstance Win32_PerfFormattedData_Counters_ProcessorInformation -Filter "Name='_Total'" -ErrorAction SilentlyContinue
    if ($perf -and $hw.BaseMHz) {
        $pct = [double]$perf.PercentProcessorPerformance
        $eff = $hw.BaseMHz * $pct / 100
        $st  = if ($pct -ge 100) { 'PASS' } else { 'INFO' }
        [void]$R.Add((New-Check 'CPU' 'Effective clock' $st ("~{0:N0} MHz ({1:N0}% of base) at scan time. Above 100% = boost active. Rated boost clocks are not exposed by WMI." -f $eff, $pct)))
    }
    if ($hw.HypervisorPresent) { [void]$R.Add((New-Check 'CPU' 'Virtualization' 'PASS' 'Enabled - a hypervisor is running (Hyper-V / WSL2 / VBS).')) }
    elseif ($hw.VirtFirmware) { [void]$R.Add((New-Check 'CPU' 'Virtualization' 'PASS' 'Enabled in firmware (VT-x / AMD-V).')) }
    else { [void]$R.Add((New-Check 'CPU' 'Virtualization' 'INFO' 'Disabled in firmware. No performance impact; needed only for WSL2, Docker, Windows Sandbox and VBS (enable Intel VT-x / AMD SVM in UEFI if you use them).')) }

    $schemeGuid = Get-ActiveSchemeGuid
    $schemeName = Get-ActiveSchemeName
    $createdPlans = @(Read-Journal | Where-Object { $_.Type -eq 'PowerSchemeCreated' } | ForEach-Object { "$($_.Scheme)" })
    $isPerfPlan = ($schemeGuid -in '8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c', 'e9a42b02-d5df-448d-aa00-03f14749eb61') -or ($createdPlans -contains $schemeGuid) -or ($schemeName -match 'Ultimate|High perf|Hochleistung|Haute perf|Alto rend|Prestazioni')
    $hw.PerfPlan = [bool]$isPerfPlan
    $hw.PlanName = $schemeName
    if ($isPerfPlan) { [void]$R.Add((New-Check 'CPU' 'Power plan' 'PASS' "$schemeName ($schemeGuid)")) }
    elseif ($laptop) { [void]$R.Add((New-Check 'CPU' 'Power plan' 'INFO' "$schemeName - right choice for a laptop on battery. On AC, use the Performance page for AC-only tuning.")) }
    else { [void]$R.Add((New-Check 'CPU' 'Power plan' 'WARNING' "$schemeName on a desktop: cores park and clocks ramp up later. The Performance page can switch to Ultimate Performance.")) }

    $park = Get-PowerSettingValues SUB_PROCESSOR CPMINCORES
    if ($park) {
        if ($park.AC -ge 100) { [void]$R.Add((New-Check 'CPU' 'Core parking' 'PASS' 'Off on AC (100% of cores stay unparked).')) }
        else { [void]$R.Add((New-Check 'CPU' 'Core parking' $(if ($laptop) { 'INFO' } else { 'WARNING' }) ("Active on AC: Windows may park cores down to {0}% unparked. Parked cores take time to wake under bursty loads." -f $park.AC))) }
    }
    $pmax = Get-PowerSettingValues SUB_PROCESSOR PROCTHROTTLEMAX
    if ($pmax) {
        if ($pmax.AC -lt 100) { [void]$R.Add((New-Check 'CPU' 'Max processor state' 'ACTION NEEDED' ("Capped at {0}% on AC by the power plan - this disables boost/limits clocks." -f $pmax.AC))) }
        else { [void]$R.Add((New-Check 'CPU' 'Max processor state' 'PASS' ("100% on AC, {0}% on battery." -f $pmax.DC))) }
    }
    $pto = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling' 'PowerThrottlingOff'
    [void]$R.Add((New-Check 'CPU' 'Power throttling (EcoQoS)' 'INFO' $(if ($pto -eq 1) { 'Disabled system-wide.' } else { 'Windows default: background processes may be put on efficiency cores / low clocks.' })))

    # ---------- GPU
    Write-Log 'Checking GPUs, ReBAR, HAGS and MPO...'
    $fwType = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control' 'PEFirmwareType'
    if ($hw.GPUs.Count -eq 0) { [void]$R.Add((New-Check 'GPU' 'Adapters' 'WARNING' 'No GPU reported by WMI (driver missing or Microsoft Basic Display Adapter in use).')) }
    $bar1 = $null
    if (@($hw.GPUs | Where-Object { $_.Vendor -eq 'NVIDIA' }).Count) { $bar1 = Get-NvidiaBar1MiB }
    foreach ($g in $hw.GPUs) {
        $vr = if ($g.VramGB) { "$($g.VramGB) GB VRAM" } else { 'VRAM n/a' }
        $kind = if ($g.Integrated) { 'integrated' } else { 'discrete' }
        [void]$R.Add((New-Check 'GPU' $g.Name 'INFO' ("{0} {1} | {2} | driver {3}" -f $g.Vendor, $kind, $vr, $g.DriverVersion)))
        if ($g.DriverDate) {
            $age = ((Get-Date) - [datetime]$g.DriverDate).TotalDays
            if ($age -gt 365) { [void]$R.Add((New-Check 'GPU' "$($g.Vendor) driver age" 'WARNING' ("Driver dated {0:yyyy-MM-dd} ({1:N0} days old). Get the current one from the {2} website." -f [datetime]$g.DriverDate, $age, $g.Vendor))) }
            else { [void]$R.Add((New-Check 'GPU' "$($g.Vendor) driver age" 'PASS' ("Driver dated {0:yyyy-MM-dd}." -f [datetime]$g.DriverDate))) }
        }
        # ReBAR exists only on: NVIDIA RTX 30-series and newer, AMD RX 5000/6000 and newer, all Intel Arc discrete cards.
        $rebarCapable = switch ($g.Vendor) {
            'NVIDIA' { ($g.Name -match 'RTX\s*(PRO\s*)?([3-9]\d{3})|RTX\s*A\d{3,4}|RTX\s*\d{4}\s*Ada|\bH100|\bL40|\bL4\b') -and ($g.Name -notmatch 'Quadro') }
            'AMD'    { $g.Name -match 'RX\s*([5-9]\d{3})|Radeon\s*PRO\s*W[6-9]\d{3}' }
            'Intel'  { -not $g.Integrated }
            default  { $false }
        }
        if (-not $g.Integrated -and -not $rebarCapable) {
            [void]$R.Add((New-Check 'GPU' 'Resizable BAR' 'INFO' "Not supported by this GPU generation ($($g.Name)). NVIDIA added it with RTX 30-series, AMD with RX 5000/6000 - nothing to enable."))
        }
        elseif (-not $g.Integrated) {
            if ($g.Vendor -eq 'NVIDIA' -and $bar1) {
                if ($bar1 -gt 256) { [void]$R.Add((New-Check 'GPU' 'Resizable BAR' 'PASS' "Active - BAR1 aperture is $bar1 MiB (nvidia-smi). NVIDIA applies it per game via driver profiles.")) }
                else { [void]$R.Add((New-Check 'GPU' 'Resizable BAR' $(if ($laptop) { 'WARNING' } else { 'ACTION NEEDED' }) 'Off - BAR1 is 256 MiB. Enable "Above 4G Decoding" and "Re-Size BAR Support" in UEFI (CSM must be off).')) }
            } elseif ($g.Vendor -eq 'Intel') {
                [void]$R.Add((New-Check 'GPU' 'Resizable BAR' 'WARNING' 'Windows does not expose it. Arc cards lose a lot of performance without ReBAR - confirm in Intel Graphics Software / Arc Control (System info) and enable it in UEFI.'))
            } elseif ($g.Vendor -eq 'AMD') {
                [void]$R.Add((New-Check 'GPU' 'Smart Access Memory' 'INFO' 'Windows does not expose it. Check AMD Software: Adrenalin Edition (search "Smart Access Memory"); requires Above 4G Decoding + Re-Size BAR in UEFI.'))
            } else {
                [void]$R.Add((New-Check 'GPU' 'Resizable BAR' 'INFO' 'Could not be read on this system (nvidia-smi not found). Check your GPU control panel.'))
            }
        }
    }
    if ($fwType -eq 1) { [void]$R.Add((New-Check 'GPU' 'Boot mode' 'ACTION NEEDED' 'Legacy BIOS/CSM boot. Resizable BAR requires UEFI boot (and Windows 11 requires it too).')) }
    elseif ($fwType -eq 2) { [void]$R.Add((New-Check 'GPU' 'Boot mode' 'PASS' 'UEFI (prerequisite for Resizable BAR).')) }

    $hags = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode'
    switch ($hags) {
        2       { [void]$R.Add((New-Check 'GPU' 'HW-accelerated GPU scheduling' 'PASS' 'On. Required for DLSS Frame Generation.')) }
        1       { [void]$R.Add((New-Check 'GPU' 'HW-accelerated GPU scheduling' 'INFO' 'Off. Needed for DLSS 3 Frame Generation; otherwise roughly performance-neutral.')) }
        default { [void]$R.Add((New-Check 'GPU' 'HW-accelerated GPU scheduling' 'INFO' 'Not configured (driver/Windows default). Requires a WDDM 2.7+ GPU.')) }
    }
    $mpo = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' 'OverlayTestMode'
    if ($mpo -eq 5) { [void]$R.Add((New-Check 'GPU' 'Multi-Plane Overlay' 'INFO' 'Disabled (OverlayTestMode=5). Keep only if it fixed flicker/black screens for you.')) }
    else { [void]$R.Add((New-Check 'GPU' 'Multi-Plane Overlay' 'PASS' 'Windows default (enabled).')) }
    $gm = Get-RegValue 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled'
    if ($gm -eq 0) { [void]$R.Add((New-Check 'GPU' 'Game Mode' 'WARNING' 'Off. Game Mode deprioritises background work while a game is in the foreground.')) }
    else { [void]$R.Add((New-Check 'GPU' 'Game Mode' 'PASS' 'On.')) }
    $hvci = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity' 'Enabled'
    if ($hvci -eq 1) { [void]$R.Add((New-Check 'GPU' 'Memory Integrity (HVCI)' 'INFO' 'On. Microsoft documents a possible gaming performance cost; it is a security feature, so this tool reports it and never changes it.')) }

    # ---------- RAM
    Write-Log 'Checking memory configuration...'
    $mods = @(Get-CimInstance Win32_PhysicalMemory -ErrorAction SilentlyContinue)
    $slots = [int]((Get-CimInstance Win32_PhysicalMemoryArray -ErrorAction SilentlyContinue | Measure-Object MemoryDevices -Sum).Sum)
    $memType = if ($mods.Count) { [int]$mods[0].SMBIOSMemoryType } else { 0 }
    $typeName = switch ($memType) { 24 { 'DDR3' } 26 { 'DDR4' } 34 { 'DDR5' } 35 { 'LPDDR5' } 30 { 'LPDDR4' } 29 { 'LPDDR3' } default { 'DDR' } }
    [void]$R.Add((New-Check 'Memory' 'Installed' 'INFO' ("{0} GB {1} in {2} module(s), {3} slot(s) reported" -f $hw.TotalRamGB, $typeName, $mods.Count, $(if ($slots) { $slots } else { '?' }))))
    foreach ($m in $mods) {
        $slot = ("{0} {1}" -f "$($m.BankLabel)".Trim(), "$($m.DeviceLocator)".Trim()).Trim()
        $maker = "$($m.Manufacturer)".Trim()
        if ($maker -match '^(Unknown|Undefined|0+)$') { $maker = '' }
        $part = ("$maker $("$($m.PartNumber)".Trim())").Trim()
        [void]$R.Add((New-Check 'Memory' $slot 'INFO' ("{0:N0} GB | running {1} MT/s | rated {2} MT/s | {3}" -f ($m.Capacity / 1GB), $m.ConfiguredClockSpeed, $m.Speed, $part)))
    }
    if ($mods.Count -eq 1) {
        if ($laptop -and $slots -le 1) { [void]$R.Add((New-Check 'Memory' 'Channels' 'WARNING' 'Single module (soldered or one slot) - single-channel bandwidth. Not fixable in software.')) }
        else { [void]$R.Add((New-Check 'Memory' 'Channels' 'ACTION NEEDED' 'Single-channel: one module gives half the memory bandwidth (iGPUs and CPU-bound games suffer most). Add a matching second module in the slot pair your manual specifies (usually A2 + B2).')) }
    } elseif ($mods.Count -gt 1) {
        $letters = @()
        foreach ($m in $mods) {
            $txt = "$($m.BankLabel) $($m.DeviceLocator)"
            $mm = [regex]::Match($txt, '(?i)channel\s*-?\s*([A-H])\b|DIMM[_ ]?([A-H])\d')
            if ($mm.Success) { $letters += ($mm.Groups[1].Value + $mm.Groups[2].Value).ToUpper() }
        }
        $letters = @($letters | Select-Object -Unique)
        if ($letters.Count -ge 2) { [void]$R.Add((New-Check 'Memory' 'Channels' 'PASS' ("Multi-channel - modules on channels {0}." -f ($letters -join ', ')))) }
        elseif ($letters.Count -eq 1 -and $mods.Count -ge 2) { [void]$R.Add((New-Check 'Memory' 'Channels' 'WARNING' ("All modules report channel {0} - they may share one channel. Check slot placement in the motherboard manual." -f $letters[0]))) }
        else { [void]$R.Add((New-Check 'Memory' 'Channels' 'PASS' "$($mods.Count) modules installed - firmware does not label channels; verify slots per the manual.")) }
        $caps = @($mods | ForEach-Object { $_.Capacity } | Select-Object -Unique)
        if ($caps.Count -gt 1) { [void]$R.Add((New-Check 'Memory' 'Module match' 'WARNING' 'Mixed module sizes: part of the memory runs in single-channel "flex" mode.')) }
    }
    if ($mods.Count) {
        $cfg   = [int](($mods | Measure-Object ConfiguredClockSpeed -Minimum).Minimum)
        $rated = [int](($mods | Measure-Object Speed -Maximum).Maximum)
        $jedec = switch ($memType) { 24 { 1600 } 26 { 2666 } 34 { 4800 } default { 0 } }
        if ($laptop) { [void]$R.Add((New-Check 'Memory' 'XMP / EXPO' 'INFO' "Running $cfg MT/s. Laptops run the speed set by the manufacturer; XMP is normally not available.")) }
        elseif ($rated -gt $cfg + 50) { [void]$R.Add((New-Check 'Memory' 'XMP / EXPO' 'ACTION NEEDED' "Running $cfg MT/s but modules report $rated MT/s. Enable XMP / EXPO / DOCP in UEFI.")) }
        elseif ($jedec -and $cfg -le $jedec) { [void]$R.Add((New-Check 'Memory' 'XMP / EXPO' 'WARNING' "Running $cfg MT/s, a JEDEC baseline. If the kit's label shows a higher speed, XMP/EXPO is off. (Heuristic - Windows cannot read the XMP flag.)")) }
        else { [void]$R.Add((New-Check 'Memory' 'XMP / EXPO' 'PASS' "Running $cfg MT/s - above the JEDEC baseline, so a memory profile is likely active.")) }
    }
    $usedPct = 100 - ($os.FreePhysicalMemory / $os.TotalVisibleMemorySize * 100)
    $commitPct = 100 - ($os.FreeVirtualMemory / $os.TotalVirtualMemorySize * 100)
    $st = if ($usedPct -gt 90) { 'WARNING' } else { 'PASS' }
    [void]$R.Add((New-Check 'Memory' 'Usage now' $st ("{0:N0}% of RAM in use, commit charge {1:N0}% of limit." -f $usedPct, $commitPct)))

    $cs = Get-CimInstance Win32_ComputerSystem
    $pf = @(Get-CimInstance Win32_PageFileUsage -ErrorAction SilentlyContinue)
    if ($pf.Count -eq 0) { [void]$R.Add((New-Check 'Memory' 'Pagefile' 'WARNING' 'No pagefile. The commit limit equals physical RAM, so games and browsers can fail with out-of-memory errors even with free RAM.')) }
    else {
        $alloc = ($pf | Measure-Object AllocatedBaseSize -Sum).Sum
        $peak  = ($pf | Measure-Object PeakUsage -Sum).Sum
        $where = ($pf | ForEach-Object { $_.Name }) -join ', '
        if ($cs.AutomaticManagedPagefile) { [void]$R.Add((New-Check 'Memory' 'Pagefile' 'PASS' "System-managed: $where, $alloc MB allocated, peak use $peak MB.")) }
        elseif ($peak -ge 0.9 * $alloc) { [void]$R.Add((New-Check 'Memory' 'Pagefile' 'WARNING' "Manual size $alloc MB and peak use $peak MB is near the cap. Switch to system-managed.")) }
        else { [void]$R.Add((New-Check 'Memory' 'Pagefile' 'INFO' "Manual size $alloc MB on $where (peak $peak MB). System-managed is the safe default.")) }
    }

    # ---------- storage
    Write-Log 'Checking storage and TRIM...'
    $sysLetter = $env:SystemDrive.Substring(0, 1)
    $sysDisk = (Get-Partition -DriveLetter $sysLetter -ErrorAction SilentlyContinue | Select-Object -First 1).DiskNumber
    $anySsd = $false
    foreach ($d in @(Get-PhysicalDisk -ErrorAction SilentlyContinue)) {
        $bus = "$($d.BusType)"; $media = "$($d.MediaType)"
        $kind = if ($bus -eq 'NVMe') { 'NVMe SSD' } elseif ($media -eq 'SSD') { "$bus SSD" } elseif ($media -eq 'HDD') { "$bus HDD" } else { "$bus ($media)" }
        if ($bus -eq 'NVMe' -or $media -eq 'SSD') { $anySsd = $true }
        $isSys = ("$($d.DeviceId)" -eq "$sysDisk")
        $detail = "{0} | {1} | {2:N0} GB | health: {3}{4}" -f $d.FriendlyName, $kind, ($d.Size / 1GB), $d.HealthStatus, $(if ($isSys) { ' | Windows drive' } else { '' })
        $st = if ("$($d.HealthStatus)" -ne 'Healthy') { 'ACTION NEEDED' } else { 'PASS' }
        [void]$R.Add((New-Check 'Storage' "Disk $($d.DeviceId)" $st $detail))
        if ($isSys -and $media -eq 'HDD') { [void]$R.Add((New-Check 'Storage' 'Windows on HDD' 'ACTION NEEDED' 'Windows is on a spinning disk - the biggest cause of slow boots and stutter. An SSD is the single most effective upgrade.')) }
    }
    $trim = fsutil behavior query DisableDeleteNotify 2>$null | Out-String
    $tm = [regex]::Match($trim, 'NTFS DisableDeleteNotify\s*=\s*(\d)')
    if ($tm.Success) {
        if ($tm.Groups[1].Value -eq '0') { [void]$R.Add((New-Check 'Storage' 'TRIM' 'PASS' 'Enabled for NTFS.')) }
        elseif ($anySsd) { [void]$R.Add((New-Check 'Storage' 'TRIM' 'ACTION NEEDED' 'Disabled for NTFS - SSD write performance degrades over time. Fixable on the Performance page.')) }
        else { [void]$R.Add((New-Check 'Storage' 'TRIM' 'INFO' 'Disabled, but no SSD detected.')) }
    }
    $ld = Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='$($env:SystemDrive)'" -ErrorAction SilentlyContinue
    if ($ld -and $ld.Size) {
        $free = $ld.FreeSpace / $ld.Size * 100
        $st = if ($free -lt 10) { 'ACTION NEEDED' } elseif ($free -lt 15) { 'WARNING' } else { 'PASS' }
        [void]$R.Add((New-Check 'Storage' "Free space $($env:SystemDrive)" $st ("{0} free of {1} ({2:N0}%)." -f (Format-Bytes $ld.FreeSpace), (Format-Bytes $ld.Size), $free)))
    }

    # ---------- network
    Write-Log 'Checking network adapters...'
    foreach ($a in $hw.Adapters) {
        if ($a.Status -ne 'Up') { [void]$R.Add((New-Check 'Network' $a.Name 'INFO' "$($a.Description) | $($a.Kind) | $($a.Status)")); continue }
        $st = 'PASS'; $note = ''
        if ($a.Kind -eq 'Ethernet' -and $a.Speed -match '^(10|100) Mbps') { $st = 'WARNING'; $note = ' - linked below 1 Gbps: check the cable (Cat5e or better) and the port.' }
        [void]$R.Add((New-Check 'Network' $a.Name $st ("{0} | {1} | {2}{3}" -f $a.Description, $a.Kind, $a.Speed, $note)))
    }
    $wl = netsh wlan show interfaces 2>$null | Out-String
    $sig = [regex]::Match($wl, '(\d{1,3})\s*%')
    if ($sig.Success) {
        $s = [int]$sig.Groups[1].Value
        $radio = [regex]::Match($wl, '802\.11\w+').Value
        if ($s -lt 60) { [void]$R.Add((New-Check 'Network' 'Wi-Fi signal' 'WARNING' "$s% ($radio). Weak signal causes retransmits = jitter and loss. Move closer, use 5/6 GHz, or use Ethernet.")) }
        else { [void]$R.Add((New-Check 'Network' 'Wi-Fi signal' 'PASS' "$s% ($radio).")) }
    }

    $counts = @{}
    foreach ($x in $R) { $counts[$x.Status] = 1 + [int]$counts[$x.Status] }
    Write-Log ("Audit complete: {0} pass, {1} warning, {2} action needed." -f [int]$counts['PASS'], [int]$counts['WARNING'], [int]$counts['ACTION NEEDED']) 'OK'
    return @{ Results = @($R); HW = $hw }
}

function Invoke-IntegrityTool {
    param([ValidateSet('DISM','SFC')][string]$Tool)
    if ($Tool -eq 'DISM') { $file = "$env:SystemRoot\System32\Dism.exe"; $arg = '/Online /Cleanup-Image /RestoreHealth'; $uni = $false }
    else                  { $file = "$env:SystemRoot\System32\sfc.exe";  $arg = '/scannow';                              $uni = $true }
    Write-Log "Running $([IO.Path]::GetFileName($file)) $arg"
    Send-Progress 0 "$Tool starting..."
    $psi = New-Object Diagnostics.ProcessStartInfo($file, $arg)
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.CreateNoWindow = $true
    if ($uni) { $psi.StandardOutputEncoding = [Text.Encoding]::Unicode }
    $p = [Diagnostics.Process]::Start($psi)
    $lastPct = -1
    while ($null -ne ($line = $p.StandardOutput.ReadLine())) {
        $line = ($line -replace "`0", '').Trim()
        if (-not $line) { continue }
        $m = [regex]::Match($line, '(\d{1,3})(?:[\.,]\d)?\s*%')
        if ($m.Success -and $line.Length -lt 80) {
            $pct = [int]$m.Groups[1].Value
            if ($pct -ne $lastPct) { $lastPct = $pct; Send-Progress $pct "$Tool  $pct%" }
            continue
        }
        Write-Log $line
    }
    $p.WaitForExit()
    $code = $p.ExitCode
    Send-Progress 100 "$Tool finished (exit code $code)"
    if ($code -eq 0) { Write-Log "$Tool finished successfully." 'OK' } else { Write-Log "$Tool exited with code $code - read the output above (CBS log: %WINDIR%\Logs\CBS\CBS.log)." 'WARN' }
    return $code
}

# ============================================================ TAB 2 - performance
function Enable-UltimatePlan {
    $ult = 'e9a42b02-d5df-448d-aa00-03f14749eb61'
    $current = Get-ActiveSchemeGuid
    $list = (powercfg /l | Out-String).ToLower()
    $target = $null
    if ($list -match $ult) { $target = $ult }
    else {
        $prev = @(Read-Journal | Where-Object { $_.Type -eq 'PowerSchemeCreated' }) | Select-Object -Last 1
        if ($prev -and $list -match [regex]::Escape($prev.Scheme)) { $target = $prev.Scheme }
        else {
            $out = powercfg -duplicatescheme $ult 2>&1 | Out-String
            $target = [regex]::Match($out, $GuidRx).Value.ToLower()
            if (-not $target) { throw "Windows refused to create the Ultimate Performance plan ($($out.Trim())). Modern Standby (S0) systems only expose Balanced." }
            $null = Add-JournalEntry @{ Id = "PwrNew|$target"; Type = 'PowerSchemeCreated'; Scheme = $target; Description = "Created power plan $target" }
            Write-Log "  created Ultimate Performance plan $target" 'OK'
        }
    }
    if ($current -eq $target) { Write-Log '  Ultimate Performance is already active.'; return }
    $null = Add-JournalEntry @{ Id = 'PwrActive'; Type = 'PowerScheme'; Original = $current; Description = "Active power plan (was $current)" }
    $out = powercfg /setactive $target 2>&1 | Out-String
    if ((Get-ActiveSchemeGuid) -ne $target) { throw "Could not activate the plan: $($out.Trim())" }
    Write-Log '  Ultimate Performance plan active.' 'OK'
}

function Invoke-Optimizations {
    param([string[]]$Options, $HW)
    if (-not (Initialize-SafetyNet 'Performance optimizations')) { return @{ Applied = 0; Reboot = $false } }
    $reboot = $false; $done = 0
    $names = @{
        UltimatePlan = 'Ultimate Performance power plan'; LaptopBalanced = 'Balanced plan with AC-only tuning'; Unpark = 'Disable core parking on AC'
        ProcMax = 'Max processor state 100% on AC'; PrioritySep = 'Foreground priority separation'; GameMode = 'Game Mode'; Hags = 'Hardware-accelerated GPU scheduling'
        Trim = 'TRIM'; Mpo = 'Disable Multi-Plane Overlay'; NvMsi = 'NVIDIA MSI interrupt mode'; NvTelemetry = 'NVIDIA telemetry'; AmdUlps = 'AMD ULPS'
        AmdShader = 'AMD shader cache'; PowerThrottle = 'Power throttling'; Telemetry = 'Windows telemetry'; GameDvr = 'Game DVR background recording'; BgApps = 'Background UWP apps'
    }
    foreach ($o in $Options) {
        Write-Log ("> " + $names[$o])
        try {
            switch ($o) {
                'UltimatePlan' { Enable-UltimatePlan }
                'LaptopBalanced' {
                    $bal = '381b4222-f694-41f0-9685-ff5bb260df2e'
                    $cur = Get-ActiveSchemeGuid
                    if ($cur -ne $bal) {
                        $null = Add-JournalEntry @{ Id = 'PwrActive'; Type = 'PowerScheme'; Original = $cur; Description = "Active power plan (was $cur)" }
                        $null = & powercfg /setactive $bal
                        Write-Log '  Balanced plan active.' 'OK'
                    }
                    Set-PowerValue SUB_PROCESSOR PROCTHROTTLEMAX -AC 100 -Description 'Max processor state (AC)'
                    Set-PowerValue SUB_PROCESSOR PERFBOOSTMODE -AC 2 -Description 'Boost mode Aggressive (AC)'
                    Write-Log '  Battery (DC) values left at Windows defaults.'
                }
                'Unpark'      { Set-PowerValue SUB_PROCESSOR CPMINCORES -AC 100 -Description 'Min unparked cores (AC)' }
                'ProcMax'     { Set-PowerValue SUB_PROCESSOR PROCTHROTTLEMAX -AC 100 -Description 'Max processor state (AC)' }
                'PrioritySep' { Set-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\PriorityControl' 'Win32PrioritySeparation' 38 -Description 'Win32PrioritySeparation (0x26: short, variable quanta, 3:1 foreground boost)' }
                'GameMode' {
                    Set-RegValue 'HKCU:\Software\Microsoft\GameBar' 'AutoGameModeEnabled' 1 -Description 'Game Mode on'
                    Set-RegValue 'HKCU:\Software\Microsoft\GameBar' 'AllowAutoGameMode' 1 -Description 'Game Mode allowed'
                }
                'Hags' { Set-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\GraphicsDrivers' 'HwSchMode' 2 -Description 'HAGS on'; $reboot = $true }
                'Trim' {
                    $q = [regex]::Match((fsutil behavior query DisableDeleteNotify 2>$null | Out-String), 'NTFS DisableDeleteNotify\s*=\s*(\d)')
                    if ($q.Success -and $q.Groups[1].Value -eq '0') { Write-Log '  TRIM already enabled.' }
                    else {
                        $orig = if ($q.Success) { $q.Groups[1].Value } else { '0' }
                        $null = Add-JournalEntry @{ Id = 'Trim'; Type = 'Trim'; Original = $orig; Description = 'NTFS TRIM (DisableDeleteNotify)' }
                        $null = & fsutil behavior set DisableDeleteNotify NTFS 0
                        Write-Log '  TRIM enabled for NTFS.' 'OK'
                    }
                }
                'Mpo' { Set-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows\Dwm' 'OverlayTestMode' 5 -Description 'MPO disabled (OverlayTestMode=5)'; $reboot = $true }
                'NvMsi' {
                    foreach ($g in @($HW.GPUs | Where-Object { $_.Vendor -eq 'NVIDIA' -and $_.PnpId })) {
                        $p = "HKLM:\SYSTEM\CurrentControlSet\Enum\$($g.PnpId)\Device Parameters\Interrupt Management\MessageSignaledInterruptProperties"
                        if ((Get-RegValue $p 'MSISupported') -eq 1) { Write-Log "  $($g.Name): already in MSI mode."; continue }
                        Set-RegValue $p 'MSISupported' 1 -Description "MSI mode for $($g.Name)"
                        $reboot = $true
                    }
                }
                'NvTelemetry' {
                    $hit = $false
                    if (Get-Service -Name 'NvTelemetryContainer' -ErrorAction SilentlyContinue) { $hit = $true; $null = Set-ServiceStartJournaled 'NvTelemetryContainer' 'Disabled' 'NVIDIA Telemetry Container service' }
                    foreach ($t in @(Get-ScheduledTask -TaskName 'NvTmRep*', 'NvTmMon*' -ErrorAction SilentlyContinue)) {
                        if ("$($t.State)" -ne 'Disabled') { $hit = $true; Disable-TaskJournaled $t }
                    }
                    if (-not $hit) { Write-Log '  No NVIDIA telemetry service or tasks present (current drivers no longer install them) - nothing to do.' }
                }
                'AmdUlps' {
                    $any = $false
                    foreach ($g in @($HW.GPUs | Where-Object { $_.Vendor -eq 'AMD' -and $_.ClassKey })) {
                        $p = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($g.ClassKey)"
                        $v = Get-RegValue $p 'EnableUlps'
                        if ($null -eq $v) { Write-Log "  $($g.Name): driver does not use ULPS (no EnableUlps value) - skipped."; continue }
                        if ($v -eq 0) { Write-Log "  $($g.Name): ULPS already off."; continue }
                        Set-RegValue $p 'EnableUlps' 0 -Description "ULPS off for $($g.Name)"; $any = $true
                    }
                    if ($any) { $reboot = $true }
                }
                'AmdShader' {
                    foreach ($g in @($HW.GPUs | Where-Object { $_.Vendor -eq 'AMD' -and $_.ClassKey })) {
                        $p = "HKLM:\SYSTEM\CurrentControlSet\Control\Class\$($g.ClassKey)\UMD"
                        $v = Get-RegValue $p 'ShaderCache'
                        if ($null -eq $v) { Write-Log "  $($g.Name): no ShaderCache override - driver default (AMD Optimized) is in effect." ; continue }
                        if ($v -is [byte[]] -and $v.Length -ge 1 -and $v[0] -eq 0x32) { Write-Log "  $($g.Name): shader cache already AMD Optimized."; continue }
                        Set-RegValue $p 'ShaderCache' ([byte[]](0x32, 0x00)) -Type Binary -Description "Shader cache = AMD Optimized for $($g.Name)"
                    }
                }
                'PowerThrottle' { Set-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Power\PowerThrottling' 'PowerThrottlingOff' 1 -Description 'Power throttling off (Group Policy equivalent)' }
                'Telemetry' {
                    Set-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 1 -Description 'Diagnostic data = Required (policy)'
                    $null = Set-ServiceStartJournaled 'DiagTrack' 'Disabled' 'Connected User Experiences and Telemetry'
                    Write-Log '  Windows Update, Defender and the Store do not depend on DiagTrack.'
                }
                'GameDvr' {
                    Set-RegValue 'HKCU:\System\GameConfigStore' 'GameDVR_Enabled' 0 -Description 'Game DVR background recording off'
                    Set-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\GameDVR' 'AppCaptureEnabled' 0 -Description 'Background capture off'
                    Write-Log '  Game Bar itself and manual screenshots/recording keep working.'
                }
                'BgApps' {
                    Set-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\BackgroundAccessApplications' 'GlobalUserDisabled' 1 -Description 'Background Store apps off (per user)'
                    Set-RegValue 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Search' 'BackgroundAppGlobalToggle' 0 -Description 'Background app toggle off'
                    Write-Log '  Store updates are unaffected; UWP apps (e.g. Phone Link) stop notifying while closed.'
                }
            }
            $done++
        } catch {
            Write-Log ("  failed: {0}" -f $_.Exception.Message) 'ERROR'
        }
    }
    Write-Log ("Done: {0} of {1} items applied." -f $done, $Options.Count) 'OK'
    if ($reboot) { Write-Log 'Restart Windows to finish (GPU scheduling / MSI / MPO / ULPS are read at boot).' 'WARN' }
    return @{ Applied = $done; Reboot = $reboot }
}

# ============================================================ TAB 3 - network
function Get-PickedValue {
    param($Prop, [string[]]$Prefer)
    $d = @($Prop.ValidDisplayValues); $r = @($Prop.ValidRegistryValues)
    foreach ($p in $Prefer) { for ($i = 0; $i -lt $d.Count; $i++) { if ($d[$i] -match $p -and $i -lt $r.Count) { return @{ Reg = "$($r[$i])"; Display = "$($d[$i])" } } } }
    return $null
}
function Set-AdapterPropJournaled {
    param([string]$Adapter, $Prop, [string]$RegValue, [string]$Display, [string]$Why)
    $cur = @($Prop.RegistryValue)
    if ($cur.Count -eq 1 -and "$($cur[0])" -eq $RegValue) { Write-Log "  $($Prop.DisplayName): already $($Prop.DisplayValue)"; return $false }
    $null = Add-JournalEntry @{ Id = "NetProp|$Adapter|$($Prop.RegistryKeyword)"; Type = 'NetAdapterProperty'; Adapter = $Adapter; Keyword = $Prop.RegistryKeyword; Original = [string[]]$cur; Description = "$Adapter : $($Prop.DisplayName)" }
    Set-NetAdapterAdvancedProperty -Name $Adapter -RegistryKeyword $Prop.RegistryKeyword -RegistryValue $RegValue -NoRestart -ErrorAction Stop
    Write-Log ("  {0}: {1} -> {2}   ({3})" -f $Prop.DisplayName, $Prop.DisplayValue, $Display, $Why) 'OK'
    return $true
}

function Invoke-AdapterTuning {
    param([string[]]$Options, [double]$RamGB)
    if (-not (Initialize-SafetyNet 'Network adapter tuning')) { return }
    $adapters = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { "$($_.Status)" -ne 'Disabled' })
    if (-not $adapters.Count) { Write-Log 'No physical network adapters found.' 'WARN'; return }
    foreach ($a in $adapters) {
        $wifi = ($a.NdisPhysicalMedium -eq 9) -or ("$($a.PhysicalMediaType)" -match '802\.11') -or ($a.InterfaceDescription -match 'Wi-?Fi|Wireless|WLAN|802\.11')
        Write-Log ("> {0}  ({1})" -f $a.Name, $a.InterfaceDescription)
        $props = @(Get-NetAdapterAdvancedProperty -Name $a.Name -ErrorAction SilentlyContinue)
        $changed = $false
        $rules = New-Object System.Collections.ArrayList
        if ($wifi -and $Options -contains 'Roam')       { [void]$rules.Add([pscustomobject]@{ Match = '^Roaming Aggressiveness|^Roaming Sensitivity|^Roam Tendency'; Prefer = @('Medium.?Low', 'Lowest', '^Low'); Why = 'fewer background scans for another AP mid-session' }) }
        if ($wifi -and $Options -contains 'Throughput') { [void]$rules.Add([pscustomobject]@{ Match = '^Throughput Booster'; Prefer = @('^Enabled$', '^On$'); Why = 'keeps airtime for this client' }) }
        if ($wifi -and $Options -contains 'WifiPs')     {
            [void]$rules.Add([pscustomobject]@{ Match = '^MIMO Power Save'; Prefer = @('No SMPS', '^Disabled$'); Why = 'all spatial streams stay awake' })
            [void]$rules.Add([pscustomobject]@{ Match = 'Selective Suspend|^Power Saving Mode$|802\.11 Power Save'; Prefer = @('^Disabled$', '^Off$'); Why = 'radio does not doze between packets' })
        }
        if (-not $wifi -and $Options -contains 'Eee')   { [void]$rules.Add([pscustomobject]@{ Match = 'Energy.?Efficient Ethernet|^EEE$|Advanced EEE|Green Ethernet|Gigabit Lite|^Power Saving Mode$|Ultra Low Power|System Idle Power Saver|Selective Suspend'; Prefer = @('^Disabled$', '^Off$'); Why = 'link does not sleep between packets' }) }
        if ($Options -contains 'Coalesce')              { [void]$rules.Add([pscustomobject]@{ Match = '^Packet Coalescing'; Prefer = @('^Disabled$', '^Off$'); Why = 'packets delivered immediately instead of batched' }) }

        foreach ($rule in $rules) {
            foreach ($p in @($props | Where-Object { $_.DisplayName -match $rule.Match })) {
                $v = Get-PickedValue $p $rule.Prefer
                if (-not $v) { continue }
                try { if (Set-AdapterPropJournaled $a.Name $p $v.Reg $v.Display $rule.Why) { $changed = $true } }
                catch { Write-Log "  $($p.DisplayName): $($_.Exception.Message)" 'ERROR' }
            }
        }

        if ($Options -contains 'Buffers') {
            # Windows reports slightly less than the installed RAM (16 GB shows as ~15.9), hence 15 / 7.5.
            $target = if ($RamGB -ge 15) { 2048 } elseif ($RamGB -ge 7.5) { 1024 } else { 0 }
            if ($target -eq 0) { Write-Log '  buffers: under 8 GB RAM - left at driver default.' }
            foreach ($pat in '^Receive Buffers|^Receive Descriptors', '^Transmit Buffers|^Transmit Descriptors') {
                if ($target -eq 0) { break }
                foreach ($p in @($props | Where-Object { $_.DisplayName -match $pat })) {
                    $cur = 0; [void][int]::TryParse("$(@($p.RegistryValue)[0])", [ref]$cur)
                    $new = $null
                    $regVals = @($p.ValidRegistryValues | ForEach-Object { $n = 0; if ([int]::TryParse("$_", [ref]$n)) { $n } })
                    if ($regVals.Count) { $new = ($regVals | Where-Object { $_ -le $target } | Measure-Object -Maximum).Maximum }
                    elseif ($p.NumericParameterMaxValue -gt 0) {
                        $min = [int]$p.NumericParameterMinValue; $max = [int]$p.NumericParameterMaxValue; $step = [int]$p.NumericParameterStepValue
                        $new = [Math]::Min($target, $max)
                        if ($step -gt 0) { $new = $min + [Math]::Floor(($new - $min) / $step) * $step }
                    }
                    if ($new -and $new -gt $cur) {
                        try { if (Set-AdapterPropJournaled $a.Name $p ("{0}" -f [int]$new) ("{0}" -f [int]$new) "sized for $RamGB GB RAM") { $changed = $true } }
                        catch { Write-Log "  $($p.DisplayName): $($_.Exception.Message)" 'ERROR' }
                    } elseif ($new) { Write-Log "  $($p.DisplayName): $cur already >= $([int]$new)" }
                }
            }
        }

        if (($wifi -and $Options -contains 'WifiPs') -or (-not $wifi -and $Options -contains 'Eee')) {
            $pm = Get-NetAdapterPowerManagement -Name $a.Name -ErrorAction SilentlyContinue
            if ($pm -and "$($pm.AllowComputerToTurnOffDevice)" -eq 'Enabled') {
                try {
                    $null = Add-JournalEntry @{ Id = "NetPM|$($a.Name)"; Type = 'NetAdapterPM'; Adapter = $a.Name; Original = 'Enabled'; Description = "$($a.Name) : allow Windows to turn off device" }
                    Set-NetAdapterPowerManagement -Name $a.Name -AllowComputerToTurnOffDevice Disabled -NoRestart -ErrorAction Stop
                    Write-Log '  "Allow the computer to turn off this device": off' 'OK'
                    $changed = $true
                } catch { Write-Log "  power management: $($_.Exception.Message)" 'ERROR' }
            }
        }

        if ($changed) {
            Write-Log '  restarting adapter to apply - the connection drops for a few seconds' 'WARN'
            Restart-NetAdapter -Name $a.Name -Confirm:$false -ErrorAction SilentlyContinue
        } else { Write-Log '  nothing to change (already optimal, or this driver does not expose the setting).' }
    }
    if ($Options -contains 'WifiPs') {
        Set-PowerValue '19cbb8fa-5279-450e-9fac-8a3d5fedd0c1' '12bbebe6-58d6-4636-95bb-3217ef867c1a' -AC 0 -Description 'Wireless adapter power saving = Maximum Performance (AC)'
    }
    Write-Log 'Adapter tuning finished.' 'OK'
}

function Invoke-TcpTuning {
    param([string[]]$Options)
    if (-not (Initialize-SafetyNet 'TCP/IP tuning')) { return }
    $ts = Get-NetTCPSetting -SettingName Internet -ErrorAction SilentlyContinue
    if ($Options -contains 'AutoTune') {
        $orig = if ($ts) { "$($ts.AutoTuningLevelLocal)".ToLower() } else { 'normal' }
        if ($orig -eq 'normal') { Write-Log 'Receive window auto-tuning: already normal.' }
        else {
            $null = Add-JournalEntry @{ Id = 'Tcp|autotuninglevel'; Type = 'TcpGlobal'; Param = 'autotuninglevel'; Original = $orig; Description = "TCP receive window auto-tuning (was $orig)" }
            $o = netsh int tcp set global autotuninglevel=normal 2>&1 | Out-String
            Write-Log "Receive window auto-tuning: $orig -> normal  $($o.Trim())" 'OK'
        }
    }
    if ($Options -contains 'Ecn') {
        $orig = if ($ts) { "$($ts.EcnCapability)".ToLower() } else { 'disabled' }
        if ($orig -eq 'enabled') { Write-Log 'ECN: already enabled.' }
        else {
            $null = Add-JournalEntry @{ Id = 'Tcp|ecncapability'; Type = 'TcpGlobal'; Param = 'ecncapability'; Original = $orig; Description = "TCP ECN capability (was $orig)" }
            $o = netsh int tcp set global ecncapability=enabled 2>&1 | Out-String
            Write-Log "ECN: $orig -> enabled  $($o.Trim())" 'OK'
        }
    }
    if ($Options -contains 'Rss') {
        $off = Get-NetOffloadGlobalSetting -ErrorAction SilentlyContinue
        $orig = "$($off.ReceiveSideScaling)"
        if ($orig -eq 'Enabled') { Write-Log 'Receive Side Scaling: already enabled.' }
        else {
            $null = Add-JournalEntry @{ Id = 'Offload|RSS'; Type = 'OffloadRss'; Original = $orig; Description = "Receive Side Scaling (was $orig)" }
            Set-NetOffloadGlobalSetting -ReceiveSideScaling Enabled -ErrorAction Stop
            Write-Log "Receive Side Scaling: $orig -> Enabled" 'OK'
        }
    }
    Write-Log 'TCP Chimney Offload: skipped on purpose - Microsoft deprecated it and it does nothing on Windows 10/11.'
    Write-Log 'TCP/IP tuning finished.' 'OK'
}

function Get-DnsProviders {
    @(
        [pscustomobject]@{ Name = 'Cloudflare'; Primary = '1.1.1.1'; Secondary = '1.0.0.1' }
        [pscustomobject]@{ Name = 'Google';     Primary = '8.8.8.8'; Secondary = '8.8.4.4' }
        [pscustomobject]@{ Name = 'Quad9';      Primary = '9.9.9.9'; Secondary = '149.112.112.112' }
    )
}
function Get-CurrentDnsServers {
    $up = @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { "$($_.Status)" -eq 'Up' })
    if (-not $up.Count) { return @() }
    return @(Get-DnsClientServerAddress -AddressFamily IPv4 -InterfaceIndex ($up | ForEach-Object { $_.ifIndex }) -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses } | Select-Object -Unique)
}
function Invoke-DnsBenchmark {
    param([object[]]$Entries, [bool]$Apply)
    $domains = 'google.com', 'microsoft.com', 'cloudflare.com', 'amazon.com', 'wikipedia.org', 'github.com', 'youtube.com', 'steampowered.com'
    $results = New-Object System.Collections.ArrayList
    Write-Log ("Benchmarking {0} resolvers: 4 ICMP pings + {1} DNS queries each..." -f $Entries.Count, ($domains.Count * 2))
    for ($i = 0; $i -lt $Entries.Count; $i++) {
        $e = $Entries[$i]
        Send-UI 'dnsrow' @{ Index = $i; Status = 'testing' }
        $pinger = New-Object Net.NetworkInformation.Ping
        $pt = @()
        for ($k = 0; $k -lt 4; $k++) { try { $r = $pinger.Send($e.Primary, 1000); if ($r.Status -eq 'Success') { $pt += [double]$r.RoundtripTime } } catch { } }
        $ping = if ($pt.Count) { [Math]::Round(($pt | Measure-Object -Average).Average, 1) } else { $null }
        Send-UI 'dnsrow' @{ Index = $i; Ping = $(if ($null -ne $ping) { "$ping ms" } else { 'blocked' }) }
        $qt = New-Object System.Collections.ArrayList; $fail = 0
        foreach ($round in 1..2) {
            foreach ($d in $domains) {
                $sw = [Diagnostics.Stopwatch]::StartNew()
                try { Resolve-DnsName -Name $d -Server $e.Primary -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop | Out-Null; $sw.Stop(); [void]$qt.Add($sw.Elapsed.TotalMilliseconds) }
                catch { $fail++ }
            }
            if ($qt.Count) { $s = @($qt | Sort-Object); Send-UI 'dnsrow' @{ Index = $i; Query = ('{0:N1} ms' -f $s[[int][Math]::Floor($s.Count / 2)]) } }
        }
        $median = $null
        if ($qt.Count) { $s = @($qt | Sort-Object); $median = [Math]::Round($s[[int][Math]::Floor($s.Count / 2)], 1) }
        $status = if ($null -eq $median) { 'no answer' } elseif ($fail) { "$fail failed" } else { 'ok' }
        Send-UI 'dnsrow' @{ Index = $i; Query = $(if ($null -ne $median) { "$median ms" } else { '-' }); Status = $status }
        [void]$results.Add([pscustomobject]@{ Index = $i; Name = $e.Name; Primary = $e.Primary; Secondary = $e.Secondary; Ping = $ping; Median = $median; Fail = $fail; Public = [bool]$e.Public })
        Write-Log ("  {0,-18} {1,-16} ping {2,8}   DNS median {3,8}   {4}" -f $e.Name, $e.Primary, $(if ($null -ne $ping) { "$ping ms" } else { 'n/a' }), $(if ($null -ne $median) { "$median ms" } else { 'n/a' }), $status)
    }
    $best = $results | Where-Object { $_.Public -and $null -ne $_.Median -and $_.Fail -le 2 } | Sort-Object Median, Ping | Select-Object -First 1
    if (-not $best) { Write-Log 'No public resolver answered reliably - nothing applied.' 'WARN'; return @($results) }
    Send-UI 'dnsrow' @{ Index = $best.Index; Status = 'fastest' }
    Write-Log ("Fastest: {0} ({1} ms median)." -f $best.Name, $best.Median) 'OK'
    $cur = @(Get-CurrentDnsServers)
    $curRow = $results | Where-Object { -not $_.Public } | Select-Object -First 1
    if ($curRow -and $null -ne $curRow.Median -and $curRow.Median -le $best.Median) {
        Write-Log ("Your current resolver ({0}) is already as fast or faster - keeping it." -f $curRow.Primary) 'OK'
        return @($results)
    }
    if ($Apply) {
        if ($cur.Count -and $cur[0] -eq $best.Primary) { Write-Log "$($best.Name) is already your DNS." }
        else { Set-SystemDns -Primary $best.Primary -Secondary $best.Secondary -Label $best.Name }
    } else { Write-Log 'Auto-apply is off - DNS left unchanged.' }
    return @($results)
}
function Set-SystemDns {
    param([string]$Primary, [string]$Secondary, [string]$Label)
    if (-not (Initialize-SafetyNet 'DNS change')) { return }
    foreach ($a in @(Get-NetAdapter -Physical -ErrorAction SilentlyContinue | Where-Object { "$($_.Status)" -eq 'Up' })) {
        $key = "HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\$($a.InterfaceGuid)"
        Backup-RegistryKey $key
        $ns = "$(Get-RegValue $key 'NameServer')".Trim()
        $orig = if ($ns) { @($ns -split '[ ,]+' | Where-Object { $_ }) } else { @('DHCP') }
        $null = Add-JournalEntry @{ Id = "DNS|$($a.InterfaceGuid)"; Type = 'DNS'; Adapter = $a.Name; Original = [string[]]$orig; Description = "$($a.Name) : IPv4 DNS (was $($orig -join ', '))" }
        Set-DnsClientServerAddress -InterfaceIndex $a.ifIndex -ServerAddresses @($Primary, $Secondary) -ErrorAction Stop
        Write-Log ("{0}: IPv4 DNS -> {1}, {2} ({3})" -f $a.Name, $Primary, $Secondary, $Label) 'OK'
    }
    Clear-DnsClientCache -ErrorAction SilentlyContinue
    Write-Log 'IPv6 DNS (if your router hands one out) is left as-is.'
}

# ============================================================ TAB 4 - cleanup
function Get-CleanupTargets {
    $l = $env:LOCALAPPDATA
    @(
        [pscustomobject]@{ Key = 'WinTemp';     Name = 'Windows temp';                 Default = $true;  Paths = @("$env:SystemRoot\Temp");                                    Note = 'Installer and service leftovers. Files in use are skipped.' }
        [pscustomobject]@{ Key = 'UserTemp';    Name = 'User temp';                    Default = $true;  Paths = @([IO.Path]::GetTempPath());                                  Note = '%TEMP% of this account. Files in use are skipped.' }
        [pscustomobject]@{ Key = 'DeliveryOpt'; Name = 'Delivery Optimization cache';  Default = $true;  Paths = @("$env:SystemRoot\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache"); Note = 'Peer-to-peer update cache, cleared through the Delete-DeliveryOptimizationCache cmdlet.' }
        [pscustomobject]@{ Key = 'WUDownload';  Name = 'Windows Update downloads';     Default = $true;  Paths = @("$env:SystemRoot\SoftwareDistribution\Download");          Note = 'Payloads of already-installed updates. Update services are stopped and restarted around the cleanup.' }
        [pscustomobject]@{ Key = 'WER';         Name = 'Error reports';                Default = $true;  Paths = @("$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue"); Note = 'Archived and queued crash reports.' }
        [pscustomobject]@{ Key = 'Shader';      Name = 'DirectX / GPU shader caches';  Default = $false; Paths = @("$l\D3DSCache", "$l\NVIDIA\DXCache", "$l\NVIDIA\GLCache", "$l\AMD\DxCache", "$l\AMD\DxcCache", "$l\AMD\VkCache", "$l\Intel\ShaderCache"); Note = 'Games rebuild these on next launch (brief stutter). Worth it after a driver update or shader corruption.' }
        [pscustomobject]@{ Key = 'Prefetch';    Name = 'Prefetch';                     Default = $false; Paths = @("$env:SystemRoot\Prefetch");                                Note = 'Not junk - Windows uses it to launch apps faster and rebuilds it. Clear only when troubleshooting.' }
    )
}
function Measure-CleanupTargets {
    $out = @{}
    foreach ($t in Get-CleanupTargets) {
        $sum = 0L
        foreach ($p in $t.Paths) { $sum += [UO.FileOps]::GetSize($p) }
        $out[$t.Key] = $sum
        Send-UI 'cleansize' @{ Key = $t.Key; Size = (Format-Bytes $sum) }
    }
    Write-Log ("Reclaimable now: {0}" -f (Format-Bytes (($out.Values | Measure-Object -Sum).Sum))) 'OK'
    return $out
}
function Invoke-Cleanup {
    param([string[]]$Keys)
    $total = 0L
    foreach ($t in @(Get-CleanupTargets | Where-Object { $Keys -contains $_.Key })) {
        $freed = 0L; $skipped = 0L
        try {
            switch ($t.Key) {
                'DeliveryOpt' {
                    $before = 0L; foreach ($p in $t.Paths) { $before += [UO.FileOps]::GetSize($p) }
                    try { Delete-DeliveryOptimizationCache -Force -ErrorAction Stop }
                    catch { foreach ($p in $t.Paths) { $r = [UO.FileOps]::DeleteContents($p); $skipped += $r[2] } }
                    $after = 0L; foreach ($p in $t.Paths) { $after += [UO.FileOps]::GetSize($p) }
                    $freed = [Math]::Max([long]0, [long]($before - $after))
                }
                'WUDownload' {
                    $svcs = 'wuauserv', 'bits'
                    $wasRunning = @($svcs | Where-Object { "$((Get-Service $_ -ErrorAction SilentlyContinue).Status)" -eq 'Running' })
                    Stop-Service -Name $svcs -Force -ErrorAction SilentlyContinue
                    try { foreach ($p in $t.Paths) { $r = [UO.FileOps]::DeleteContents($p); $freed += $r[0]; $skipped += $r[2] } }
                    finally { foreach ($s in $wasRunning) { Start-Service -Name $s -ErrorAction SilentlyContinue } }
                }
                default { foreach ($p in $t.Paths) { $r = [UO.FileOps]::DeleteContents($p); $freed += $r[0]; $skipped += $r[2] } }
            }
            $total += $freed
            $msg = "{0}: freed {1}" -f $t.Name, (Format-Bytes $freed)
            if ($skipped) { $msg += " ($skipped file(s) in use, skipped)" }
            Write-Log $msg 'OK'
        } catch { Write-Log "$($t.Name): $($_.Exception.Message)" 'ERROR' }
        $left = 0L; foreach ($p in $t.Paths) { $left += [UO.FileOps]::GetSize($p) }
        Send-UI 'cleansize' @{ Key = $t.Key; Size = (Format-Bytes $left) }
    }
    Write-Log ("Total freed: {0}" -f (Format-Bytes $total)) 'OK'
    return $total
}

function Get-BloatCatalog {
    [ordered]@{
        'Microsoft.BingNews' = 'Microsoft News'; 'Microsoft.BingWeather' = 'Weather'; 'Microsoft.BingSearch' = 'Bing Search'; 'Microsoft.BingFinance' = 'Money'; 'Microsoft.BingSports' = 'Sports'
        'Microsoft.GetHelp' = 'Get Help'; 'Microsoft.Getstarted' = 'Tips'; 'Microsoft.MicrosoftSolitaireCollection' = 'Solitaire Collection'; 'Microsoft.MicrosoftOfficeHub' = 'Microsoft 365 (Office) hub'
        'Microsoft.People' = 'People'; 'Microsoft.WindowsFeedbackHub' = 'Feedback Hub'; 'Microsoft.WindowsMaps' = 'Maps'; 'Microsoft.ZuneVideo' = 'Movies & TV'; 'Microsoft.Todos' = 'Microsoft To Do'
        'Microsoft.PowerAutomateDesktop' = 'Power Automate'; 'Microsoft.SkypeApp' = 'Skype'; 'Microsoft.549981C3F5F10' = 'Cortana'; 'Microsoft.MixedReality.Portal' = 'Mixed Reality Portal'
        'Microsoft.Microsoft3DViewer' = '3D Viewer'; 'Microsoft.Print3D' = 'Print 3D'; 'Microsoft.OneConnect' = 'Mobile Plans'; 'Microsoft.Messaging' = 'Messaging'; 'Microsoft.Wallet' = 'Wallet'
        'Microsoft.YourPhone' = 'Phone Link'; 'MicrosoftCorporationII.MicrosoftFamily' = 'Family Safety'; 'Clipchamp.Clipchamp' = 'Clipchamp'; 'MicrosoftTeams' = 'Teams (classic personal)'; 'MSTeams' = 'Teams (personal)'
        'Microsoft.OutlookForWindows' = 'Outlook (new)'; 'microsoft.windowscommunicationsapps' = 'Mail and Calendar'; 'Microsoft.Copilot' = 'Copilot'; 'Microsoft.MicrosoftJournal' = 'Journal'; 'Microsoft.Windows.DevHome' = 'Dev Home'
        'Microsoft.WindowsAlarms' = 'Clock'; 'Microsoft.WindowsSoundRecorder' = 'Sound Recorder'; 'Microsoft.ZuneMusic' = 'Media Player'
        '*king.com*' = 'King games (Candy Crush...)'; '*Disney*' = 'Disney+'; '*SpotifyAB*' = 'Spotify'; '*TikTok*' = 'TikTok'; '*Facebook*' = 'Facebook'; '*Instagram*' = 'Instagram'
        '*Netflix*' = 'Netflix'; '*AmazonVideo*' = 'Prime Video'; '*Hulu*' = 'Hulu'; '*LinkedIn*' = 'LinkedIn'; '*BytedancePte*' = 'ByteDance apps'; '*Duolingo*' = 'Duolingo'; '*ESPN*' = 'ESPN'
    }
}
function Get-AppxCandidates {
    param([bool]$ShowAll)
    $catalog = Get-BloatCatalog
    $protect = 'Microsoft.WindowsStore', 'Microsoft.StorePurchaseApp', 'Microsoft.DesktopAppInstaller', 'Microsoft.SecHealthUI', 'Microsoft.WindowsTerminal', 'Microsoft.Winget*',
               'Microsoft.VCLibs*', 'Microsoft.UI.Xaml*', 'Microsoft.NET.*', 'Microsoft.WindowsAppRuntime*', 'Microsoft.Services.Store.Engagement', 'Microsoft.XboxIdentityProvider',
               'Microsoft.Xbox.TCUI', 'Microsoft.GamingApp', 'Microsoft.GamingServices', 'Microsoft.XboxGamingOverlay', 'Microsoft.XboxGameOverlay', 'Microsoft.XboxSpeechToTextOverlay',
               '*Extension*', '*Extensions', 'NVIDIACorp.*', 'AdvancedMicroDevicesInc*', 'AppUp.Intel*', 'RealtekSemiconductorCorp.*', 'DolbyLaboratories.*', 'Microsoft.MicrosoftEdge*',
               'Microsoft.Windows.*', 'MicrosoftWindows.*', 'windows.*', 'Microsoft.AAD.*', 'Microsoft.AccountsControl', 'Microsoft.LockApp', 'Microsoft.ECApp', 'Microsoft.CredDialogHost',
               'Microsoft.Win32WebViewHost', 'Microsoft.AsyncTextService', 'Microsoft.BioEnrollment', 'Microsoft.WidgetsPlatformRuntime', 'Microsoft.LanguageExperiencePack*',
               'Microsoft.ApplicationCompatibilityEnhancements', 'Microsoft.WindowsCalculator', 'Microsoft.Windows.Photos', 'Microsoft.ScreenSketch', 'Microsoft.Paint', 'Microsoft.WindowsNotepad',
               'Microsoft.WindowsCamera', 'Microsoft.StartExperiencesApp', 'MicrosoftCorporationII.QuickAssist'
    $pkgs = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and "$($_.SignatureKind)" -ne 'System' -and -not $_.NonRemovable -and -not $_.IsResourcePackage })
    $seen = @{}
    $list = New-Object System.Collections.ArrayList
    foreach ($p in $pkgs) {
        if ($seen[$p.Name]) { continue }
        $seen[$p.Name] = $true
        $friendly = $null
        foreach ($k in $catalog.Keys) { if ($p.Name -like $k) { $friendly = $catalog[$k]; break } }
        if (-not $friendly -and -not $ShowAll) { continue }
        if (-not $friendly) {
            $isProt = $false
            foreach ($pp in $protect) { if ($p.Name -like $pp) { $isProt = $true; break } }
            if ($isProt) { continue }
            $friendly = $p.Name
        }
        [void]$list.Add([pscustomobject]@{ Name = $p.Name; Friendly = $friendly; Detail = "$($p.Name)  $($p.Version)" })
    }
    Write-Log ("{0} removable app(s) listed. Nothing is selected by default - tick what you want gone." -f $list.Count)
    return @($list | Sort-Object Friendly)
}
function Remove-AppxSelected {
    param([string[]]$Names, [bool]$Deprovision)
    if (-not (Initialize-SafetyNet 'App removal')) { return @() }
    $removed = New-Object System.Collections.ArrayList
    $prov = @()
    if ($Deprovision) { $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue) }
    foreach ($n in $Names) {
        try {
            foreach ($p in @(Get-AppxPackage -Name $n -ErrorAction SilentlyContinue)) { Remove-AppxPackage -Package $p.PackageFullName -ErrorAction Stop }
            if ($Deprovision) { foreach ($pp in @($prov | Where-Object { $_.DisplayName -eq $n })) { Remove-AppxProvisionedPackage -Online -PackageName $pp.PackageName -ErrorAction Stop | Out-Null } }
            [void]$removed.Add($n)
            Write-Log "Removed $n" 'OK'
        } catch { Write-Log "$n : $($_.Exception.Message)" 'ERROR' }
    }
    if ($removed.Count) {
        $f = Join-Path (Get-BackupDir) 'removed_apps.txt'
        Add-Content -LiteralPath $f -Value ($removed | ForEach-Object { '{0:yyyy-MM-dd HH:mm}  {1}' -f (Get-Date), $_ })
        Write-Log 'Removed apps are not part of Undo - reinstall them from the Microsoft Store (list saved to removed_apps.txt in the backup folder).' 'WARN'
    }
    return @($removed)
}

# ============================================================ live monitor - memory tools
function Get-MemoryLists {
    $m = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -ErrorAction SilentlyContinue
    if (-not $m) { return $null }
    return @{
        Standby  = [double]$m.StandbyCacheCoreBytes + [double]$m.StandbyCacheNormalPriorityBytes + [double]$m.StandbyCacheReserveBytes
        Modified = [double]$m.ModifiedPageListBytes
        Free     = [double]$m.FreeAndZeroPageListBytes
    }
}
function Invoke-MemoryCommand {
    param([ValidateSet('PurgeStandby', 'PurgeLowStandby', 'FlushModified', 'TrimAll')][string]$Action)
    $code  = @{ TrimAll = 2; FlushModified = 3; PurgeStandby = 4; PurgeLowStandby = 5 }[$Action]
    $label = @{ TrimAll = 'Trim all working sets'; FlushModified = 'Flush modified list'; PurgeStandby = 'Purge standby list'; PurgeLowStandby = 'Purge low-priority standby' }[$Action]
    $before = Get-MemoryLists
    $statBefore = [UO.Mem]::Status()
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $rc = [UO.Mem]::ListCommand($code)
    $sw.Stop()
    Start-Sleep -Milliseconds 250
    $after = Get-MemoryLists
    $statAfter = [UO.Mem]::Status()
    if ($rc -ne 0) { Write-Log ("{0} failed: NTSTATUS 0x{1:X8} (needs Administrator)." -f $label, $rc) 'ERROR'; return }
    $inUseBefore = [double]$statBefore[0] - [double]$statBefore[1]
    $inUseAfter  = [double]$statAfter[0] - [double]$statAfter[1]
    switch ($Action) {
        { $_ -in 'PurgeStandby', 'PurgeLowStandby' } {
            Write-Log ("{0} in {1} ms: standby {2} -> {3}, free {4} -> {5}." -f $label, $sw.ElapsedMilliseconds, (Format-Bytes $before.Standby), (Format-Bytes $after.Standby), (Format-Bytes $before.Free), (Format-Bytes $after.Free)) 'OK'
            Write-Log '  "Available" memory barely moves: standby was already available to apps. Files will be re-read from disk as needed.'
        }
        'FlushModified' { Write-Log ("{0}: modified {1} -> {2} (written to disk / pagefile)." -f $label, (Format-Bytes $before.Modified), (Format-Bytes $after.Modified)) 'OK' }
        'TrimAll'       { Write-Log ("{0}: in use {1} -> {2}; trimmed pages moved to standby/modified and will fault back in when used." -f $label, (Format-Bytes $inUseBefore), (Format-Bytes $inUseAfter)) 'OK' }
    }
}
function Invoke-TrimProcess {
    param([int]$ProcessId)
    $p = Get-Process -Id $ProcessId -ErrorAction SilentlyContinue
    if (-not $p) { Write-Log "Process $ProcessId is gone." 'WARN'; return }
    $before = $p.WorkingSet64
    if (-not [UO.Mem]::TrimProcess($ProcessId)) { Write-Log "Could not trim $($p.ProcessName) ($ProcessId) - protected process or access denied." 'WARN'; return }
    Start-Sleep -Milliseconds 200
    $p.Refresh()
    Write-Log ("Trimmed {0} ({1}): working set {2} -> {3}." -f $p.ProcessName, $ProcessId, (Format-Bytes $before), (Format-Bytes $p.WorkingSet64)) 'OK'
}

# ============================================================ startup apps
function Get-StartupPublisher {
    param([string]$Command)
    if (-not $Command) { return '' }
    $cmd = [Environment]::ExpandEnvironmentVariables($Command)
    $m = [regex]::Match($cmd, '^\s*"([^"]+)"')
    $exe = if ($m.Success) { $m.Groups[1].Value } else { [regex]::Match($cmd, '^\s*(.+?\.(exe|cmd|bat|com))\b', 'IgnoreCase').Groups[1].Value }
    if ($exe -and (Test-Path -LiteralPath $exe -PathType Leaf)) {
        try { $c = (Get-Item -LiteralPath $exe).VersionInfo.CompanyName; if ($c) { return $c.Trim() } } catch { }
        return '(no publisher)'
    }
    return '(file not found)'
}
function Get-StartupEntries {
    $list = New-Object System.Collections.ArrayList
    $ap = 'Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved'
    $regSources = @(
        @{ Run = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run';             Approved = "HKCU:\$ap\Run";   Label = 'Run key (you)' }
        @{ Run = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run';             Approved = "HKLM:\$ap\Run";   Label = 'Run key (all users)' }
        @{ Run = 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; Approved = "HKLM:\$ap\Run32"; Label = 'Run key (32-bit)' }
    )
    foreach ($s in $regSources) {
        if (-not (Test-Path -LiteralPath $s.Run)) { continue }
        $k = Get-Item -LiteralPath $s.Run
        foreach ($n in $k.GetValueNames()) {
            if (-not $n) { continue }
            $cmd = "$($k.GetValue($n, '', 'DoNotExpandEnvironmentNames'))"
            [void]$list.Add([pscustomobject]@{ Name = $n; Command = $cmd; Source = $s.Label; ApprovedKey = $s.Approved; ValueName = $n; Enabled = (Get-StartupApprovedState $s.Approved $n); Publisher = (Get-StartupPublisher $cmd) })
        }
    }
    $folders = @(
        @{ Path = [Environment]::GetFolderPath('Startup');       Approved = "HKCU:\$ap\StartupFolder"; Label = 'Startup folder (you)' }
        @{ Path = [Environment]::GetFolderPath('CommonStartup'); Approved = "HKLM:\$ap\StartupFolder"; Label = 'Startup folder (all)' }
    )
    $shell = $null
    try { $shell = New-Object -ComObject WScript.Shell } catch { }
    foreach ($f in $folders) {
        if (-not $f.Path -or -not (Test-Path -LiteralPath $f.Path)) { continue }
        foreach ($file in @(Get-ChildItem -LiteralPath $f.Path -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -ne 'desktop.ini' })) {
            $cmd = $file.FullName
            if ($file.Extension -eq '.lnk' -and $shell) {
                try { $lnk = $shell.CreateShortcut($file.FullName); if ($lnk.TargetPath) { $cmd = ('"{0}" {1}' -f $lnk.TargetPath, $lnk.Arguments).Trim() } } catch { }
            }
            [void]$list.Add([pscustomobject]@{ Name = $file.BaseName; Command = $cmd; Source = $f.Label; ApprovedKey = $f.Approved; ValueName = $file.Name; Enabled = (Get-StartupApprovedState $f.Approved $file.Name); Publisher = (Get-StartupPublisher $cmd) })
        }
    }
    $on = @($list | Where-Object { $_.Enabled }).Count
    Write-Log ("{0} startup entries found, {1} enabled." -f $list.Count, $on)
    return @($list | Sort-Object Name)
}
# StartupApproved: first byte even (02/06) = enabled, odd (03/07) = disabled; no value = enabled.
function Get-StartupApprovedState {
    param([string]$Key, [string]$Name)
    $v = Get-RegValue $Key $Name
    if ($v -is [byte[]] -and $v.Length -ge 1) { return (($v[0] -band 1) -eq 0) }
    return $true
}
function Set-StartupEntries {
    param([object[]]$Changes)
    if (-not (Initialize-SafetyNet 'Startup apps')) { return 0 }
    $n = 0
    foreach ($c in $Changes) {
        try {
            if ($c.Enable) { $bytes = [byte[]](2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0) }
            else { $bytes = [byte[]](@(3, 0, 0, 0) + [BitConverter]::GetBytes([DateTime]::UtcNow.ToFileTimeUtc())) }
            Set-RegValue $c.ApprovedKey $c.ValueName $bytes -Type Binary -Description ("Startup: {0} {1}" -f $c.Name, $(if ($c.Enable) { 'enabled' } else { 'disabled' }))
            $n++
        } catch { Write-Log "$($c.Name): $($_.Exception.Message)" 'ERROR' }
    }
    Write-Log "$n startup change(s) applied. They take effect at next sign-in." 'OK'
    return $n
}

# ============================================================ undo
function Invoke-UndoAll {
    [Threading.Monitor]::Enter($Sync.JournalLock)
    try {
        $entries = @(Read-Journal)
        if ($entries.Count -eq 0) { Write-Log 'Nothing to undo - the change journal is empty.'; return @{ Restored = 0; Failed = 0 } }
        Copy-Item -LiteralPath $Sync.JournalPath -Destination (Join-Path $Sync.AppRoot ('journal_reverted_{0:yyyyMMdd_HHmmss}.json' -f (Get-Date))) -Force -ErrorAction SilentlyContinue
        Write-Log "Reverting $($entries.Count) recorded change(s), newest first..."
        $failed = New-Object System.Collections.ArrayList
        $ok = 0
        $restart = @{}
        $deleteSchemes = @()
        for ($i = $entries.Count - 1; $i -ge 0; $i--) {
            $e = $entries[$i]
            try {
                switch ($e.Type) {
                    'Registry' {
                        if ($e.Existed) {
                            $v = $e.Original
                            if ($e.Kind -eq 'Binary') { $v = [Convert]::FromBase64String("$v") }
                            elseif ($e.Kind -eq 'MultiString') { $v = [string[]]@($v) }
                            if (-not (Test-Path -LiteralPath $e.Path)) { New-Item -Path $e.Path -Force | Out-Null }
                            New-ItemProperty -LiteralPath $e.Path -Name $e.Name -Value $v -PropertyType $e.Kind -Force -ErrorAction Stop | Out-Null
                        } else {
                            Remove-ItemProperty -LiteralPath $e.Path -Name $e.Name -ErrorAction SilentlyContinue
                        }
                    }
                    'Service' {
                        $null = & sc.exe config $e.Name start= $e.Original
                        if ($e.WasRunning) { Start-Service -Name $e.Name -ErrorAction SilentlyContinue }
                    }
                    'Task'               { if ($e.WasEnabled) { Enable-ScheduledTask -TaskPath $e.TaskPath -TaskName $e.TaskName -ErrorAction Stop | Out-Null } }
                    'PowerSetting'       { $null = & powercfg /setacvalueindex $e.Scheme $e.Sub $e.Setting $e.AC; $null = & powercfg /setdcvalueindex $e.Scheme $e.Sub $e.Setting $e.DC }
                    'PowerScheme'        { $o = powercfg /setactive $e.Original 2>&1 | Out-String; if ((Get-ActiveSchemeGuid) -ne "$($e.Original)".ToLower()) { throw "could not re-activate $($e.Original): $o" } }
                    'PowerSchemeCreated' { $deleteSchemes += $e.Scheme }
                    'Trim'               { $null = & fsutil behavior set DisableDeleteNotify NTFS $e.Original }
                    'NetAdapterProperty' { Set-NetAdapterAdvancedProperty -Name $e.Adapter -RegistryKeyword $e.Keyword -RegistryValue ([string[]]@($e.Original)) -NoRestart -ErrorAction Stop; $restart[$e.Adapter] = $true }
                    'NetAdapterPM'       { Set-NetAdapterPowerManagement -Name $e.Adapter -AllowComputerToTurnOffDevice $e.Original -NoRestart -ErrorAction Stop; $restart[$e.Adapter] = $true }
                    'TcpGlobal'          { $null = & netsh int tcp set global ("{0}={1}" -f $e.Param, $e.Original) }
                    'OffloadRss'         { Set-NetOffloadGlobalSetting -ReceiveSideScaling $e.Original -ErrorAction Stop }
                    'DNS' {
                        $orig = @($e.Original)
                        if ($orig.Count -eq 1 -and $orig[0] -eq 'DHCP') { Set-DnsClientServerAddress -InterfaceAlias $e.Adapter -ResetServerAddresses -ErrorAction Stop }
                        else { Set-DnsClientServerAddress -InterfaceAlias $e.Adapter -ServerAddresses $orig -ErrorAction Stop }
                    }
                    default { throw "unknown entry type $($e.Type)" }
                }
                $ok++
                Write-Log "  reverted: $($e.Description)" 'OK'
            } catch {
                [void]$failed.Add($e)
                Write-Log "  FAILED: $($e.Description) - $($_.Exception.Message)" 'ERROR'
            }
        }
        $active = Get-ActiveSchemeGuid
        foreach ($s in $deleteSchemes) {
            if ($s -eq $active) { Write-Log "  plan $s is still active - kept" 'WARN'; continue }
            $null = & powercfg /delete $s
            Write-Log "  removed created power plan $s" 'OK'
        }
        $null = & powercfg /setactive $active
        foreach ($a in $restart.Keys) { Write-Log "  restarting adapter $a" ; Restart-NetAdapter -Name $a -Confirm:$false -ErrorAction SilentlyContinue }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        Save-Journal @($failed)
        Send-UI 'journal' $null
        Write-Log ("Undo finished: {0} reverted, {1} failed. Restart Windows so driver-level settings reload." -f $ok, $failed.Count) $(if ($failed.Count) { 'WARN' } else { 'OK' })
        return @{ Restored = $ok; Failed = $failed.Count }
    } finally { [Threading.Monitor]::Exit($Sync.JournalLock) }
}
'@
#endregion

# Load the engine into the UI runspace as well (read-only helpers such as Read-Journal are used directly).
$global:LogChannel = 'safety'
. ([scriptblock]::Create($EngineCode))

#region ---------------------------------------------------------------- XAML
$Xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Ultimate Optimizer" Width="1260" Height="820" MinWidth="1060" MinHeight="660"
        Background="{DynamicResource Bg}" Foreground="{DynamicResource Text}" FontFamily="Segoe UI Variable Text, Segoe UI" FontSize="13"
        WindowStartupLocation="CenterScreen" UseLayoutRounding="True" SnapsToDevicePixels="True"
        TextOptions.TextFormattingMode="Display">
  <Window.Resources>
    <!-- Theme resources. Defaults = "Graphite"; replaced at runtime by Set-Theme. -->
    <SolidColorBrush x:Key="Accent" Color="#D9A441"/>
    <SolidColorBrush x:Key="OnAccent" Color="#121315"/>
    <SolidColorBrush x:Key="Bg" Color="#0F1012"/>
    <SolidColorBrush x:Key="Chrome" Color="#121315"/>
    <SolidColorBrush x:Key="Nav" Color="#111214"/>
    <SolidColorBrush x:Key="Panel" Color="#141518"/>
    <SolidColorBrush x:Key="Hover" Color="#151619"/>
    <SolidColorBrush x:Key="Selected" Color="#18191C"/>
    <SolidColorBrush x:Key="Control" Color="#1B1C20"/>
    <SolidColorBrush x:Key="Field" Color="#121316"/>
    <SolidColorBrush x:Key="LogBg" Color="#0B0C0E"/>
    <SolidColorBrush x:Key="Track" Color="#1C1D21"/>
    <SolidColorBrush x:Key="Line" Color="#1F2125"/>
    <SolidColorBrush x:Key="ControlLine" Color="#2F3137"/>
    <SolidColorBrush x:Key="BoxLine" Color="#4A4D55"/>
    <SolidColorBrush x:Key="Thumb" Color="#32343A"/>
    <SolidColorBrush x:Key="TextStrong" Color="#F0F1F3"/>
    <SolidColorBrush x:Key="Text" Color="#DCDDE0"/>
    <SolidColorBrush x:Key="TextBody" Color="#A3A6AD"/>
    <SolidColorBrush x:Key="Muted" Color="#858991"/>
    <SolidColorBrush x:Key="Faint" Color="#666A72"/>
    <SolidColorBrush x:Key="GoodFg" Color="#6CC678"/>
    <SolidColorBrush x:Key="GoodLine" Color="#2C4F33"/>
    <SolidColorBrush x:Key="WarnFg" Color="#E3B341"/>
    <SolidColorBrush x:Key="WarnLine" Color="#5A471D"/>
    <SolidColorBrush x:Key="BadFg" Color="#F0706A"/>
    <SolidColorBrush x:Key="BadLine" Color="#6A2A27"/>
    <SolidColorBrush x:Key="BadBg" Color="#221312"/>
    <SolidColorBrush x:Key="DangerFg" Color="#F0807A"/>
    <SolidColorBrush x:Key="DangerLine" Color="#6A2E2B"/>
    <SolidColorBrush x:Key="MemModified" Color="#C9873A"/>
    <SolidColorBrush x:Key="MemStandby" Color="#5B6E8C"/>
    <FontFamily x:Key="Mono">Cascadia Mono, Consolas, Courier New</FontFamily>
    <CornerRadius x:Key="Radius">3</CornerRadius>
    <CornerRadius x:Key="RadiusSmall">2</CornerRadius>
    <Thickness x:Key="RowPad">8,8,8,8</Thickness>
    <Thickness x:Key="OptGap">0,0,0,14</Thickness>
    <Style x:Key="Input" TargetType="TextBox">
      <Setter Property="Background" Value="{DynamicResource Field}"/>
      <Setter Property="Foreground" Value="{DynamicResource Text}"/>
      <Setter Property="CaretBrush" Value="{DynamicResource Text}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource ControlLine}"/>
      <Setter Property="FontFamily" Value="{DynamicResource Mono}"/>
      <Setter Property="Padding" Value="8,4"/>
      <Setter Property="VerticalContentAlignment" Value="Center"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="{DynamicResource Radius}" Padding="{TemplateBinding Padding}">
              <ScrollViewer x:Name="PART_ContentHost"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsKeyboardFocused" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <!-- segmented choice (RadioButton rendered as a pill) -->
    <Style x:Key="Seg" TargetType="RadioButton">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Margin" Value="0,0,6,6"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="RadioButton">
            <Border x:Name="b" Background="{DynamicResource Control}" BorderBrush="{DynamicResource ControlLine}" BorderThickness="1" CornerRadius="{DynamicResource Radius}" Padding="12,6">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/>
                <Setter Property="Foreground" Value="{DynamicResource TextStrong}"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType="Slider">
      <Setter Property="Foreground" Value="{DynamicResource Accent}"/>
    </Style>

    <Style x:Key="PageTitle" TargetType="TextBlock">
      <Setter Property="FontSize" Value="21"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="{DynamicResource TextStrong}"/>
    </Style>
    <Style x:Key="PageSub" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Margin" Value="0,4,0,14"/><Setter Property="MaxWidth" Value="760"/><Setter Property="HorizontalAlignment" Value="Left"/>
    </Style>
    <Style x:Key="Section" TargetType="TextBlock">
      <Setter Property="FontSize" Value="11"/><Setter Property="Foreground" Value="{DynamicResource Faint}"/><Setter Property="Margin" Value="0,20,0,10"/><Setter Property="FontFamily" Value="{DynamicResource Mono}"/>
    </Style>
    <Style x:Key="Desc" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/><Setter Property="FontSize" Value="12"/><Setter Property="TextWrapping" Value="Wrap"/><Setter Property="Margin" Value="0,2,0,0"/>
    </Style>
    <Style x:Key="Title" TargetType="TextBlock">
      <Setter Property="Foreground" Value="{DynamicResource Text}"/>
    </Style>
    <Style x:Key="MonoText" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{DynamicResource Mono}"/><Setter Property="FontSize" Value="12"/><Setter Property="Foreground" Value="{DynamicResource TextBody}"/>
    </Style>
    <Style x:Key="ColHead" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{DynamicResource Mono}"/><Setter Property="FontSize" Value="11"/><Setter Property="Foreground" Value="{DynamicResource Faint}"/>
    </Style>
    <Style x:Key="Card" TargetType="Border">
      <Setter Property="Background" Value="{DynamicResource Panel}"/><Setter Property="BorderBrush" Value="{DynamicResource Line}"/><Setter Property="BorderThickness" Value="1"/><Setter Property="CornerRadius" Value="4"/><Setter Property="Padding" Value="16"/>
    </Style>

    <!-- buttons -->
    <Style TargetType="Button">
      <Setter Property="Foreground" Value="{DynamicResource Text}"/>
      <Setter Property="Background" Value="{DynamicResource Control}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource ControlLine}"/>
      <Setter Property="Padding" Value="14,7"/>
      <Setter Property="Margin" Value="0,0,8,0"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="Button">
            <Border x:Name="b" Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="{DynamicResource Radius}" Padding="{TemplateBinding Padding}">
              <ContentPresenter HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="b" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
              <Trigger Property="IsPressed" Value="True"><Setter TargetName="b" Property="Opacity" Value="0.8"/></Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.4"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Primary" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="{DynamicResource Accent}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Accent}"/>
      <Setter Property="Foreground" Value="{DynamicResource OnAccent}"/>
      <Setter Property="FontWeight" Value="SemiBold"/>
    </Style>
    <Style x:Key="Danger" TargetType="Button" BasedOn="{StaticResource {x:Type Button}}">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderBrush" Value="{DynamicResource DangerLine}"/>
      <Setter Property="Foreground" Value="{DynamicResource DangerFg}"/>
    </Style>

    <!-- checkbox -->
    <Style TargetType="CheckBox">
      <Setter Property="Foreground" Value="{DynamicResource Text}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="CheckBox">
            <Grid Background="Transparent">
              <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <Border x:Name="box" Width="15" Height="15" Margin="0,2,10,0" VerticalAlignment="Top" CornerRadius="{DynamicResource RadiusSmall}" BorderThickness="1" BorderBrush="{DynamicResource BoxLine}" Background="{DynamicResource Field}">
                <Path x:Name="tick" Data="M2.5,7 L5.5,10 L11,3.5" Stroke="{DynamicResource OnAccent}" StrokeThickness="2" StrokeStartLineCap="Round" StrokeEndLineCap="Round" Visibility="Collapsed"/>
              </Border>
              <ContentPresenter Grid.Column="1" VerticalAlignment="Top"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="box" Property="BorderBrush" Value="{DynamicResource Accent}"/></Trigger>
              <Trigger Property="IsChecked" Value="True">
                <Setter TargetName="box" Property="Background" Value="{DynamicResource Accent}"/>
                <Setter TargetName="box" Property="BorderBrush" Value="{DynamicResource Accent}"/>
                <Setter TargetName="tick" Property="Visibility" Value="Visible"/>
              </Trigger>
              <Trigger Property="IsEnabled" Value="False"><Setter Property="Opacity" Value="0.45"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key="Opt" TargetType="CheckBox" BasedOn="{StaticResource {x:Type CheckBox}}">
      <Setter Property="Margin" Value="{DynamicResource OptGap}"/>
      <Setter Property="MaxWidth" Value="780"/>
      <Setter Property="HorizontalAlignment" Value="Left"/>
    </Style>

    <!-- scrollbars -->
    <Style TargetType="ScrollBar">
      <Setter Property="MinWidth" Value="0"/>
      <Setter Property="MinHeight" Value="0"/>
      <Setter Property="Width" Value="8"/>
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ScrollBar">
            <Track x:Name="PART_Track" IsDirectionReversed="True">
              <Track.Thumb>
                <Thumb>
                  <Thumb.Template>
                    <ControlTemplate TargetType="Thumb"><Border CornerRadius="{DynamicResource Radius}" Background="{DynamicResource Thumb}" Margin="1"/></ControlTemplate>
                  </Thumb.Template>
                </Thumb>
              </Track.Thumb>
            </Track>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="Orientation" Value="Horizontal">
          <Setter Property="Width" Value="Auto"/>
          <Setter Property="Height" Value="8"/>
          <Setter Property="Template">
            <Setter.Value>
              <ControlTemplate TargetType="ScrollBar">
                <Track x:Name="PART_Track" IsDirectionReversed="False">
                  <Track.Thumb>
                    <Thumb>
                      <Thumb.Template>
                        <ControlTemplate TargetType="Thumb"><Border CornerRadius="{DynamicResource Radius}" Background="{DynamicResource Thumb}" Margin="1"/></ControlTemplate>
                      </Thumb.Template>
                    </Thumb>
                  </Track.Thumb>
                </Track>
              </ControlTemplate>
            </Setter.Value>
          </Setter>
        </Trigger>
      </Style.Triggers>
    </Style>

    <!-- text box used for logs -->
    <Style x:Key="Log" TargetType="TextBox">
      <Setter Property="Background" Value="{DynamicResource LogBg}"/>
      <Setter Property="Foreground" Value="{DynamicResource TextBody}"/>
      <Setter Property="BorderBrush" Value="{DynamicResource Line}"/>
      <Setter Property="FontFamily" Value="{DynamicResource Mono}"/>
      <Setter Property="FontSize" Value="11.5"/>
      <Setter Property="IsReadOnly" Value="True"/>
      <Setter Property="TextWrapping" Value="Wrap"/>
      <Setter Property="VerticalScrollBarVisibility" Value="Auto"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TextBox">
            <Border Background="{TemplateBinding Background}" BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1" CornerRadius="{DynamicResource Radius}" Padding="8,6">
              <ScrollViewer x:Name="PART_ContentHost"/>
            </Border>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- progress -->
    <Style TargetType="ProgressBar">
      <Setter Property="Height" Value="2"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ProgressBar">
            <Grid ClipToBounds="True">
              <Border x:Name="PART_Track" Background="{DynamicResource Track}"/>
              <Border x:Name="PART_Indicator" HorizontalAlignment="Left" Background="{DynamicResource Accent}"/>
              <Border x:Name="Ind" Width="160" HorizontalAlignment="Left" Background="{DynamicResource Accent}" Visibility="Collapsed">
                <Border.RenderTransform><TranslateTransform X="-160"/></Border.RenderTransform>
              </Border>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsIndeterminate" Value="True">
                <Setter TargetName="Ind" Property="Visibility" Value="Visible"/>
                <Setter TargetName="PART_Indicator" Property="Visibility" Value="Collapsed"/>
                <Trigger.EnterActions>
                  <BeginStoryboard x:Name="sweep">
                    <Storyboard RepeatBehavior="Forever">
                      <DoubleAnimation Storyboard.TargetName="Ind" Storyboard.TargetProperty="(UIElement.RenderTransform).(TranslateTransform.X)" From="-160" To="1600" Duration="0:0:1.6"/>
                    </Storyboard>
                  </BeginStoryboard>
                </Trigger.EnterActions>
                <Trigger.ExitActions><StopStoryboard BeginStoryboardName="sweep"/></Trigger.ExitActions>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <!-- lists -->
    <Style TargetType="ListBox">
      <Setter Property="Background" Value="Transparent"/>
      <Setter Property="BorderThickness" Value="0"/>
      <Setter Property="Foreground" Value="{DynamicResource Text}"/>
      <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="ScrollViewer.HorizontalScrollBarVisibility" Value="Disabled"/>
      <Setter Property="VirtualizingPanel.ScrollUnit" Value="Pixel"/>
    </Style>
    <Style TargetType="ListBoxItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="HorizontalContentAlignment" Value="Stretch"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="ListBoxItem">
            <Border x:Name="r" Background="Transparent" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="{DynamicResource RowPad}">
              <ContentPresenter/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="r" Property="Background" Value="{DynamicResource Panel}"/></Trigger>
              <Trigger Property="IsSelected" Value="True"><Setter TargetName="r" Property="Background" Value="{DynamicResource Selected}"/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>

    <DataTemplate x:Key="AuditTpl">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="116"/><ColumnDefinition Width="74"/><ColumnDefinition Width="180"/><ColumnDefinition Width="*"/>
        </Grid.ColumnDefinitions>
        <Border x:Name="badge" BorderThickness="1" CornerRadius="{DynamicResource RadiusSmall}" Padding="6,1" HorizontalAlignment="Left" VerticalAlignment="Top" BorderBrush="{DynamicResource ControlLine}">
          <TextBlock x:Name="st" Text="{Binding Status}" FontFamily="{DynamicResource Mono}" FontSize="11" Foreground="{DynamicResource Muted}"/>
        </Border>
        <TextBlock Grid.Column="1" Text="{Binding Category}" Foreground="{DynamicResource Muted}"/>
        <TextBlock Grid.Column="2" Text="{Binding Check}" Foreground="{DynamicResource Text}" TextWrapping="Wrap" Margin="0,0,14,0"/>
        <TextBlock Grid.Column="3" Text="{Binding Detail}" Foreground="{DynamicResource TextBody}" TextWrapping="Wrap"/>
      </Grid>
      <DataTemplate.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="PASS">
          <Setter TargetName="badge" Property="BorderBrush" Value="{DynamicResource GoodLine}"/><Setter TargetName="st" Property="Foreground" Value="{DynamicResource GoodFg}"/>
        </DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="WARNING">
          <Setter TargetName="badge" Property="BorderBrush" Value="{DynamicResource WarnLine}"/><Setter TargetName="st" Property="Foreground" Value="{DynamicResource WarnFg}"/>
        </DataTrigger>
        <DataTrigger Binding="{Binding Status}" Value="ACTION NEEDED">
          <Setter TargetName="badge" Property="BorderBrush" Value="{DynamicResource BadLine}"/><Setter TargetName="badge" Property="Background" Value="{DynamicResource BadBg}"/><Setter TargetName="st" Property="Foreground" Value="{DynamicResource BadFg}"/>
        </DataTrigger>
      </DataTemplate.Triggers>
    </DataTemplate>

    <DataTemplate x:Key="CheckTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="110"/></Grid.ColumnDefinitions>
        <CheckBox IsChecked="{Binding Selected, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}">
          <StackPanel>
            <TextBlock Text="{Binding Name}" Style="{StaticResource Title}"/>
            <TextBlock Text="{Binding Detail}" Style="{StaticResource Desc}"/>
          </StackPanel>
        </CheckBox>
        <TextBlock Grid.Column="1" Text="{Binding Size}" Style="{StaticResource MonoText}" HorizontalAlignment="Right"/>
      </Grid>
    </DataTemplate>

    <DataTemplate x:Key="DnsTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="150"/><ColumnDefinition Width="210"/><ColumnDefinition Width="90"/><ColumnDefinition Width="110"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
        <TextBlock Text="{Binding Provider}" Style="{StaticResource Title}"/>
        <TextBlock Grid.Column="1" Style="{StaticResource MonoText}"><Run Text="{Binding Primary, Mode=OneWay}"/><Run Text="  "/><Run Text="{Binding Secondary, Mode=OneWay}" Foreground="{DynamicResource Faint}"/></TextBlock>
        <TextBlock Grid.Column="2" Text="{Binding Ping}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="3" Text="{Binding Query}" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}"/>
        <TextBlock x:Name="s" Grid.Column="4" Text="{Binding Status}" Style="{StaticResource MonoText}"/>
      </Grid>
      <DataTemplate.Triggers>
        <DataTrigger Binding="{Binding Status}" Value="fastest"><Setter TargetName="s" Property="Foreground" Value="{DynamicResource Accent}"/></DataTrigger>
      </DataTemplate.Triggers>
    </DataTemplate>

    <DataTemplate x:Key="RowTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="140"/><ColumnDefinition Width="80"/><ColumnDefinition Width="100"/><ColumnDefinition Width="70"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
        <TextBlock Text="{Binding A}" Style="{StaticResource Title}" TextTrimming="CharacterEllipsis"/>
        <TextBlock Grid.Column="1" Text="{Binding B}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="2" Text="{Binding C}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="3" Text="{Binding D}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="4" Text="{Binding E}" Foreground="{DynamicResource Muted}" TextTrimming="CharacterEllipsis"/>
      </Grid>
    </DataTemplate>

    <DataTemplate x:Key="JournalTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="140"/><ColumnDefinition Width="130"/><ColumnDefinition Width="*"/><ColumnDefinition Width="160"/></Grid.ColumnDefinitions>
        <TextBlock Text="{Binding A}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="1" Text="{Binding B}" Foreground="{DynamicResource Muted}"/>
        <TextBlock Grid.Column="2" Text="{Binding C}" Style="{StaticResource Title}" TextWrapping="Wrap" Margin="0,0,12,0"/>
        <TextBlock Grid.Column="3" Text="{Binding D}" Style="{StaticResource MonoText}" TextTrimming="CharacterEllipsis"/>
      </Grid>
    </DataTemplate>

    <DataTemplate x:Key="ProcTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="80"/><ColumnDefinition Width="110"/><ColumnDefinition Width="110"/></Grid.ColumnDefinitions>
        <TextBlock Text="{Binding A}" Style="{StaticResource Title}" TextTrimming="CharacterEllipsis"/>
        <TextBlock Grid.Column="1" Text="{Binding B}" Style="{StaticResource MonoText}"/>
        <TextBlock Grid.Column="2" Text="{Binding C}" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}"/>
        <TextBlock Grid.Column="3" Text="{Binding D}" Style="{StaticResource MonoText}"/>
      </Grid>
    </DataTemplate>

    <DataTemplate x:Key="StartupTpl">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="170"/><ColumnDefinition Width="150"/></Grid.ColumnDefinitions>
        <CheckBox IsChecked="{Binding Enabled, Mode=TwoWay, UpdateSourceTrigger=PropertyChanged}" Margin="0,0,14,0">
          <StackPanel>
            <StackPanel Orientation="Horizontal">
              <TextBlock Style="{StaticResource Title}" Text="{Binding Name}"/>
              <TextBlock x:Name="chg" Text="" Margin="10,1,0,0" FontFamily="{DynamicResource Mono}" FontSize="10" Foreground="{DynamicResource Accent}" VerticalAlignment="Center"/>
            </StackPanel>
            <TextBlock Text="{Binding Command}" Style="{StaticResource Desc}" FontFamily="{DynamicResource Mono}" FontSize="11" TextTrimming="CharacterEllipsis" TextWrapping="NoWrap"/>
          </StackPanel>
        </CheckBox>
        <TextBlock Grid.Column="1" Text="{Binding Publisher}" Foreground="{DynamicResource TextBody}" TextTrimming="CharacterEllipsis" Margin="0,0,10,0"/>
        <TextBlock Grid.Column="2" Text="{Binding Source}" Style="{StaticResource MonoText}" TextTrimming="CharacterEllipsis"/>
      </Grid>
      <DataTemplate.Triggers>
        <DataTrigger Binding="{Binding Changed}" Value="True"><Setter TargetName="chg" Property="Text" Value="PENDING"/></DataTrigger>
      </DataTemplate.Triggers>
    </DataTemplate>

    <!-- navigation -->
    <Style x:Key="NavTab" TargetType="TabItem">
      <Setter Property="FocusVisualStyle" Value="{x:Null}"/>
      <Setter Property="Cursor" Value="Hand"/>
      <Setter Property="Foreground" Value="{DynamicResource Muted}"/>
      <Setter Property="Template">
        <Setter.Value>
          <ControlTemplate TargetType="TabItem">
            <Grid x:Name="g" Background="Transparent" Height="42">
              <Border x:Name="bar" Width="2" HorizontalAlignment="Left" Background="{DynamicResource Accent}" Visibility="Hidden"/>
              <ContentPresenter ContentSource="Header" VerticalAlignment="Center" Margin="22,0,12,0"/>
            </Grid>
            <ControlTemplate.Triggers>
              <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="g" Property="Background" Value="{DynamicResource Hover}"/></Trigger>
              <Trigger Property="IsSelected" Value="True">
                <Setter TargetName="bar" Property="Visibility" Value="Visible"/>
                <Setter TargetName="g" Property="Background" Value="{DynamicResource Selected}"/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
      <Style.Triggers>
        <Trigger Property="IsSelected" Value="True"><Setter Property="Foreground" Value="{DynamicResource TextStrong}"/></Trigger>
        <Trigger Property="IsMouseOver" Value="True"><Setter Property="Foreground" Value="{DynamicResource Text}"/></Trigger>
      </Style.Triggers>
    </Style>
  </Window.Resources>

  <Grid>
    <Grid.LayoutTransform><ScaleTransform x:Name="RootScale" ScaleX="1" ScaleY="1"/></Grid.LayoutTransform>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="2"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <!-- header -->
    <Border Grid.Row="0" Background="{DynamicResource Chrome}" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,0,1" Padding="22,12">
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <StackPanel Orientation="Horizontal" VerticalAlignment="Center">
          <Border Width="9" Height="9" Background="{DynamicResource Accent}" Margin="0,1,11,0" VerticalAlignment="Center"/>
          <TextBlock Text="Ultimate Optimizer" FontSize="15" FontWeight="SemiBold" Foreground="{DynamicResource TextStrong}"/>
          <TextBlock Text="2.0" Margin="8,3,0,0" Foreground="{DynamicResource Faint}" FontFamily="{DynamicResource Mono}" FontSize="11"/>
        </StackPanel>
        <TextBlock x:Name="HwSummary" Grid.Column="1" Margin="30,0" VerticalAlignment="Center" Foreground="{DynamicResource Muted}" FontFamily="{DynamicResource Mono}" FontSize="12" TextTrimming="CharacterEllipsis" Text="detecting hardware..."/>
        <Button x:Name="BtnUndoHeader" Grid.Column="2" Style="{StaticResource Danger}" Content="Undo all changes" Margin="0"/>
      </Grid>
    </Border>
    <ProgressBar x:Name="BusyBar" Grid.Row="1" Height="2" Visibility="Hidden" IsIndeterminate="False"/>

    <TabControl x:Name="Tabs" Grid.Row="2" ItemContainerStyle="{StaticResource NavTab}" Background="Transparent" BorderThickness="0" Padding="0">
      <TabControl.Template>
        <ControlTemplate TargetType="TabControl">
          <Grid>
            <Grid.ColumnDefinitions><ColumnDefinition Width="214"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
            <Border Background="{DynamicResource Nav}" BorderBrush="{DynamicResource Line}" BorderThickness="0,0,1,0">
              <DockPanel LastChildFill="True" Margin="0,14,0,16">
                <TextBlock DockPanel.Dock="Bottom" Margin="22,0,18,0" TextWrapping="Wrap" FontSize="11" Foreground="{DynamicResource Faint}" Text="Every change is journaled with its original value and can be reverted from the Safety page."/>
                <StackPanel IsItemsHost="True"/>
              </DockPanel>
            </Border>
            <ContentPresenter x:Name="PART_SelectedContentHost" Grid.Column="1" ContentSource="SelectedContent" Margin="28,20,24,16"/>
          </Grid>
        </ControlTemplate>
      </TabControl.Template>

      <!-- ===================================================== 01 LIVE -->
      <TabItem x:Name="TabLive">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="01" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Live monitor"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
            </Grid.RowDefinitions>
            <TextBlock Text="Live monitor" Style="{StaticResource PageTitle}"/>
            <TextBlock Grid.Row="1" Style="{StaticResource PageSub}" Text="Sampled once a second while this page is open; sampling pauses on other pages so the monitor itself costs nothing."/>
            <UniformGrid Grid.Row="2" Columns="4">
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,12">
                <StackPanel>
                  <TextBlock Text="CPU" Style="{StaticResource ColHead}"/>
                  <TextBlock x:Name="TileCpu" Text="--" FontFamily="{DynamicResource Mono}" FontSize="26" Foreground="{DynamicResource TextStrong}" Margin="0,2,0,0"/>
                  <TextBlock x:Name="TileCpuSub" Style="{StaticResource Desc}" Text=" "/>
                  <Canvas x:Name="SparkCpu" Height="40" Margin="0,10,0,0" ClipToBounds="True"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,12">
                <StackPanel>
                  <TextBlock Text="MEMORY IN USE" Style="{StaticResource ColHead}"/>
                  <TextBlock x:Name="TileMem" Text="--" FontFamily="{DynamicResource Mono}" FontSize="26" Foreground="{DynamicResource TextStrong}" Margin="0,2,0,0"/>
                  <TextBlock x:Name="TileMemSub" Style="{StaticResource Desc}" Text=" "/>
                  <Canvas x:Name="SparkMem" Height="40" Margin="0,10,0,0" ClipToBounds="True"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Margin="0,0,10,0" Padding="14,12">
                <StackPanel>
                  <TextBlock Text="COMMIT CHARGE" Style="{StaticResource ColHead}"/>
                  <TextBlock x:Name="TileCommit" Text="--" FontFamily="{DynamicResource Mono}" FontSize="26" Foreground="{DynamicResource TextStrong}" Margin="0,2,0,0"/>
                  <TextBlock x:Name="TileCommitSub" Style="{StaticResource Desc}" Text=" "/>
                  <Canvas x:Name="SparkCommit" Height="40" Margin="0,10,0,0" ClipToBounds="True"/>
                </StackPanel>
              </Border>
              <Border Style="{StaticResource Card}" Padding="14,12">
                <StackPanel>
                  <TextBlock Text="GPU 3D" Style="{StaticResource ColHead}"/>
                  <TextBlock x:Name="TileGpu" Text="--" FontFamily="{DynamicResource Mono}" FontSize="26" Foreground="{DynamicResource TextStrong}" Margin="0,2,0,0"/>
                  <TextBlock x:Name="TileGpuSub" Style="{StaticResource Desc}" Text=" "/>
                  <Canvas x:Name="SparkGpu" Height="40" Margin="0,10,0,0" ClipToBounds="True"/>
                </StackPanel>
              </Border>
            </UniformGrid>
            <TextBlock Grid.Row="3" Text="PHYSICAL MEMORY" Style="{StaticResource Section}"/>
            <Border Grid.Row="4" CornerRadius="{DynamicResource RadiusSmall}" ClipToBounds="True" Height="12" Background="{DynamicResource Track}">
              <Grid>
                <Grid.ColumnDefinitions>
                  <ColumnDefinition x:Name="MemColUse" Width="0*"/><ColumnDefinition x:Name="MemColMod" Width="0*"/>
                  <ColumnDefinition x:Name="MemColStandby" Width="0*"/><ColumnDefinition x:Name="MemColFree" Width="1*"/>
                </Grid.ColumnDefinitions>
                <Border Grid.Column="0" Background="{DynamicResource Accent}"/>
                <Border Grid.Column="1" Background="{DynamicResource MemModified}"/>
                <Border Grid.Column="2" Background="{DynamicResource MemStandby}"/>
              </Grid>
            </Border>
            <WrapPanel Grid.Row="5" Margin="0,10,0,0">
              <Border Width="9" Height="9" Background="{DynamicResource Accent}" Margin="0,0,6,0" VerticalAlignment="Center"/>
              <TextBlock x:Name="LegUse" Style="{StaticResource MonoText}" Margin="0,0,20,0" Text="in use"/>
              <Border Width="9" Height="9" Background="{DynamicResource MemModified}" Margin="0,0,6,0" VerticalAlignment="Center"/>
              <TextBlock x:Name="LegMod" Style="{StaticResource MonoText}" Margin="0,0,20,0" Text="modified"/>
              <Border Width="9" Height="9" Background="{DynamicResource MemStandby}" Margin="0,0,6,0" VerticalAlignment="Center"/>
              <TextBlock x:Name="LegStandby" Style="{StaticResource MonoText}" Margin="0,0,20,0" Text="standby (cache)"/>
              <Border Width="9" Height="9" Background="{DynamicResource Track}" BorderBrush="{DynamicResource ControlLine}" BorderThickness="1" Margin="0,0,6,0" VerticalAlignment="Center"/>
              <TextBlock x:Name="LegFree" Style="{StaticResource MonoText}" Text="free"/>
            </WrapPanel>
            <Grid Grid.Row="6" Margin="8,22,8,4">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="80"/><ColumnDefinition Width="110"/><ColumnDefinition Width="110"/></Grid.ColumnDefinitions>
              <TextBlock Text="TOP PROCESSES BY MEMORY" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="1" Text="PID" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="2" Text="WORKING SET" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="3" Text="PRIVATE" Style="{StaticResource ColHead}"/>
            </Grid>
            <Border Grid.Row="7" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="ProcList" ItemTemplate="{StaticResource ProcTpl}"/>
            </Border>
          </Grid>
          <DockPanel Grid.Column="2">
            <Border DockPanel.Dock="Top" Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock Text="Memory tools" Style="{StaticResource Title}" FontWeight="SemiBold"/>
                <TextBlock Style="{StaticResource Desc}" Margin="0,4,0,12" Text="Standby is a cache Windows hands to apps instantly, so low 'free' memory is normal. Purge only for the known standby-list stutter in some games, or right before launching something huge."/>
                <UniformGrid Columns="2">
                  <Button x:Name="BtnPurgeStandby" Style="{StaticResource Primary}" Content="Purge standby" Margin="0,0,6,6" Padding="8,7"/>
                  <Button x:Name="BtnPurgeLow" Content="Purge low-priority" Margin="0,0,0,6" Padding="8,7"/>
                  <Button x:Name="BtnFlushModified" Content="Flush modified" Margin="0,0,6,6" Padding="8,7"/>
                  <Button x:Name="BtnTrimAll" Content="Trim all apps" Margin="0,0,0,6" Padding="8,7"/>
                  <Button x:Name="BtnTrimProc" Content="Trim selected" Margin="0,0,6,0" Padding="8,7"/>
                </UniformGrid>
                <TextBlock Style="{StaticResource Desc}" Margin="0,8,0,0" Text="Trimmed apps page their memory back in when used - trim before a big launch, not on a timer."/>
                <TextBlock Text="AUTO-PURGE" Style="{StaticResource Section}" Margin="0,14,0,8"/>
                <CheckBox x:Name="AutoPurge">
                  <StackPanel Orientation="Horizontal">
                    <TextBlock Text="Purge standby below" VerticalAlignment="Center"/>
                    <TextBox x:Name="AutoPurgeMb" Style="{StaticResource Input}" Width="64" Padding="6,2" Margin="8,-3,8,0" Text="1024"/>
                    <TextBlock Text="MB free" VerticalAlignment="Center"/>
                  </StackPanel>
                </CheckBox>
                <TextBlock Style="{StaticResource Desc}" Margin="25,6,0,0" Text="At most every 30 s, only while the app is open."/>
              </StackPanel>
            </Border>
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,18,0,8"/>
            <TextBox x:Name="MonLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 02 AUDIT -->
      <TabItem x:Name="TabAudit">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="02" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Hardware audit"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <Grid>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
            <TextBlock Text="Hardware &amp; compatibility audit" Style="{StaticResource PageTitle}"/>
            <TextBlock Grid.Row="1" Style="{StaticResource PageSub}" Text="Read-only scan of CPU, GPU, memory, storage and network through CIM/WMI, powercfg and the registry. Nothing here changes your system."/>
            <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,0,0,12">
              <Button x:Name="BtnScan" Style="{StaticResource Primary}" Content="Rescan"/>
              <Button x:Name="BtnCopyReport" Content="Copy report"/>
              <TextBlock x:Name="AuditSummary" VerticalAlignment="Center" Margin="10,0,0,0" FontFamily="{DynamicResource Mono}" FontSize="12" Foreground="{DynamicResource Muted}"/>
            </StackPanel>
            <Grid Grid.Row="3" Margin="8,0,8,4">
              <Grid.ColumnDefinitions><ColumnDefinition Width="116"/><ColumnDefinition Width="74"/><ColumnDefinition Width="180"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
              <TextBlock Text="STATUS" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="1" Text="AREA" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="2" Text="CHECK" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="3" Text="RESULT" Style="{StaticResource ColHead}"/>
            </Grid>
            <Border Grid.Row="4" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="AuditList" ItemTemplate="{StaticResource AuditTpl}"/>
            </Border>
          </Grid>
          <DockPanel Grid.Column="2">
            <Border DockPanel.Dock="Top" Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock Text="System file integrity" Style="{StaticResource Title}" FontWeight="SemiBold"/>
                <TextBlock Style="{StaticResource Desc}" Margin="0,4,0,12" Text="Run DISM first (repairs the component store from Windows Update), then SFC (repairs system files from that store). DISM can take 10-20 minutes."/>
                <StackPanel Orientation="Horizontal">
                  <Button x:Name="BtnDism" Content="DISM RestoreHealth"/>
                  <Button x:Name="BtnSfc" Content="SFC /scannow"/>
                </StackPanel>
                <ProgressBar x:Name="IntegrityBar" Height="3" Margin="0,14,0,6" Minimum="0" Maximum="100" Value="0"/>
                <TextBlock x:Name="IntegrityStatus" Style="{StaticResource MonoText}" Text="idle"/>
              </StackPanel>
            </Border>
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,18,0,8"/>
            <TextBox x:Name="AuditLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 02 PERFORMANCE -->
      <TabItem x:Name="TabOpt">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="03" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Performance"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,0,10,0">
            <StackPanel>
              <TextBlock Text="CPU &amp; GPU performance" Style="{StaticResource PageTitle}"/>
              <TextBlock Style="{StaticResource PageSub}" Text="Only settings with documented effects. Vendor sections appear for the hardware that was detected. Ticked = recommended for this machine."/>
              <TextBlock x:Name="OptTailor" Style="{StaticResource MonoText}" Foreground="{DynamicResource Accent}" TextWrapping="Wrap" MaxWidth="780" HorizontalAlignment="Left" Text="waiting for hardware scan..."/>
              <WrapPanel Margin="0,12,0,0">
                <TextBlock Text="PRESET" Style="{StaticResource ColHead}" VerticalAlignment="Center" Margin="0,0,12,6"/>
                <Button x:Name="BtnPresetRec" Content="Recommended" Margin="0,0,8,6"/>
                <Button x:Name="BtnPresetMax" Content="Maximum performance" Margin="0,0,8,6"/>
                <Button x:Name="BtnPresetMin" Content="Minimal, safe basics" Margin="0,0,8,6"/>
              </WrapPanel>

              <TextBlock Text="POWER &amp; SCHEDULING" Style="{StaticResource Section}"/>
              <CheckBox x:Name="OptUltimate" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Ultimate Performance power plan"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Duplicates Microsoft's hidden scheme e9a42b02 and activates it: no idle clock-down latency, no core parking, no PCIe/disk link power saving. Costs idle power - desktops only."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptLaptopBalanced" Style="{StaticResource Opt}" Visibility="Collapsed">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Balanced plan, tuned for AC only"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Keeps Balanced (the right plan on battery) but sets 100% max processor state and aggressive boost while plugged in. Battery values stay at Windows defaults."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptUnpark" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Disable core parking on AC"/>
                  <TextBlock Style="{StaticResource Desc}" Text="CPMINCORES = 100% on the active plan. Parked cores need time to wake, which shows up as frame-time spikes under bursty load."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptProcMax" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Maximum processor state 100% on AC"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Fixes plans that cap the CPU at 99% or less (which silently disables boost)."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptPrioSep" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Foreground priority separation (Win32PrioritySeparation = 0x26)"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Short, variable quanta with a 3:1 boost for the foreground app, as documented by Microsoft. Small effect; helps responsiveness when background work is heavy."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptGameMode" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Game Mode on"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Windows holds back Update installs and driver installs and deprioritises background work while a game is focused."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptHags" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}"><Run Text="Hardware-accelerated GPU scheduling"/><Run Text="   REBOOT" FontFamily="{DynamicResource Mono}" FontSize="10" Foreground="{DynamicResource Faint}"/></TextBlock>
                  <TextBlock Style="{StaticResource Desc}" Text="The GPU manages its own memory scheduling. Required for DLSS Frame Generation; roughly neutral otherwise. Needs a WDDM 2.7+ driver."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptTrim" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Make sure TRIM is enabled"/>
                  <TextBlock Style="{StaticResource Desc}" Text="fsutil DisableDeleteNotify = 0. Lets SSDs reclaim freed blocks; without it write speed degrades over time. No-op if already on."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptMpo" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}"><Run Text="Disable Multi-Plane Overlay (only if you see flicker)"/><Run Text="   REBOOT" FontFamily="{DynamicResource Mono}" FontSize="10" Foreground="{DynamicResource Faint}"/></TextBlock>
                  <TextBlock Style="{StaticResource Desc}" Text="OverlayTestMode = 5, the workaround NVIDIA and AMD published for flicker / black screens with mixed refresh-rate monitors. Leave off if you have no such symptoms."/></StackPanel>
              </CheckBox>

              <StackPanel x:Name="SecNvidia" Visibility="Collapsed">
                <TextBlock Text="NVIDIA" Style="{StaticResource Section}"/>
                <CheckBox x:Name="OptNvMsi" Style="{StaticResource Opt}" IsChecked="True">
                  <StackPanel><TextBlock Style="{StaticResource Title}"><Run Text="Message Signaled Interrupts for the GPU"/><Run Text="   REBOOT" FontFamily="{DynamicResource Mono}" FontSize="10" Foreground="{DynamicResource Faint}"/></TextBlock>
                    <TextBlock Style="{StaticResource Desc}" Text="Sets MSISupported = 1 under the GPU's Interrupt Management key. MSI avoids shared line-based IRQs and lowers DPC latency. Skipped if already enabled."/></StackPanel>
                </CheckBox>
                <CheckBox x:Name="OptNvTelemetry" Style="{StaticResource Opt}" IsChecked="True">
                  <StackPanel><TextBlock Style="{StaticResource Title}" Text="Disable NVIDIA telemetry components"/>
                    <TextBlock Style="{StaticResource Desc}" Text="Disables NvTelemetryContainer and the NvTmRep/NvTmMon tasks if present. Display driver, NVIDIA App and updates are untouched."/></StackPanel>
                </CheckBox>
                <Grid Margin="0,0,0,10" MaxWidth="780" HorizontalAlignment="Left">
                  <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                  <TextBlock Style="{StaticResource Desc}" Margin="25,0,16,0" Text="Shader cache size lives in the driver profile, not in a documented registry value. Set it to 10 GB or Unlimited in NVIDIA Control Panel &gt; Manage 3D settings &gt; Shader Cache Size."/>
                  <Button x:Name="BtnNvPanel" Grid.Column="1" Content="Open NVIDIA Control Panel" VerticalAlignment="Top"/>
                </Grid>
              </StackPanel>

              <StackPanel x:Name="SecAmd" Visibility="Collapsed">
                <TextBlock Text="AMD RADEON" Style="{StaticResource Section}"/>
                <CheckBox x:Name="OptAmdUlps" Style="{StaticResource Opt}" IsChecked="True">
                  <StackPanel><TextBlock Style="{StaticResource Title}"><Run Text="Disable ULPS (Ultra Low Power State)"/><Run Text="   REBOOT" FontFamily="{DynamicResource Mono}" FontSize="10" Foreground="{DynamicResource Faint}"/></TextBlock>
                    <TextBlock Style="{StaticResource Desc}" Text="EnableUlps = 0 for Radeon adapters that use it. ULPS deep-sleeps secondary GPUs and is a known cause of wake-up stutter on desktops. Not recommended on laptops."/></StackPanel>
                </CheckBox>
                <CheckBox x:Name="OptAmdShader" Style="{StaticResource Opt}" IsChecked="True">
                  <StackPanel><TextBlock Style="{StaticResource Title}" Text="Shader cache = AMD Optimized"/>
                    <TextBlock Style="{StaticResource Desc}" Text="Resets the UMD ShaderCache flag to the driver default if a tool or old guide turned it off. No-op if it is already default."/></StackPanel>
                </CheckBox>
                <TextBlock Style="{StaticResource Desc}" Margin="25,0,0,10" MaxWidth="760" HorizontalAlignment="Left" Text="MPO: if you get flicker in browsers/video with FreeSync, use the MPO option in Power &amp; Scheduling."/>
              </StackPanel>

              <StackPanel x:Name="SecIntel" Visibility="Collapsed">
                <TextBlock Text="INTEL" Style="{StaticResource Section}"/>
                <CheckBox x:Name="OptPowerThrottle" Style="{StaticResource Opt}">
                  <StackPanel><TextBlock Style="{StaticResource Title}" Text="Turn off power throttling (EcoQoS) system-wide"/>
                    <TextBlock Style="{StaticResource Desc}" Text="Registry equivalent of the 'Turn off Power Throttling' Group Policy. Stops Windows from pinning background renders/encodes to E-cores or low clocks on hybrid CPUs. Uses more power - avoid on battery."/></StackPanel>
                </CheckBox>
              </StackPanel>

              <TextBlock Text="BACKGROUND ACTIVITY" Style="{StaticResource Section}"/>
              <CheckBox x:Name="OptTelemetry" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Telemetry: Required level, DiagTrack service off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="AllowTelemetry policy = 1 and the Connected User Experiences and Telemetry service disabled. Windows Update, Defender and the Store keep working."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptGameDvr" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Game DVR background recording off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Stops the always-on 'record what happened' buffer that encodes your game in the background. Manual Win+Alt+R capture still works."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="OptBgApps" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Background Store apps off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Per-user toggle that stops UWP apps running while closed. Store and app updates are unaffected, but apps like Phone Link stop notifying when closed."/></StackPanel>
              </CheckBox>
            </StackPanel>
          </ScrollViewer>
          <DockPanel Grid.Column="2">
            <Border DockPanel.Dock="Top" Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock Text="Apply" Style="{StaticResource Title}" FontWeight="SemiBold"/>
                <TextBlock Style="{StaticResource Desc}" Margin="0,4,0,12" Text="First apply of the session creates a restore point and exports every registry key it touches to a Desktop folder."/>
                <StackPanel Orientation="Horizontal">
                  <Button x:Name="BtnApplyOpt" Style="{StaticResource Primary}" Content="Apply selected"/>
                  <Button x:Name="BtnOptNone" Content="Clear ticks"/>
                </StackPanel>
              </StackPanel>
            </Border>
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,18,0,8"/>
            <TextBox x:Name="OptLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 03 NETWORK -->
      <TabItem x:Name="TabNet">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="04" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Network latency"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,0,10,0">
            <StackPanel>
              <TextBlock Text="Wi-Fi &amp; network latency" Style="{StaticResource PageTitle}"/>
              <TextBlock Style="{StaticResource PageSub}" Text="Software cannot raise your ISP's bandwidth. What it can do is stop adapters from sleeping, roaming or batching packets mid-session - the usual sources of jitter, lag spikes and loss."/>

              <TextBlock Text="ADAPTERS" Style="{StaticResource Section}" Margin="0,8,0,6"/>
              <ListBox x:Name="AdapterList" ItemTemplate="{StaticResource RowTpl}" MaxHeight="150" ScrollViewer.VerticalScrollBarVisibility="Auto"/>

              <TextBlock Text="ADAPTER TUNING  (only properties your driver exposes are touched)" Style="{StaticResource Section}"/>
              <CheckBox x:Name="NetRoam" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Wi-Fi roaming aggressiveness: Medium-low / Lowest"/>
                  <TextBlock Style="{StaticResource Desc}" Text="High aggressiveness makes the card scan for 'better' access points while connected, causing 100-300 ms spikes. Lower it if you use a single router."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="NetThroughput" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Throughput Booster (Intel Wi-Fi)"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Gives this PC more transmit airtime. Faster for you, slower for other devices on the same Wi-Fi - so it is off by default."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="NetWifiPs" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Wi-Fi power saving off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="MIMO power save = No SMPS, selective suspend off, 'allow Windows to turn off this device' off, and the plan's Wireless Adapter setting = Maximum Performance on AC."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="NetEee" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Ethernet: Energy-Efficient Ethernet / Green Ethernet off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="EEE puts the link into low-power idle between packets; waking adds latency and some switches handle it badly."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="NetCoalesce" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Packet Coalescing off"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Coalescing batches incoming broadcast/multicast packets to save power - it never lowers latency, so 'enabling' it is not a speed tweak. Turning it off delivers packets immediately at a small CPU/power cost."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="NetBuffers" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Receive / transmit buffers sized to RAM"/>
                  <TextBlock x:Name="NetBuffersDesc" Style="{StaticResource Desc}" Text="Raises descriptor rings (1024 with 8 GB+, 2048 with 16 GB+, clamped to the driver's limit) to prevent drops in bursts. Never lowers a value."/></StackPanel>
              </CheckBox>
              <StackPanel Orientation="Horizontal" Margin="25,0,0,0">
                <Button x:Name="BtnApplyAdapters" Style="{StaticResource Primary}" Content="Apply adapter tuning"/>
                <TextBlock Style="{StaticResource Desc}" VerticalAlignment="Center" Text="Adapters restart: connection drops for a few seconds."/>
              </StackPanel>

              <TextBlock Text="TCP/IP STACK" Style="{StaticResource Section}"/>
              <CheckBox x:Name="TcpAutotune" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Receive window auto-tuning = normal"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Windows default. Restores it if an old 'tweak' set it to disabled or restricted, which caps download speed on high-latency links."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="TcpRss" Style="{StaticResource Opt}" IsChecked="True">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="Receive Side Scaling on"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Spreads receive processing across cores instead of one. Default on; restored if disabled."/></StackPanel>
              </CheckBox>
              <CheckBox x:Name="TcpEcn" Style="{StaticResource Opt}">
                <StackPanel><TextBlock Style="{StaticResource Title}" Text="ECN capability on"/>
                  <TextBlock Style="{StaticResource Desc}" Text="Lets routers signal congestion without dropping packets. Helps on modern networks; a few old routers mishandle it, so it is off by default."/></StackPanel>
              </CheckBox>
              <TextBlock Style="{StaticResource Desc}" Margin="25,0,0,12" MaxWidth="760" HorizontalAlignment="Left" Text="TCP Chimney Offload is intentionally not offered: Microsoft deprecated it and it has no effect on Windows 10/11."/>
              <StackPanel Orientation="Horizontal" Margin="25,0,0,0">
                <Button x:Name="BtnApplyTcp" Style="{StaticResource Primary}" Content="Apply TCP settings"/>
              </StackPanel>

              <TextBlock Text="DNS RESOLVER BENCHMARK" Style="{StaticResource Section}"/>
              <TextBlock x:Name="DnsCurrent" Style="{StaticResource MonoText}" Margin="0,0,0,10" Text="Current IPv4 DNS: ..."/>
              <Grid Margin="8,0,8,4">
                <Grid.ColumnDefinitions><ColumnDefinition Width="150"/><ColumnDefinition Width="210"/><ColumnDefinition Width="90"/><ColumnDefinition Width="110"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                <TextBlock Text="RESOLVER" Style="{StaticResource ColHead}"/>
                <TextBlock Grid.Column="1" Text="SERVERS" Style="{StaticResource ColHead}"/>
                <TextBlock Grid.Column="2" Text="ICMP" Style="{StaticResource ColHead}"/>
                <TextBlock Grid.Column="3" Text="DNS MEDIAN" Style="{StaticResource ColHead}"/>
                <TextBlock Grid.Column="4" Text="STATUS" Style="{StaticResource ColHead}"/>
              </Grid>
              <Border BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
                <ListBox x:Name="DnsList" ItemTemplate="{StaticResource DnsTpl}" MinHeight="40"/>
              </Border>
              <TextBlock Style="{StaticResource Desc}" Margin="0,8,0,10" MaxWidth="760" HorizontalAlignment="Left" Text="Ranks by the median time of real DNS lookups (16 per resolver), not just ping - a resolver can answer ICMP fast and still resolve slowly."/>
              <StackPanel Orientation="Horizontal">
                <Button x:Name="BtnDnsBench" Style="{StaticResource Primary}" Content="Run benchmark"/>
                <CheckBox x:Name="DnsAutoApply" IsChecked="True" VerticalAlignment="Center" Content="Apply the fastest automatically"/>
              </StackPanel>

              <TextBlock Text="REPAIR" Style="{StaticResource Section}"/>
              <StackPanel Orientation="Horizontal" Margin="0,0,0,20">
                <Button x:Name="BtnFlushDns" Content="Flush DNS cache"/>
                <Button x:Name="BtnWinsock" Content="Reset Winsock (reboot)"/>
              </StackPanel>
            </StackPanel>
          </ScrollViewer>
          <DockPanel Grid.Column="2">
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,4,0,8"/>
            <TextBox x:Name="NetLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 05 STARTUP -->
      <TabItem x:Name="TabStartup">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="05" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Startup apps"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <Grid>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
            <TextBlock Text="Startup apps" Style="{StaticResource PageTitle}"/>
            <TextBlock Grid.Row="1" Style="{StaticResource PageSub}" Text="Programs that launch at sign-in. Fewer of them = faster logon and less background memory. Untick to disable, then Apply - nothing is deleted, and every change is undoable."/>
            <StackPanel Grid.Row="2" Orientation="Horizontal" Margin="0,0,0,12">
              <Button x:Name="BtnStartupApply" Style="{StaticResource Primary}" Content="Apply changes"/>
              <Button x:Name="BtnStartupReload" Content="Reload"/>
              <TextBlock x:Name="StartupSummary" VerticalAlignment="Center" Margin="10,0,0,0" FontFamily="{DynamicResource Mono}" FontSize="12" Foreground="{DynamicResource Muted}"/>
            </StackPanel>
            <Grid Grid.Row="3" Margin="8,0,8,4">
              <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="170"/><ColumnDefinition Width="150"/></Grid.ColumnDefinitions>
              <TextBlock Text="ENABLED / PROGRAM" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="1" Text="PUBLISHER" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="2" Text="SOURCE" Style="{StaticResource ColHead}"/>
            </Grid>
            <Border Grid.Row="4" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="StartupList" ItemTemplate="{StaticResource StartupTpl}"/>
            </Border>
          </Grid>
          <DockPanel Grid.Column="2">
            <Border DockPanel.Dock="Top" Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock Text="How this works" Style="{StaticResource Title}" FontWeight="SemiBold"/>
                <TextBlock Style="{StaticResource Desc}" Margin="0,4,0,0" Text="Uses the same StartupApproved switch as Task Manager's Startup tab, so Task Manager and Settings &gt; Apps &gt; Startup show the same state. The program's Run entry or shortcut stays in place."/>
                <TextBlock Style="{StaticResource Desc}" Margin="0,8,0,0" Text="Covers Run keys (user, machine, 32-bit) and both Startup folders. Services and scheduled tasks are not listed here."/>
              </StackPanel>
            </Border>
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,18,0,8"/>
            <TextBox x:Name="StartLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 06 CLEANUP -->
      <TabItem x:Name="TabClean">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="06" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Cleanup &amp; debloat"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <Grid>
            <Grid.RowDefinitions>
              <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
              <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/>
            </Grid.RowDefinitions>
            <TextBlock Text="Cleanup &amp; debloat" Style="{StaticResource PageTitle}"/>
            <TextBlock Grid.Row="1" Style="{StaticResource PageSub}" Text="Sizes are measured before anything is deleted. Files in use are skipped, junctions are never followed."/>
            <Grid Grid.Row="2" Margin="0,0,0,6">
              <TextBlock Text="CACHES" Style="{StaticResource Section}" Margin="0,4,0,0"/>
              <TextBlock x:Name="CleanFreed" HorizontalAlignment="Right" FontFamily="{DynamicResource Mono}" FontSize="12" Foreground="{DynamicResource Accent}"/>
            </Grid>
            <Border Grid.Row="3" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="CleanList" ItemTemplate="{StaticResource CheckTpl}" MaxHeight="250"/>
            </Border>
            <StackPanel Grid.Row="4" Orientation="Horizontal" Margin="0,12,0,0">
              <Button x:Name="BtnClean" Style="{StaticResource Primary}" Content="Clean selected"/>
              <Button x:Name="BtnCleanScan" Content="Re-measure"/>
            </StackPanel>
            <TextBlock Grid.Row="5" Text="INSTALLED APPS" Style="{StaticResource Section}" Margin="0,22,0,8"/>
            <WrapPanel Grid.Row="6" Margin="0,0,0,8">
              <Button x:Name="BtnAppxRemove" Style="{StaticResource Danger}" Content="Remove selected" Margin="0,0,8,6"/>
              <Button x:Name="BtnAppxLoad" Content="Reload" Margin="0,0,16,6"/>
              <CheckBox x:Name="AppxShowAll" VerticalAlignment="Center" Margin="0,0,18,6" Content="Show every removable app"/>
              <CheckBox x:Name="AppxDeprovision" VerticalAlignment="Center" Margin="0,0,0,6" Content="Block reinstall for new user accounts"/>
            </WrapPanel>
            <Border Grid.Row="7" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="AppxList" ItemTemplate="{StaticResource CheckTpl}"/>
            </Border>
          </Grid>
          <DockPanel Grid.Column="2">
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,4,0,8"/>
            <TextBox x:Name="CleanLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 05 SAFETY -->
      <TabItem x:Name="TabSafety">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="07" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Safety &amp; undo"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <Grid>
            <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
            <TextBlock Text="Safety &amp; undo" Style="{StaticResource PageTitle}"/>
            <TextBlock Grid.Row="1" Style="{StaticResource PageSub}" Text="Three layers: a System Restore point before the first change of each session, .reg exports of every key before it is edited, and a journal of original values that 'Undo all changes' replays newest-first."/>
            <Border Grid.Row="2" Style="{StaticResource Card}">
              <StackPanel>
                <WrapPanel>
                  <Button x:Name="BtnUndoAll" Style="{StaticResource Danger}" Content="Undo all changes" Padding="18,7" FontWeight="SemiBold" Margin="0,0,8,8"/>
                  <Button x:Name="BtnMakeRP" Content="Create restore point now" Margin="0,0,8,8"/>
                  <Button x:Name="BtnRestoreUI" Content="System Restore" Margin="0,0,8,8"/>
                  <Button x:Name="BtnOpenBackup" Content="Backup folder" Margin="0,0,8,8"/>
                </WrapPanel>
                <TextBlock x:Name="BackupPath" Style="{StaticResource MonoText}" Margin="0,4,0,0" TextWrapping="Wrap" Text="Backup folder: created on first change"/>
                <CheckBox x:Name="AllowNoRP" Margin="0,12,0,0">
                  <TextBlock Style="{StaticResource Desc}" Margin="0" Text="Allow changes when a restore point cannot be created (System Protection disabled by policy). Registry exports and the undo journal are still made."/>
                </CheckBox>
              </StackPanel>
            </Border>
            <TextBlock x:Name="JournalCount" Grid.Row="3" Text="CHANGE JOURNAL" Style="{StaticResource Section}" Margin="0,22,0,8"/>
            <Grid Grid.Row="4" Margin="8,0,8,4">
              <Grid.ColumnDefinitions><ColumnDefinition Width="140"/><ColumnDefinition Width="130"/><ColumnDefinition Width="*"/><ColumnDefinition Width="160"/></Grid.ColumnDefinitions>
              <TextBlock Text="WHEN" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="1" Text="KIND" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="2" Text="WHAT" Style="{StaticResource ColHead}"/>
              <TextBlock Grid.Column="3" Text="ORIGINAL VALUE" Style="{StaticResource ColHead}"/>
            </Grid>
            <Border Grid.Row="5" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0">
              <ListBox x:Name="JournalList" ItemTemplate="{StaticResource JournalTpl}"/>
            </Border>
          </Grid>
          <DockPanel Grid.Column="2">
            <TextBlock DockPanel.Dock="Top" Text="ACTIVITY" Style="{StaticResource Section}" Margin="0,4,0,8"/>
            <TextBox x:Name="UndoLog" Style="{StaticResource Log}"/>
          </DockPanel>
        </Grid>
      </TabItem>

      <!-- ===================================================== 08 APPEARANCE -->
      <TabItem x:Name="TabLook">
        <TabItem.Header>
          <StackPanel Orientation="Horizontal"><TextBlock Text="08" Width="28" FontFamily="{DynamicResource Mono}" FontSize="11" Opacity="0.55" VerticalAlignment="Center"/><TextBlock Text="Appearance"/></StackPanel>
        </TabItem.Header>
        <Grid>
          <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="22"/><ColumnDefinition Width="330"/></Grid.ColumnDefinitions>
          <ScrollViewer VerticalScrollBarVisibility="Auto" Padding="0,0,10,0">
            <StackPanel>
              <TextBlock Text="Appearance" Style="{StaticResource PageTitle}"/>
              <TextBlock Style="{StaticResource PageSub}" Text="Everything applies instantly and is saved to settings.json for next time."/>
              <TextBlock Text="THEME" Style="{StaticResource Section}" Margin="0,6,0,10"/>
              <WrapPanel x:Name="ThemePanel"/>
              <TextBlock Text="ACCENT" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="AccentPanel" VerticalAlignment="Center"/>
              <StackPanel Orientation="Horizontal" Margin="0,4,0,0">
                <TextBox x:Name="AccentHex" Style="{StaticResource Input}" Width="110" Text="#D9A441"/>
                <Button x:Name="BtnAccentApply" Content="Use hex colour" Margin="8,0,0,0"/>
              </StackPanel>
              <TextBlock Text="INTERFACE SCALE" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="ScalePanel"/>
              <TextBlock Text="DENSITY" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="DensityPanel"/>
              <TextBlock Text="CORNERS" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="CornerPanel"/>
              <TextBlock Text="INTERFACE FONT" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="UiFontPanel"/>
              <TextBlock Text="DATA / LOG FONT" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="MonoFontPanel"/>
              <TextBlock Text="PAGES IN THE SIDEBAR" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="PagePanel"/>
              <TextBlock Text="OPEN ON START" Style="{StaticResource Section}"/>
              <WrapPanel x:Name="StartPanel"/>
              <StackPanel Orientation="Horizontal" Margin="0,22,0,20">
                <Button x:Name="BtnLookReset" Style="{StaticResource Danger}" Content="Reset appearance"/>
              </StackPanel>
            </StackPanel>
          </ScrollViewer>
          <StackPanel Grid.Column="2">
            <Border Style="{StaticResource Card}">
              <StackPanel>
                <TextBlock Text="Keyboard" Style="{StaticResource Title}" FontWeight="SemiBold" Margin="0,0,0,10"/>
                <Grid>
                  <Grid.ColumnDefinitions><ColumnDefinition Width="130"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
                  <Grid.RowDefinitions><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/><RowDefinition/></Grid.RowDefinitions>
                  <TextBlock Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}" Text="Ctrl+1 ... 8" Margin="0,0,0,6"/>
                  <TextBlock Grid.Column="1" Style="{StaticResource Desc}" Text="jump to page (visible pages, in order)"/>
                  <TextBlock Grid.Row="1" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}" Text="F5" Margin="0,0,0,6"/>
                  <TextBlock Grid.Row="1" Grid.Column="1" Style="{StaticResource Desc}" Text="refresh the current page"/>
                  <TextBlock Grid.Row="2" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}" Text="Ctrl+Plus/Minus" Margin="0,0,0,6"/>
                  <TextBlock Grid.Row="2" Grid.Column="1" Style="{StaticResource Desc}" Text="interface scale"/>
                  <TextBlock Grid.Row="3" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}" Text="Ctrl+0" Margin="0,0,0,6"/>
                  <TextBlock Grid.Row="3" Grid.Column="1" Style="{StaticResource Desc}" Text="reset scale to 100%"/>
                  <TextBlock Grid.Row="4" Style="{StaticResource MonoText}" Foreground="{DynamicResource Text}" Text="Ctrl+T"/>
                  <TextBlock Grid.Row="4" Grid.Column="1" Style="{StaticResource Desc}" Text="cycle themes"/>
                </Grid>
              </StackPanel>
            </Border>
            <Border Style="{StaticResource Card}" Margin="0,14,0,0">
              <StackPanel>
                <TextBlock Text="Settings file" Style="{StaticResource Title}" FontWeight="SemiBold"/>
                <TextBlock x:Name="SettingsPathText" Style="{StaticResource MonoText}" TextWrapping="Wrap" Margin="0,6,0,0"/>
              </StackPanel>
            </Border>
          </StackPanel>
        </Grid>
      </TabItem>
    </TabControl>

    <!-- status bar -->
    <Border Grid.Row="3" Background="{DynamicResource Nav}" BorderBrush="{DynamicResource Line}" BorderThickness="0,1,0,0" Padding="22,6">
      <Grid>
        <TextBlock x:Name="StatusText" FontFamily="{DynamicResource Mono}" FontSize="11" Foreground="{DynamicResource Muted}" Text="ready"/>
        <TextBlock x:Name="LogPathText" HorizontalAlignment="Right" FontFamily="{DynamicResource Mono}" FontSize="11" Foreground="{DynamicResource Faint}"/>
      </Grid>
    </Border>
  </Grid>
</Window>
'@
#endregion

#region ---------------------------------------------------------------- build window
$Window = [Windows.Markup.XamlReader]::Parse($Xaml)
$UI = @{}
foreach ($m in [regex]::Matches($Xaml, 'x:Name="([^"]+)"')) {
    $n = $m.Groups[1].Value
    $el = $Window.FindName($n)
    if ($el) { $UI[$n] = $el }
}

$AuditItems   = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$CleanItems   = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$AppxItems    = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$DnsItems     = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$AdapterItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$JournalItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$UI.AuditList.ItemsSource   = $AuditItems
$UI.CleanList.ItemsSource   = $CleanItems
$UI.AppxList.ItemsSource    = $AppxItems
$UI.DnsList.ItemsSource     = $DnsItems
$UI.AdapterList.ItemsSource = $AdapterItems
$UI.JournalList.ItemsSource = $JournalItems
$ProcItems    = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$StartupItems = New-Object 'System.Collections.ObjectModel.ObservableCollection[object]'
$UI.ProcList.ItemsSource    = $ProcItems
$UI.StartupList.ItemsSource = $StartupItems
$UI.LogPathText.Text = "log  $($Sync.LogFile)"
$UI.SettingsPathText.Text = $Sync.SettingsPath

$LogBoxes = @{ audit = $UI.AuditLog; optimize = $UI.OptLog; network = $UI.NetLog; cleanup = $UI.CleanLog; safety = $UI.UndoLog; monitor = $UI.MonLog; startup = $UI.StartLog }
$script:HW = $null
#endregion

#region ---------------------------------------------------------------- background task runner
$iss = [Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
$iss.Variables.Add((New-Object Management.Automation.Runspaces.SessionStateVariableEntry('Sync', $Sync, 'shared state')))
try { $iss.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { }
$Pool = [runspacefactory]::CreateRunspacePool(1, 4, $iss, $Host)
$Pool.Open()

$script:Jobs = New-Object System.Collections.ArrayList
$script:Busy = @{}

function Add-LogLine {
    param([string]$Channel, [string]$Text)
    $tb = $LogBoxes[$Channel]
    if (-not $tb) { $tb = $UI.UndoLog }
    if ($tb.Text.Length -gt 250000) { $tb.Text = $tb.Text.Substring($tb.Text.Length - 120000) }
    $tb.AppendText($Text + [Environment]::NewLine)
    $tb.ScrollToEnd()
}
function Write-UiLog { param([string]$Channel, [string]$Text) Add-LogLine $Channel ('{0:HH:mm:ss}      {1}' -f (Get-Date), $Text) }

function Get-LastOutput {
    param($Collection)
    if (-not $Collection -or $Collection.Count -eq 0) { return $null }
    $x = $Collection[$Collection.Count - 1]
    if ($x -is [Management.Automation.PSObject] -and $x.BaseObject -is [hashtable]) { return $x.BaseObject }
    return $x
}

function Update-BusyState {
    if ($script:Jobs.Count -gt 0) {
        $UI.BusyBar.Visibility = 'Visible'
        $UI.BusyBar.IsIndeterminate = $true
        $UI.StatusText.Text = 'running: ' + (($script:Jobs | ForEach-Object { $_.Label }) -join '  |  ')
    } else {
        $UI.BusyBar.IsIndeterminate = $false
        $UI.BusyBar.Visibility = 'Hidden'
        $UI.StatusText.Text = 'ready'
    }
}

function Start-BackgroundTask {
    param(
        [string]$Channel, [string]$Label, [scriptblock]$Work,
        [object[]]$Arguments = @(), [scriptblock]$OnComplete, [object[]]$Lock = @(), [string]$BusyKey
    )
    if (-not $BusyKey) { $BusyKey = $Channel }
    if ($script:Busy.ContainsKey($BusyKey)) { Write-UiLog $Channel "Still busy with '$($script:Busy[$BusyKey])' - wait for it to finish."; return }
    $ps = [powershell]::Create()
    $ps.RunspacePool = $Pool
    $code = $EngineCode + "`n`$global:LogChannel = '$Channel'`n& {`n" + $Work.ToString() + "`n} @args"
    [void]$ps.AddScript($code)
    foreach ($a in $Arguments) { [void]$ps.AddArgument($a) }
    foreach ($c in $Lock) { if ($c) { $c.IsEnabled = $false } }
    $script:Busy[$BusyKey] = $Label
    [void]$script:Jobs.Add([pscustomobject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Channel = $Channel; BusyKey = $BusyKey; Label = $Label; OnComplete = $OnComplete; Lock = $Lock })
    Update-BusyState
}

$UiHandlers = @{
    'backupdir' = { param($d) $UI.BackupPath.Text = "Backup folder: $d" }
    'journal'   = { param($d) $script:JournalDirty = $true }
    'dnsrow'    = {
        param($d)
        if ($d.Index -ge $DnsItems.Count) { return }
        $row = $DnsItems[$d.Index]
        if ($d.ContainsKey('Ping'))   { $row.Ping = $d.Ping }
        if ($d.ContainsKey('Query'))  { $row.Query = $d.Query }
        if ($d.ContainsKey('Status')) { $row.Status = $d.Status }
    }
    'cleansize' = {
        param($d)
        foreach ($i in $CleanItems) { if ($i.Key -eq $d.Key) { $i.Size = $d.Size } }
    }
}
$script:JournalDirty = $false

function Invoke-UiPump {
    $msg = $null
    $n = 0
    while ($n -lt 500 -and $Sync.Queue.TryDequeue([ref]$msg)) {
        $n++
        switch ($msg.Type) {
            'log'      { Add-LogLine $msg.Channel $msg.Text }
            'progress' { $UI.IntegrityBar.Value = [double]$msg.Value; $UI.IntegrityStatus.Text = $msg.Text }
            'ui'       { $h = $UiHandlers[$msg.Name]; if ($h) { try { & $h $msg.Data } catch { } } }
        }
    }
    for ($i = $script:Jobs.Count - 1; $i -ge 0; $i--) {
        $j = $script:Jobs[$i]
        if (-not $j.Handle.IsCompleted) { continue }
        # flush whatever the job logged before it finished
        while ($Sync.Queue.TryDequeue([ref]$msg)) {
            switch ($msg.Type) {
                'log'      { Add-LogLine $msg.Channel $msg.Text }
                'progress' { $UI.IntegrityBar.Value = [double]$msg.Value; $UI.IntegrityStatus.Text = $msg.Text }
                'ui'       { $h = $UiHandlers[$msg.Name]; if ($h) { try { & $h $msg.Data } catch { } } }
            }
        }
        $script:Jobs.RemoveAt($i)
        $out = $null
        try { $out = $j.PS.EndInvoke($j.Handle) }
        catch { Write-UiLog $j.Channel ("task failed: " + $_.Exception.GetBaseException().Message) }
        foreach ($e in $j.PS.Streams.Error) { Write-UiLog $j.Channel ("note: " + $e.ToString()) }
        $j.PS.Dispose()
        foreach ($c in $j.Lock) { if ($c) { $c.IsEnabled = $true } }
        $script:Busy.Remove($j.BusyKey)
        if ($j.OnComplete) {
            try { & $j.OnComplete $out } catch { Write-UiLog $j.Channel ("UI update failed: " + $_.Exception.Message) }
        }
    }
    if ($script:JournalDirty) { $script:JournalDirty = $false; Update-JournalView }
    Update-BusyState
}

$Timer = New-Object Windows.Threading.DispatcherTimer
$Timer.Interval = [TimeSpan]::FromMilliseconds(120)
$Timer.Add_Tick({ Invoke-UiPump })
#endregion

#region ---------------------------------------------------------------- UI logic
function Confirm-Action {
    param([string]$Text, [string]$Caption = 'Ultimate Optimizer')
    return ([Windows.MessageBox]::Show($Window, $Text, $Caption, 'YesNo', 'Question') -eq 'Yes')
}
function Show-Info { param([string]$Text) [void][Windows.MessageBox]::Show($Window, $Text, 'Ultimate Optimizer', 'OK', 'Information') }

function Update-JournalView {
    $JournalItems.Clear()
    $j = @(Read-Journal)
    for ($i = $j.Count - 1; $i -ge 0; $i--) {
        $e = $j[$i]
        $orig = switch ($e.Type) {
            'Registry'           { if ($e.Existed) { "$($e.Original)" } else { '(not set)' } }
            'PowerSetting'       { "AC $($e.AC) / DC $($e.DC)" }
            'PowerSchemeCreated' { '(new plan)' }
            'Service'            { "$($e.Original)" }
            'Task'               { if ($e.WasEnabled) { 'enabled' } else { 'disabled' } }
            default              { (@($e.Original) -join ', ') }
        }
        $JournalItems.Add((New-Object UO.RowItem -Property @{ A = "$($e.Time)"; B = "$($e.Type)"; C = "$($e.Description)"; D = $orig }))
    }
    $UI.JournalCount.Text = "CHANGE JOURNAL  ($($j.Count) recorded)"
    $UI.BtnUndoAll.IsEnabled    = ($j.Count -gt 0) -and -not $script:Busy.ContainsKey('safety')
    $UI.BtnUndoHeader.IsEnabled = $UI.BtnUndoAll.IsEnabled
}

function Update-Tailoring {
    $hw = $script:HW
    if (-not $hw) { return }
    $vendors = @($hw.GPUs | ForEach-Object { $_.Vendor })
    $UI.SecNvidia.Visibility = $(if ($vendors -contains 'NVIDIA') { 'Visible' } else { 'Collapsed' })
    $UI.SecAmd.Visibility    = $(if ($vendors -contains 'AMD') { 'Visible' } else { 'Collapsed' })
    $UI.SecIntel.Visibility  = $(if ($hw.CpuVendor -eq 'Intel' -or $vendors -contains 'Intel') { 'Visible' } else { 'Collapsed' })
    if ($hw.IsLaptop) {
        $UI.OptUltimate.IsChecked = $false
        $UI.OptLaptopBalanced.Visibility = 'Visible'
        $UI.OptLaptopBalanced.IsChecked = $true
        $UI.OptUnpark.IsChecked = $false
        $UI.OptAmdUlps.IsChecked = $false
        $UI.OptPowerThrottle.IsChecked = $false
    } else {
        $UI.OptLaptopBalanced.Visibility = 'Collapsed'
        $UI.OptPowerThrottle.IsChecked = ($hw.CpuVendor -eq 'Intel')
        # Already on a high-performance plan (possibly a custom one): don't replace it by default.
        if ($hw.PerfPlan) { $UI.OptUltimate.IsChecked = $false }
    }
    # Network options only make sense for adapters that exist.
    $hasWifi = @($hw.Adapters | Where-Object { $_.Kind -eq 'Wi-Fi' }).Count -gt 0
    $hasEth  = @($hw.Adapters | Where-Object { $_.Kind -eq 'Ethernet' }).Count -gt 0
    foreach ($cb in $UI.NetRoam, $UI.NetThroughput, $UI.NetWifiPs) { $cb.IsEnabled = $hasWifi; if (-not $hasWifi) { $cb.IsChecked = $false } }
    $UI.NetEee.IsEnabled = $hasEth; if (-not $hasEth) { $UI.NetEee.IsChecked = $false }
    $gpuText = if ($hw.GPUs.Count) { ($hw.GPUs | ForEach-Object { $_.Name }) -join ' + ' } else { 'no GPU reported' }
    $UI.OptTailor.Text = "tailored for  {0}  |  {1}  |  {2}" -f $hw.CpuName, $gpuText, $(if ($hw.IsLaptop) { 'laptop' } else { 'desktop' })
    $UI.HwSummary.Text = "{0}   {1}   {2} GB RAM" -f $hw.CpuName, $gpuText, $hw.TotalRamGB
    $AdapterItems.Clear()
    foreach ($a in $hw.Adapters) { $AdapterItems.Add((New-Object UO.RowItem -Property @{ A = $a.Name; B = $a.Kind; C = $a.Speed; D = $a.Status; E = $a.Description })) }
    if ($hw.TotalRamGB -lt 7.5) { $UI.NetBuffers.IsChecked = $false }
}

function Update-DnsCurrent {
    $cur = @(Get-CurrentDnsServers)
    $UI.DnsCurrent.Text = 'Current IPv4 DNS: ' + $(if ($cur.Count) { $cur -join ', ' } else { 'none (no active adapter)' })
}

function Start-Audit {
    $AuditItems.Clear()
    $UI.AuditSummary.Text = 'scanning...'
    Start-BackgroundTask -Channel 'audit' -Label 'hardware audit' -Lock @($UI.BtnScan) -Work { Invoke-HardwareAudit } -OnComplete {
        param($out)
        $r = Get-LastOutput $out
        if (-not $r -or -not $r.Results) { $UI.AuditSummary.Text = 'scan failed - see activity log'; return }
        $script:HW = $r.HW
        $order = @{ 'ACTION NEEDED' = 0; 'WARNING' = 1; 'PASS' = 2; 'INFO' = 3 }
        foreach ($x in $r.Results) {
            $AuditItems.Add((New-Object UO.AuditItem -Property @{ Status = "$($x.Status)"; Category = "$($x.Category)"; Check = "$($x.Check)"; Detail = "$($x.Detail)" }))
        }
        $c = @{}
        foreach ($x in $r.Results) { $c[$x.Status] = 1 + [int]$c[$x.Status] }
        $UI.AuditSummary.Text = "{0} action needed   {1} warning   {2} pass   {3} info" -f [int]$c['ACTION NEEDED'], [int]$c['WARNING'], [int]$c['PASS'], [int]$c['INFO']
        Update-Tailoring
        if (-not $script:RecommendedOpts) {
            $script:RecommendedOpts = @{}
            foreach ($k in $OptMap.Keys) { $script:RecommendedOpts[$k] = [bool]$UI[$k].IsChecked }
        }
    }
}

function Start-CleanMeasure {
    foreach ($i in $CleanItems) { $i.Size = 'measuring' }
    Start-BackgroundTask -Channel 'cleanup' -Label 'measuring caches' -Lock @($UI.BtnClean, $UI.BtnCleanScan) -Work { Measure-CleanupTargets } -OnComplete {
        param($out)
        $r = Get-LastOutput $out
        if ($r -is [hashtable]) { $UI.CleanFreed.Text = 'reclaimable  ' + (Format-Bytes (($r.Values | Measure-Object -Sum).Sum)) }
    }
}

function Start-AppxLoad {
    $AppxItems.Clear()
    Start-BackgroundTask -Channel 'cleanup' -BusyKey 'appx' -Label 'listing apps' -Lock @($UI.BtnAppxLoad, $UI.BtnAppxRemove) -Arguments @([bool]$UI.AppxShowAll.IsChecked) -Work { param($all) Get-AppxCandidates -ShowAll $all } -OnComplete {
        param($out)
        foreach ($p in $out) {
            if (-not $p.Name) { continue }
            $AppxItems.Add((New-Object UO.CheckItem -Property @{ Key = "$($p.Name)"; Name = "$($p.Friendly)"; Detail = "$($p.Detail)"; Size = ''; Selected = $false }))
        }
    }
}

# PowerShell hands ResourceDictionary's object-typed indexer its PSObject wrapper, which WPF then
# rejects ("not a valid value for property"). Always store the unwrapped .NET object.
function Set-Res { param([string]$Key, $Value) $Window.Resources[$Key] = $Value.psobject.BaseObject }
# ================================================================ APPEARANCE
$Themes = [ordered]@{
    'Graphite' = @{ Dark = $true; Bg = '#0F1012'; Chrome = '#121315'; Nav = '#111214'; Panel = '#141518'; Hover = '#151619'; Selected = '#18191C'; Control = '#1B1C20'; Field = '#121316'; LogBg = '#0B0C0E'; Track = '#1C1D21'; Line = '#1F2125'; ControlLine = '#2F3137'; BoxLine = '#4A4D55'; Thumb = '#32343A'; TextStrong = '#F0F1F3'; Text = '#DCDDE0'; TextBody = '#A3A6AD'; Muted = '#858991'; Faint = '#666A72'; GoodFg = '#6CC678'; GoodLine = '#2C4F33'; WarnFg = '#E3B341'; WarnLine = '#5A471D'; BadFg = '#F0706A'; BadLine = '#6A2A27'; BadBg = '#221312'; DangerFg = '#F0807A'; DangerLine = '#6A2E2B'; MemModified = '#C9873A'; MemStandby = '#5B6E8C' }
    'Midnight' = @{ Dark = $true; Bg = '#0B0E14'; Chrome = '#0E121A'; Nav = '#0D1118'; Panel = '#121722'; Hover = '#141A26'; Selected = '#172030'; Control = '#161C28'; Field = '#0E131C'; LogBg = '#080B10'; Track = '#1A2130'; Line = '#1C2330'; ControlLine = '#283244'; BoxLine = '#3F4B60'; Thumb = '#2A3447'; TextStrong = '#EEF2F8'; Text = '#D5DCE6'; TextBody = '#9FAABB'; Muted = '#7D889A'; Faint = '#5E6878'; GoodFg = '#6CC69A'; GoodLine = '#25493D'; WarnFg = '#E6B84E'; WarnLine = '#56461F'; BadFg = '#F07A7A'; BadLine = '#5E2A30'; BadBg = '#1E1218'; DangerFg = '#F08484'; DangerLine = '#5E2E35'; MemModified = '#C9873A'; MemStandby = '#4F6A99' }
    'OLED'     = @{ Dark = $true; Bg = '#000000'; Chrome = '#050505'; Nav = '#030303'; Panel = '#0A0A0A'; Hover = '#101010'; Selected = '#141414'; Control = '#121212'; Field = '#070707'; LogBg = '#000000'; Track = '#161616'; Line = '#1A1A1A'; ControlLine = '#2A2A2A'; BoxLine = '#444444'; Thumb = '#2C2C2C'; TextStrong = '#FFFFFF'; Text = '#E2E2E2'; TextBody = '#A8A8A8'; Muted = '#8A8A8A'; Faint = '#646464'; GoodFg = '#6CC678'; GoodLine = '#244A2C'; WarnFg = '#E3B341'; WarnLine = '#4F3F15'; BadFg = '#F0706A'; BadLine = '#5C2220'; BadBg = '#180A09'; DangerFg = '#F0807A'; DangerLine = '#5C2725'; MemModified = '#C9873A'; MemStandby = '#56657D' }
    'Sand'     = @{ Dark = $true; Bg = '#14120F'; Chrome = '#181612'; Nav = '#161410'; Panel = '#1B1915'; Hover = '#1E1B17'; Selected = '#23201A'; Control = '#211E19'; Field = '#15130F'; LogBg = '#100E0B'; Track = '#262219'; Line = '#26231D'; ControlLine = '#39342B'; BoxLine = '#5A5346'; Thumb = '#3A352C'; TextStrong = '#F3EEE4'; Text = '#E0D9CC'; TextBody = '#ADA595'; Muted = '#8C8576'; Faint = '#6C6659'; GoodFg = '#8CC66C'; GoodLine = '#38472A'; WarnFg = '#E3B341'; WarnLine = '#5A471D'; BadFg = '#EC7563'; BadLine = '#5F2D24'; BadBg = '#22140F'; DangerFg = '#EC8370'; DangerLine = '#62302A'; MemModified = '#C9873A'; MemStandby = '#6F7A84' }
    'Paper'    = @{ Dark = $false; Bg = '#F3F2EE'; Chrome = '#ECEAE4'; Nav = '#EAE8E2'; Panel = '#FBFAF7'; Hover = '#E7E5DF'; Selected = '#E1DED6'; Control = '#FFFFFF'; Field = '#FFFFFF'; LogBg = '#FBFAF7'; Track = '#DEDBD3'; Line = '#DCD9D1'; ControlLine = '#C9C5BB'; BoxLine = '#A9A499'; Thumb = '#C4C0B6'; TextStrong = '#16171A'; Text = '#26282C'; TextBody = '#45484F'; Muted = '#666970'; Faint = '#8D9097'; GoodFg = '#2F7D3A'; GoodLine = '#A9CFAE'; WarnFg = '#8A6100'; WarnLine = '#E0C77F'; BadFg = '#B3261E'; BadLine = '#E6A9A4'; BadBg = '#FBEAE8'; DangerFg = '#B3261E'; DangerLine = '#D9A09B'; MemModified = '#B8742A'; MemStandby = '#6F86AD' }
}
$AccentSwatches = '#D9A441', '#4FB3A9', '#6E9FD8', '#E0704C', '#A3C55A', '#B48EDB', '#E06C9F', '#C9CBD0'
$ScaleOptions   = [ordered]@{ '90%' = 0.9; '100%' = 1.0; '110%' = 1.1; '125%' = 1.25; '150%' = 1.5 }
$DensityOptions = [ordered]@{ 'Compact' = 'Compact'; 'Comfortable' = 'Comfortable'; 'Spacious' = 'Spacious' }
$CornerOptions  = [ordered]@{ 'Sharp' = 'Sharp'; 'Soft' = 'Soft'; 'Round' = 'Round' }
$UiFonts   = [ordered]@{ 'Segoe UI Variable' = 'Segoe UI Variable Text, Segoe UI'; 'Segoe UI' = 'Segoe UI'; 'Bahnschrift' = 'Bahnschrift, Segoe UI'; 'Calibri' = 'Calibri, Segoe UI'; 'Verdana' = 'Verdana, Segoe UI' }
$MonoFonts = [ordered]@{ 'Cascadia Mono' = 'Cascadia Mono, Consolas'; 'Consolas' = 'Consolas'; 'Lucida Console' = 'Lucida Console, Consolas'; 'Courier New' = 'Courier New' }
$Pages = [ordered]@{ TabLive = 'Live monitor'; TabAudit = 'Hardware audit'; TabOpt = 'Performance'; TabNet = 'Network latency'; TabStartup = 'Startup apps'; TabClean = 'Cleanup & debloat'; TabSafety = 'Safety & undo'; TabLook = 'Appearance' }
$PinnedPages = 'TabSafety', 'TabLook'

$DefaultSettings = [ordered]@{
    Theme = 'Graphite'; Accent = '#D9A441'; Scale = 1.0; Density = 'Comfortable'; Corners = 'Soft'
    UiFont = 'Segoe UI Variable Text, Segoe UI'; MonoFont = 'Cascadia Mono, Consolas'
    HiddenPages = @(); StartPage = 'TabLive'; AutoPurge = $false; AutoPurgeMb = 1024
}
$script:Settings = @{}
foreach ($k in $DefaultSettings.Keys) { $script:Settings[$k] = $DefaultSettings[$k] }
if (Test-Path -LiteralPath $Sync.SettingsPath) {
    try {
        $saved = Get-Content -LiteralPath $Sync.SettingsPath -Raw | ConvertFrom-Json
        foreach ($p in $saved.PSObject.Properties) { if ($script:Settings.ContainsKey($p.Name) -and $null -ne $p.Value) { $script:Settings[$p.Name] = $p.Value } }
        $script:Settings.HiddenPages = @($script:Settings.HiddenPages | Where-Object { $_ })
    } catch { }
}
function Save-Settings {
    try { [IO.File]::WriteAllText($Sync.SettingsPath, ($script:Settings | ConvertTo-Json -Depth 4), (New-Object Text.UTF8Encoding($false))) } catch { }
}
function New-Brush { param([string]$Hex) $b = New-Object Windows.Media.SolidColorBrush ([Windows.Media.ColorConverter]::ConvertFromString($Hex)); $b.Freeze(); return $b }
function Get-ColorRef { param([string]$Hex) $c = [Windows.Media.ColorConverter]::ConvertFromString($Hex); return [int]$c.R + 256 * [int]$c.G + 65536 * [int]$c.B }

$script:Hwnd = [IntPtr]::Zero
function Set-Theme {
    param([string]$Name)
    if (-not $Themes.Contains($Name)) { $Name = 'Graphite' }
    $th = $Themes[$Name]
    foreach ($k in $th.Keys) { if ($k -ne 'Dark') { Set-Res $k (New-Brush $th[$k]) } }
    $script:Settings.Theme = $Name
    if ($script:Hwnd -ne [IntPtr]::Zero) { [UO.Native]::StyleTitleBar($script:Hwnd, [bool]$th.Dark, (Get-ColorRef $th.Chrome)) }
    Update-ThemeCards
}
function Set-AccentColor {
    param([string]$Hex)
    if ($Hex -notmatch '^#[0-9A-Fa-f]{6}$') { return $false }
    $c = [Windows.Media.ColorConverter]::ConvertFromString($Hex)
    Set-Res 'Accent' (New-Brush $Hex)
    # readable text on the accent: relative luminance decides dark or light text
    $lum = (0.2126 * $c.R + 0.7152 * $c.G + 0.0722 * $c.B) / 255
    $onAccent = if ($lum -gt 0.5) { '#121315' } else { '#FFFFFF' }
    Set-Res 'OnAccent' (New-Brush $onAccent)
    $script:Settings.Accent = $Hex.ToUpper()
    $UI.AccentHex.Text = $Hex.ToUpper()
    return $true
}
function Set-UiScale   { param([double]$Value) $UI.RootScale.ScaleX = $Value; $UI.RootScale.ScaleY = $Value; $script:Settings.Scale = $Value }
function Set-Density {
    param([string]$Name)
    $d = switch ($Name) { 'Compact' { @(8, 5, 9) } 'Spacious' { @(10, 12, 20) } default { @(8, 8, 14) } }
    Set-Res 'RowPad' (New-Object Windows.Thickness($d[0], $d[1], $d[0], $d[1]))
    Set-Res 'OptGap' (New-Object Windows.Thickness(0, 0, 0, $d[2]))
    $script:Settings.Density = $Name
}
function Set-Corners {
    param([string]$Name)
    $r = switch ($Name) { 'Sharp' { @(0, 0) } 'Round' { @(8, 4) } default { @(3, 2) } }
    Set-Res 'Radius' (New-Object Windows.CornerRadius($r[0]))
    Set-Res 'RadiusSmall' (New-Object Windows.CornerRadius($r[1]))
    $script:Settings.Corners = $Name
}
function Set-UiFont   { param([string]$Family) $Window.FontFamily = New-Object Windows.Media.FontFamily($Family); $script:Settings.UiFont = $Family }
function Set-MonoFont { param([string]$Family) Set-Res 'Mono' (New-Object Windows.Media.FontFamily($Family)); $script:Settings.MonoFont = $Family }
function Update-PageVisibility {
    foreach ($p in $Pages.Keys) {
        $hidden = ($script:Settings.HiddenPages -contains $p) -and ($PinnedPages -notcontains $p)
        $UI[$p].Visibility = $(if ($hidden) { 'Collapsed' } else { 'Visible' })
    }
    if ($UI.Tabs.SelectedItem -and $UI.Tabs.SelectedItem.Visibility -ne 'Visible') { $UI.Tabs.SelectedItem = $UI.TabSafety }
}

function New-SegGroup {
    param($Panel, [string]$Group, $Options, $Current, [scriptblock]$OnPick)
    $Panel.Children.Clear()
    foreach ($label in $Options.Keys) {
        $rb = New-Object Windows.Controls.RadioButton
        $rb.Style = $Window.FindResource('Seg')
        $rb.GroupName = $Group
        $rb.Content = $label
        $rb.Tag = $Options[$label]
        if ("$($Options[$label])" -eq "$Current") { $rb.IsChecked = $true }
        $rb.Add_Checked($OnPick)
        [void]$Panel.Children.Add($rb)
    }
}
function Update-ThemeCards {
    foreach ($card in $UI.ThemePanel.Children) {
        if ($card.Tag -eq $script:Settings.Theme) { $card.SetResourceReference([Windows.Controls.Border]::BorderBrushProperty, 'Accent'); $card.BorderThickness = New-Object Windows.Thickness(2) }
        else { $card.BorderBrush = New-Brush $Themes[$card.Tag].ControlLine; $card.BorderThickness = New-Object Windows.Thickness(1) }
    }
}
function Build-AppearanceControls {
    # theme cards: a miniature of each theme drawn in its own colours
    $UI.ThemePanel.Children.Clear()
    foreach ($name in $Themes.Keys) {
        $th = $Themes[$name]
        $card = New-Object Windows.Controls.Border
        $card.Width = 150; $card.Height = 92; $card.Margin = New-Object Windows.Thickness(0, 0, 10, 10)
        $card.CornerRadius = New-Object Windows.CornerRadius(4); $card.Cursor = [Windows.Input.Cursors]::Hand
        $card.Background = New-Brush $th.Bg; $card.Tag = $name
        $g = New-Object Windows.Controls.Grid
        $nav = New-Object Windows.Controls.Border; $nav.Width = 34; $nav.HorizontalAlignment = 'Left'; $nav.Background = New-Brush $th.Nav; $nav.CornerRadius = New-Object Windows.CornerRadius(3, 0, 0, 3)
        $bar = New-Object Windows.Controls.Border; $bar.Width = 2; $bar.Height = 12; $bar.HorizontalAlignment = 'Left'; $bar.VerticalAlignment = 'Top'; $bar.Margin = New-Object Windows.Thickness(0, 14, 0, 0); $bar.SetResourceReference([Windows.Controls.Border]::BackgroundProperty, 'Accent')
        $panel = New-Object Windows.Controls.Border; $panel.Margin = New-Object Windows.Thickness(44, 12, 10, 34); $panel.Background = New-Brush $th.Panel; $panel.BorderBrush = New-Brush $th.Line; $panel.BorderThickness = New-Object Windows.Thickness(1); $panel.CornerRadius = New-Object Windows.CornerRadius(2)
        $line1 = New-Object Windows.Controls.Border; $line1.Height = 3; $line1.Width = 46; $line1.Margin = New-Object Windows.Thickness(8, 8, 0, 0); $line1.HorizontalAlignment = 'Left'; $line1.VerticalAlignment = 'Top'; $line1.Background = New-Brush $th.TextStrong
        $line2 = New-Object Windows.Controls.Border; $line2.Height = 3; $line2.Width = 66; $line2.Margin = New-Object Windows.Thickness(8, 16, 0, 0); $line2.HorizontalAlignment = 'Left'; $line2.VerticalAlignment = 'Top'; $line2.Background = New-Brush $th.Faint
        $panel.Child = (New-Object Windows.Controls.Grid)
        [void]$panel.Child.Children.Add($line1); [void]$panel.Child.Children.Add($line2)
        $label = New-Object Windows.Controls.TextBlock; $label.Text = $name; $label.Foreground = New-Brush $th.TextStrong; $label.FontSize = 12
        $label.Margin = New-Object Windows.Thickness(44, 0, 0, 10); $label.VerticalAlignment = 'Bottom'
        foreach ($el in $nav, $bar, $panel, $label) { [void]$g.Children.Add($el) }
        $card.Child = $g
        $card.Add_MouseLeftButtonUp({ param($s, $e) Set-Theme $s.Tag; Save-Settings })
        [void]$UI.ThemePanel.Children.Add($card)
    }
    Update-ThemeCards

    $UI.AccentPanel.Children.Clear()
    foreach ($hex in $AccentSwatches) {
        $sw = New-Object Windows.Controls.Border
        $sw.Width = 26; $sw.Height = 26; $sw.Margin = New-Object Windows.Thickness(0, 0, 8, 8)
        $sw.CornerRadius = New-Object Windows.CornerRadius(3); $sw.Cursor = [Windows.Input.Cursors]::Hand
        $sw.Background = New-Brush $hex; $sw.Tag = $hex; $sw.ToolTip = $hex
        $sw.Add_MouseLeftButtonUp({ param($s, $e) [void](Set-AccentColor $s.Tag); Save-Settings })
        [void]$UI.AccentPanel.Children.Add($sw)
    }

    New-SegGroup $UI.ScalePanel 'scale' $ScaleOptions $script:Settings.Scale { param($s, $e) Set-UiScale ([double]$s.Tag); Save-Settings }
    New-SegGroup $UI.DensityPanel 'density' $DensityOptions $script:Settings.Density { param($s, $e) Set-Density $s.Tag; Save-Settings }
    New-SegGroup $UI.CornerPanel 'corners' $CornerOptions $script:Settings.Corners { param($s, $e) Set-Corners $s.Tag; Save-Settings }
    New-SegGroup $UI.UiFontPanel 'uifont' $UiFonts $script:Settings.UiFont { param($s, $e) Set-UiFont $s.Tag; Save-Settings }
    New-SegGroup $UI.MonoFontPanel 'monofont' $MonoFonts $script:Settings.MonoFont { param($s, $e) Set-MonoFont $s.Tag; Save-Settings }

    $UI.PagePanel.Children.Clear()
    foreach ($p in $Pages.Keys) {
        if ($PinnedPages -contains $p) { continue }
        $cb = New-Object Windows.Controls.CheckBox
        $cb.Content = $Pages[$p]; $cb.Tag = $p; $cb.Margin = New-Object Windows.Thickness(0, 0, 20, 8)
        $cb.IsChecked = -not ($script:Settings.HiddenPages -contains $p)
        $cb.Add_Click({
            param($s, $e)
            $hidden = @($script:Settings.HiddenPages | Where-Object { $_ -ne $s.Tag })
            if (-not $s.IsChecked) { $hidden += $s.Tag }
            $script:Settings.HiddenPages = $hidden
            Update-PageVisibility; Save-Settings
        })
        [void]$UI.PagePanel.Children.Add($cb)
    }
    $startOpts = [ordered]@{}
    foreach ($p in $Pages.Keys) { $startOpts[$Pages[$p]] = $p }
    New-SegGroup $UI.StartPanel 'start' $startOpts $script:Settings.StartPage { param($s, $e) $script:Settings.StartPage = $s.Tag; Save-Settings }
}
function Set-AllAppearance {
    Set-Theme $script:Settings.Theme
    if (-not (Set-AccentColor $script:Settings.Accent)) { [void](Set-AccentColor '#D9A441') }
    Set-UiScale ([double]$script:Settings.Scale)
    Set-Density $script:Settings.Density
    Set-Corners $script:Settings.Corners
    Set-UiFont $script:Settings.UiFont
    Set-MonoFont $script:Settings.MonoFont
    Update-PageVisibility
}
Set-AllAppearance
Build-AppearanceControls

$UI.BtnAccentApply.Add_Click({
    $hex = $UI.AccentHex.Text.Trim()
    if (-not $hex.StartsWith('#')) { $hex = '#' + $hex }
    if (Set-AccentColor $hex) { Save-Settings } else { Show-Info 'Use a 6-digit hex colour such as #3FB8AF.' }
})
$UI.AccentHex.Add_KeyDown({ param($s, $e) if ($e.Key -eq 'Return') { $UI.BtnAccentApply.RaiseEvent((New-Object Windows.RoutedEventArgs([Windows.Controls.Primitives.ButtonBase]::ClickEvent))) } })
$UI.BtnLookReset.Add_Click({
    foreach ($k in 'Theme', 'Accent', 'Scale', 'Density', 'Corners', 'UiFont', 'MonoFont', 'HiddenPages', 'StartPage') { $script:Settings[$k] = $DefaultSettings[$k] }
    Set-AllAppearance; Build-AppearanceControls; Save-Settings
})

function Step-Scale {
    param([int]$Direction)
    $vals = @($ScaleOptions.Values)
    $i = [Array]::IndexOf($vals, [double]$script:Settings.Scale)
    if ($i -lt 0) { $i = 1 }
    $i = [Math]::Max(0, [Math]::Min($vals.Count - 1, $i + $Direction))
    if ($Direction -eq 0) { $i = 1 }
    Set-UiScale $vals[$i]
    Build-AppearanceControls; Save-Settings
}

# ================================================================ LIVE MONITOR
# A dedicated runspace samples the expensive counters (memory lists, GPU engines, process list) and
# runs auto-purge. It only samples while the Live page is visible (or auto-purge is on).
$Sync.MonitorStop   = $false
$Sync.MonitorActive = $false
$Sync.Metrics       = $null
$Sync.AutoPurge     = [bool]$script:Settings.AutoPurge
$Sync.AutoPurgeMb   = [int]$script:Settings.AutoPurgeMb
$SamplerCode = {
    $lastPurge = [datetime]::MinValue
    $tick = 0
    $gpu = $null
    while (-not $Sync.MonitorStop) {
        if (-not $Sync.MonitorActive -and -not $Sync.AutoPurge) { Start-Sleep -Milliseconds 400; continue }
        try {
            $m = Get-CimInstance Win32_PerfRawData_PerfOS_Memory -ErrorAction Stop
            $standby  = [double]$m.StandbyCacheCoreBytes + [double]$m.StandbyCacheNormalPriorityBytes + [double]$m.StandbyCacheReserveBytes
            $modified = [double]$m.ModifiedPageListBytes
            $free     = [double]$m.FreeAndZeroPageListBytes
            if ($Sync.MonitorActive) {
                if ($tick % 2 -eq 0) {
                    try {
                        $eng = @(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine -Filter "Name LIKE '%engtype_3D'" -ErrorAction Stop)
                        $gpu = [Math]::Min([double]100, [double](($eng | Measure-Object UtilizationPercentage -Sum).Sum))
                    } catch { $gpu = $null }
                }
                $procs = @(Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 14 | ForEach-Object {
                    [pscustomobject]@{ Name = $_.ProcessName; Id = $_.Id; WS = $_.WorkingSet64; Private = $_.PrivateMemorySize64 } })
                $Sync.Metrics = @{ Standby = $standby; Modified = $modified; Free = $free; Gpu = $gpu; Procs = $procs; Stamp = [DateTime]::Now.Ticks }
            }
            if ($Sync.AutoPurge -and ($free / 1MB) -lt $Sync.AutoPurgeMb -and $standby -gt 256MB -and ((Get-Date) - $lastPurge).TotalSeconds -ge 30) {
                $rc = [UO.Mem]::ListCommand(4)
                $lastPurge = Get-Date
                $txt = '{0:HH:mm:ss} ok   Auto-purge: free was {1:N0} MB (< {2} MB); released {3:N0} MB of standby cache (status 0x{4:X8}).' -f (Get-Date), ($free / 1MB), $Sync.AutoPurgeMb, ($standby / 1MB), $rc
                $Sync.Queue.Enqueue([pscustomobject]@{ Type = 'log'; Channel = 'monitor'; Text = $txt })
            }
        } catch { }
        $tick++
        Start-Sleep -Milliseconds 1000
    }
}
$SamplerRunspace = [runspacefactory]::CreateRunspace($iss)
$SamplerRunspace.Open()
$SamplerPS = [powershell]::Create()
$SamplerPS.Runspace = $SamplerRunspace
[void]$SamplerPS.AddScript($SamplerCode.ToString())

$script:Hist = @{}
foreach ($k in 'Cpu', 'Mem', 'Commit', 'Gpu') { $script:Hist[$k] = New-Object 'System.Collections.Generic.List[double]' }
$script:LastStamp = 0L
function Add-HistPoint { param([string]$Key, [double]$Value) $l = $script:Hist[$Key]; $l.Add($Value); while ($l.Count -gt 60) { $l.RemoveAt(0) } }
function Show-Sparkline {
    param($Canvas, $Data)
    $w = $Canvas.ActualWidth; $h = $Canvas.ActualHeight
    if ($w -le 0 -or $h -le 0 -or $Data.Count -lt 2) { return }
    $Canvas.Children.Clear()
    # fill the full width from the first samples; settles into a 60 s rolling window
    $n = [Math]::Max(2, $Data.Count); $dx = $w / ($n - 1); $start = 0
    $pts = New-Object Windows.Media.PointCollection
    $poly = New-Object Windows.Media.PointCollection
    $poly.Add((New-Object Windows.Point(($start * $dx), $h)))
    for ($i = 0; $i -lt $Data.Count; $i++) {
        $v = [Math]::Min([double]100, [Math]::Max([double]0, [double]$Data[$i]))
        $p = New-Object Windows.Point((($start + $i) * $dx), ($h - 1 - $v / 100 * ($h - 3)))
        $pts.Add($p); $poly.Add($p)
    }
    $poly.Add((New-Object Windows.Point((($n - 1) * $dx), $h)))
    $fill = New-Object Windows.Shapes.Polygon
    $fill.Points = $poly; $fill.Opacity = 0.14
    $fill.SetResourceReference([Windows.Shapes.Shape]::FillProperty, 'Accent')
    $line = New-Object Windows.Shapes.Polyline
    $line.Points = $pts; $line.StrokeThickness = 1.5; $line.StrokeLineJoin = 'Round'
    $line.SetResourceReference([Windows.Shapes.Shape]::StrokeProperty, 'Accent')
    [void]$Canvas.Children.Add($fill); [void]$Canvas.Children.Add($line)
}
function Update-Monitor {
    $cpu = [UO.Mem]::CpuPercent()
    $st = [UO.Mem]::Status()
    $total = [double]$st[0]; $avail = [double]$st[1]; $used = $total - $avail
    $limit = [double]$st[2]; $commit = $limit - [double]$st[3]
    $memPct = if ($total) { $used / $total * 100 } else { 0 }
    $comPct = if ($limit) { $commit / $limit * 100 } else { 0 }
    $UI.TileCpu.Text = '{0:N0}%' -f $cpu
    $UI.TileCpuSub.Text = $(if ($script:HW) { "$($script:HW.Cores) cores / $($script:HW.Threads) threads" } else { 'all cores' })
    $UI.TileMem.Text = '{0:N1} GB' -f ($used / 1GB)
    $UI.TileMemSub.Text = '{0:N0}% of {1:N1} GB' -f $memPct, ($total / 1GB)
    $UI.TileCommit.Text = '{0:N1} GB' -f ($commit / 1GB)
    $UI.TileCommitSub.Text = '{0:N0}% of {1:N1} GB limit' -f $comPct, ($limit / 1GB)
    Add-HistPoint 'Cpu' $cpu; Add-HistPoint 'Mem' $memPct; Add-HistPoint 'Commit' $comPct

    $m = $Sync.Metrics
    if ($m) {
        if ($null -ne $m.Gpu) { $UI.TileGpu.Text = '{0:N0}%' -f $m.Gpu; $UI.TileGpuSub.Text = '3D engine, all processes'; Add-HistPoint 'Gpu' $m.Gpu }
        else { $UI.TileGpu.Text = 'n/a'; $UI.TileGpuSub.Text = 'GPU counters unavailable' }
        $inUse = [Math]::Max([double]0, [double]($total - $m.Standby - $m.Modified - $m.Free))
        $UI.MemColUse.Width     = New-Object Windows.GridLength($inUse, 'Star')
        $UI.MemColMod.Width     = New-Object Windows.GridLength($m.Modified, 'Star')
        $UI.MemColStandby.Width = New-Object Windows.GridLength($m.Standby, 'Star')
        $UI.MemColFree.Width    = New-Object Windows.GridLength($m.Free, 'Star')
        $UI.LegUse.Text = 'in use ' + (Format-Bytes $inUse)
        $UI.LegMod.Text = 'modified ' + (Format-Bytes $m.Modified)
        $UI.LegStandby.Text = 'standby cache ' + (Format-Bytes $m.Standby)
        $UI.LegFree.Text = 'free ' + (Format-Bytes $m.Free)
        if ($m.Stamp -ne $script:LastStamp) {
            $script:LastStamp = $m.Stamp
            $selPid = if ($UI.ProcList.SelectedItem) { $UI.ProcList.SelectedItem.B } else { $null }
            $ProcItems.Clear()
            foreach ($p in $m.Procs) {
                $row = New-Object UO.RowItem -Property @{ A = "$($p.Name)"; B = "$($p.Id)"; C = (Format-Bytes $p.WS); D = (Format-Bytes $p.Private) }
                $ProcItems.Add($row)
                if ($selPid -and $row.B -eq $selPid) { $UI.ProcList.SelectedItem = $row }
            }
        }
    }
    Show-Sparkline $UI.SparkCpu $script:Hist.Cpu
    Show-Sparkline $UI.SparkMem $script:Hist.Mem
    Show-Sparkline $UI.SparkCommit $script:Hist.Commit
    Show-Sparkline $UI.SparkGpu $script:Hist.Gpu
}
$MonTimer = New-Object Windows.Threading.DispatcherTimer
$MonTimer.Interval = [TimeSpan]::FromSeconds(1)
$MonTimer.Add_Tick({ if ($UI.Tabs.SelectedItem -eq $UI.TabLive -and $Window.WindowState -ne 'Minimized') { Update-Monitor } })

$MemLock = @($UI.BtnPurgeStandby, $UI.BtnPurgeLow, $UI.BtnFlushModified, $UI.BtnTrimAll, $UI.BtnTrimProc)
foreach ($pair in @(@($UI.BtnPurgeStandby, 'PurgeStandby'), @($UI.BtnPurgeLow, 'PurgeLowStandby'), @($UI.BtnFlushModified, 'FlushModified'), @($UI.BtnTrimAll, 'TrimAll'))) {
    $pair[0].Tag = $pair[1]
    $pair[0].Add_Click({
        param($s, $e)
        Start-BackgroundTask -Channel 'monitor' -BusyKey 'memtool' -Label 'memory tool' -Lock $MemLock -Arguments @([string]$s.Tag) -Work { param($a) Invoke-MemoryCommand -Action $a }
    })
}
$UI.BtnTrimProc.Add_Click({
    $sel = $UI.ProcList.SelectedItem
    if (-not $sel) { Show-Info 'Select a process in the list first.'; return }
    Start-BackgroundTask -Channel 'monitor' -BusyKey 'memtool' -Label 'trim process' -Lock $MemLock -Arguments @([int]$sel.B) -Work { param($id) Invoke-TrimProcess -ProcessId $id }
})
$UI.AutoPurge.IsChecked = [bool]$script:Settings.AutoPurge
$UI.AutoPurgeMb.Text = "$($script:Settings.AutoPurgeMb)"
$UI.AutoPurge.Add_Click({
    $Sync.AutoPurge = [bool]$UI.AutoPurge.IsChecked
    $script:Settings.AutoPurge = $Sync.AutoPurge; Save-Settings
    Write-UiLog 'monitor' $(if ($Sync.AutoPurge) { "Auto-purge on: below $($Sync.AutoPurgeMb) MB free." } else { 'Auto-purge off.' })
})
$UI.AutoPurgeMb.Add_LostFocus({
    $v = 0
    if ([int]::TryParse($UI.AutoPurgeMb.Text.Trim(), [ref]$v) -and $v -ge 128 -and $v -le 65536) {
        $Sync.AutoPurgeMb = $v; $script:Settings.AutoPurgeMb = $v; Save-Settings
    } else { $UI.AutoPurgeMb.Text = "$($Sync.AutoPurgeMb)" }
})

# ================================================================ STARTUP APPS
function Update-StartupSummary {
    $on = @($StartupItems | Where-Object { $_.Enabled }).Count
    $pending = @($StartupItems | Where-Object { $_.Changed }).Count
    $UI.StartupSummary.Text = '{0} entries   {1} enabled   {2} pending' -f $StartupItems.Count, $on, $pending
}
function Start-StartupLoad {
    Start-BackgroundTask -Channel 'startup' -Label 'reading startup entries' -Lock @($UI.BtnStartupApply, $UI.BtnStartupReload) -Work { Get-StartupEntries } -OnComplete {
        param($out)
        $StartupItems.Clear()
        foreach ($e in $out) {
            if (-not $e.ValueName) { continue }
            $it = New-Object UO.StartupItem
            $it.Name = "$($e.Name)"; $it.Command = "$($e.Command)"; $it.Publisher = "$($e.Publisher)"; $it.Source = "$($e.Source)"
            $it.ApprovedKey = "$($e.ApprovedKey)"; $it.ValueName = "$($e.ValueName)"
            $it.Original = [bool]$e.Enabled
            $it.Enabled = [bool]$e.Enabled
            $it.Add_PropertyChanged({ param($s, $a) if ($a.PropertyName -eq 'Changed') { Update-StartupSummary } })
            $StartupItems.Add($it)
        }
        Update-StartupSummary
    }
}
$UI.BtnStartupReload.Add_Click({ Start-StartupLoad })
$UI.BtnStartupApply.Add_Click({
    $changes = @($StartupItems | Where-Object { $_.Changed } | ForEach-Object { @{ ApprovedKey = $_.ApprovedKey; ValueName = $_.ValueName; Name = $_.Name; Enable = $_.Enabled } })
    if (-not $changes.Count) { Show-Info 'Nothing changed - tick or untick entries first.'; return }
    $lines = ($changes | ForEach-Object { '  {0}  {1}' -f $(if ($_.Enable) { 'enable ' } else { 'disable' }), $_.Name }) -join "`n"
    if (-not (Confirm-Action ("Apply {0} startup change(s)?`n`n{1}`n`nEach is recorded for 'Undo all changes'." -f $changes.Count, $lines))) { return }
    Start-BackgroundTask -Channel 'startup' -Label 'applying startup changes' -Lock @($UI.BtnStartupApply, $UI.BtnStartupReload) -Arguments @(, [object[]]$changes) -Work { param($c) Set-StartupEntries -Changes $c } -OnComplete {
        param($out)
        Update-JournalView
        Start-StartupLoad
    }
})

# ---------- cleanup list
foreach ($t in Get-CleanupTargets) {
    $CleanItems.Add((New-Object UO.CheckItem -Property @{ Key = $t.Key; Name = $t.Name; Detail = $t.Note; Size = '--'; Selected = [bool]$t.Default }))
}

# ---------- audit page
$UI.BtnScan.Add_Click({ Start-Audit })
$UI.BtnCopyReport.Add_Click({
    if ($AuditItems.Count -eq 0) { return }
    $sb = New-Object Text.StringBuilder
    [void]$sb.AppendLine("Ultimate Optimizer audit - $(Get-Date -Format 'yyyy-MM-dd HH:mm')")
    [void]$sb.AppendLine($UI.HwSummary.Text)
    [void]$sb.AppendLine('')
    foreach ($i in $AuditItems) { [void]$sb.AppendLine(('{0,-14} {1,-9} {2,-30} {3}' -f $i.Status, $i.Category, $i.Check, $i.Detail)) }
    [Windows.Clipboard]::SetText($sb.ToString())
    Write-UiLog 'audit' 'Report copied to the clipboard.'
})
$IntegrityLock = @($UI.BtnDism, $UI.BtnSfc)
$UI.BtnDism.Add_Click({
    $UI.IntegrityBar.Value = 0
    Start-BackgroundTask -Channel 'audit' -BusyKey 'integrity' -Label 'DISM RestoreHealth' -Lock $IntegrityLock -Work { Invoke-IntegrityTool -Tool DISM }
})
$UI.BtnSfc.Add_Click({
    $UI.IntegrityBar.Value = 0
    Start-BackgroundTask -Channel 'audit' -BusyKey 'integrity' -Label 'SFC scan' -Lock $IntegrityLock -Work { Invoke-IntegrityTool -Tool SFC }
})

# ---------- performance page
$OptMap = [ordered]@{
    OptUltimate = 'UltimatePlan'; OptLaptopBalanced = 'LaptopBalanced'; OptUnpark = 'Unpark'; OptProcMax = 'ProcMax'; OptPrioSep = 'PrioritySep'
    OptGameMode = 'GameMode'; OptHags = 'Hags'; OptTrim = 'Trim'; OptMpo = 'Mpo'; OptNvMsi = 'NvMsi'; OptNvTelemetry = 'NvTelemetry'
    OptAmdUlps = 'AmdUlps'; OptAmdShader = 'AmdShader'; OptPowerThrottle = 'PowerThrottle'; OptTelemetry = 'Telemetry'; OptGameDvr = 'GameDvr'; OptBgApps = 'BgApps'
}
$UI.BtnOptNone.Add_Click({ foreach ($k in $OptMap.Keys) { $UI[$k].IsChecked = $false } })
$script:RecommendedOpts = $null
$UI.BtnPresetRec.Add_Click({
    if (-not $script:RecommendedOpts) { Show-Info 'Wait for the hardware scan - the recommendation is based on it.'; return }
    foreach ($k in $OptMap.Keys) { $UI[$k].IsChecked = [bool]$script:RecommendedOpts[$k] }
    Write-UiLog 'optimize' 'Preset: recommended for this machine.'
})
$UI.BtnPresetMax.Add_Click({
    foreach ($k in $OptMap.Keys) { $UI[$k].IsChecked = ($k -notin 'OptMpo', 'OptLaptopBalanced') }
    Write-UiLog 'optimize' 'Preset: maximum performance (everything except the MPO workaround). Expect higher idle power draw.'
})
$UI.BtnPresetMin.Add_Click({
    foreach ($k in $OptMap.Keys) { $UI[$k].IsChecked = ($k -in 'OptProcMax', 'OptTrim', 'OptGameMode') }
    Write-UiLog 'optimize' 'Preset: minimal - only fixes for misconfiguration (CPU cap, TRIM, Game Mode).'
})
$UI.BtnApplyOpt.Add_Click({
    if (-not $script:HW) { Show-Info 'Wait for the hardware scan to finish first - the options depend on it.'; return }
    $sel = @(foreach ($k in $OptMap.Keys) { $cb = $UI[$k]; if ($cb.IsChecked -and $cb.IsVisible) { $OptMap[$k] } })
    if ($sel.Count -eq 0) { Show-Info 'Nothing is ticked.'; return }
    if ($sel -contains 'UltimatePlan' -and $sel -contains 'LaptopBalanced') { $sel = @($sel | Where-Object { $_ -ne 'LaptopBalanced' }) }
    if (-not (Confirm-Action ("Apply {0} change(s)?`n`nA System Restore point and .reg backups are made first; every change is recorded for 'Undo all changes'." -f $sel.Count))) { return }
    Start-BackgroundTask -Channel 'optimize' -Label 'applying optimizations' -Lock @($UI.BtnApplyOpt, $UI.BtnUndoAll, $UI.BtnUndoHeader) -Arguments ([object[]]@([string[]]$sel, $script:HW)) `
        -Work { param($opts, $hw) Invoke-Optimizations -Options $opts -HW $hw } -OnComplete {
            param($out)
            Update-JournalView
            $r = Get-LastOutput $out
            if ($r -is [hashtable] -and $r.Reboot) { Show-Info 'Done. Restart Windows to finish - GPU scheduling, MSI mode, MPO and ULPS are read at boot.' }
        }
})
$UI.BtnNvPanel.Add_Click({
    $candidates = @(
        'shell:AppsFolder\NVIDIACorp.NVIDIAControlPanel_56jybvy8sckqj!NVIDIACorp.NVIDIAControlPanel',
        "$env:ProgramFiles\NVIDIA Corporation\Control Panel Client\nvcplui.exe"
    )
    $opened = $false
    foreach ($c in $candidates) {
        if ($c -like 'shell:*' -or (Test-Path -LiteralPath $c)) {
            try { Start-Process -FilePath 'explorer.exe' -ArgumentList $c -ErrorAction Stop; $opened = $true; break } catch { }
        }
    }
    if (-not $opened) { Show-Info 'NVIDIA Control Panel was not found. Install it from the Microsoft Store (NVIDIA Control Panel) or use the NVIDIA App.' }
})

# ---------- network page
$NetLockAll = @($UI.BtnApplyAdapters, $UI.BtnApplyTcp, $UI.BtnDnsBench, $UI.BtnFlushDns, $UI.BtnWinsock)
$UI.BtnApplyAdapters.Add_Click({
    $o = @()
    if ($UI.NetRoam.IsChecked)       { $o += 'Roam' }
    if ($UI.NetThroughput.IsChecked) { $o += 'Throughput' }
    if ($UI.NetWifiPs.IsChecked)     { $o += 'WifiPs' }
    if ($UI.NetEee.IsChecked)        { $o += 'Eee' }
    if ($UI.NetCoalesce.IsChecked)   { $o += 'Coalesce' }
    if ($UI.NetBuffers.IsChecked)    { $o += 'Buffers' }
    if (-not $o.Count) { Show-Info 'Nothing is ticked.'; return }
    if (-not (Confirm-Action 'Tune network adapters now? Each changed adapter restarts, so the connection drops for a few seconds.')) { return }
    $ram = if ($script:HW) { [double]$script:HW.TotalRamGB } else { 8 }
    Start-BackgroundTask -Channel 'network' -Label 'adapter tuning' -Lock $NetLockAll -Arguments ([object[]]@([string[]]$o, $ram)) -Work { param($opts, $ram) Invoke-AdapterTuning -Options $opts -RamGB $ram } -OnComplete { param($out) Update-JournalView }
})
$UI.BtnApplyTcp.Add_Click({
    $o = @()
    if ($UI.TcpAutotune.IsChecked) { $o += 'AutoTune' }
    if ($UI.TcpRss.IsChecked)      { $o += 'Rss' }
    if ($UI.TcpEcn.IsChecked)      { $o += 'Ecn' }
    if (-not $o.Count) { Show-Info 'Nothing is ticked.'; return }
    Start-BackgroundTask -Channel 'network' -Label 'TCP tuning' -Lock $NetLockAll -Arguments @(, [string[]]$o) -Work { param($opts) Invoke-TcpTuning -Options $opts } -OnComplete { param($out) Update-JournalView }
})
$UI.BtnDnsBench.Add_Click({
    $DnsItems.Clear()
    $entries = New-Object System.Collections.ArrayList
    foreach ($p in Get-DnsProviders) { [void]$entries.Add([pscustomobject]@{ Name = $p.Name; Primary = $p.Primary; Secondary = $p.Secondary; Public = $true }) }
    $cur = @(Get-CurrentDnsServers)
    $known = @($entries | ForEach-Object { $_.Primary; $_.Secondary })
    if ($cur.Count -and $known -notcontains $cur[0]) {
        [void]$entries.Add([pscustomobject]@{ Name = 'Current (yours)'; Primary = $cur[0]; Secondary = $(if ($cur.Count -gt 1) { $cur[1] } else { '' }); Public = $false })
    }
    foreach ($e in $entries) { $DnsItems.Add((New-Object UO.DnsItem -Property @{ Provider = $e.Name; Primary = $e.Primary; Secondary = "$($e.Secondary)" })) }
    Start-BackgroundTask -Channel 'network' -Label 'DNS benchmark' -Lock $NetLockAll -Arguments ([object[]]@($entries.ToArray(), [bool]$UI.DnsAutoApply.IsChecked)) `
        -Work { param($entries, $apply) Invoke-DnsBenchmark -Entries $entries -Apply $apply } -OnComplete { param($out) Update-DnsCurrent; Update-JournalView }
})
$UI.BtnFlushDns.Add_Click({
    Start-BackgroundTask -Channel 'network' -Label 'flush DNS' -Lock $NetLockAll -Work {
        Clear-DnsClientCache -ErrorAction SilentlyContinue
        $o = ipconfig /flushdns 2>&1 | Out-String
        Write-Log ($o.Trim() -replace '\s+', ' ') 'OK'
    }
})
$UI.BtnWinsock.Add_Click({
    if (-not (Confirm-Action "Reset the Winsock catalog?`n`nThis repairs broken socket providers (VPN/antivirus leftovers). It cannot be undone from the journal, and a restart is required. A restore point is made first.")) { return }
    Start-BackgroundTask -Channel 'network' -Label 'Winsock reset' -Lock $NetLockAll -Work {
        if (-not (Initialize-SafetyNet 'Winsock reset')) { return }
        $o = netsh winsock reset 2>&1 | Out-String
        Write-Log ($o.Trim() -replace '\s+', ' ') 'OK'
        Write-Log 'Restart Windows to complete the Winsock reset.' 'WARN'
    }
})

# ---------- cleanup page
$UI.BtnCleanScan.Add_Click({ Start-CleanMeasure })
$UI.BtnClean.Add_Click({
    $keys = @($CleanItems | Where-Object { $_.Selected } | ForEach-Object { $_.Key })
    if (-not $keys.Count) { Show-Info 'Nothing is ticked.'; return }
    if (-not (Confirm-Action ("Delete the contents of {0} cache location(s)? Files in use are skipped." -f $keys.Count))) { return }
    Start-BackgroundTask -Channel 'cleanup' -Label 'cleaning' -Lock @($UI.BtnClean, $UI.BtnCleanScan) -Arguments @(, [string[]]$keys) -Work { param($k) Invoke-Cleanup -Keys $k } -OnComplete {
        param($out)
        $r = Get-LastOutput $out
        if ($null -ne $r) { $UI.CleanFreed.Text = 'freed  ' + (Format-Bytes ([double]$r)) }
    }
})
$UI.BtnAppxLoad.Add_Click({ Start-AppxLoad })
$UI.AppxShowAll.Add_Click({ Start-AppxLoad })
$UI.BtnAppxRemove.Add_Click({
    $sel = @($AppxItems | Where-Object { $_.Selected })
    if (-not $sel.Count) { Show-Info 'Tick the apps you want to remove first.'; return }
    $names = ($sel | ForEach-Object { '  - ' + $_.Name }) -join "`n"
    if (-not (Confirm-Action ("Remove these apps for your account?`n`n{0}`n`nThey can be reinstalled from the Microsoft Store. App removal is not part of 'Undo all changes'." -f $names))) { return }
    $keys = [string[]]($sel | ForEach-Object { $_.Key })
    Start-BackgroundTask -Channel 'cleanup' -BusyKey 'appx' -Label 'removing apps' -Lock @($UI.BtnAppxRemove, $UI.BtnAppxLoad) -Arguments ([object[]]@($keys, [bool]$UI.AppxDeprovision.IsChecked)) `
        -Work { param($n, $dep) Remove-AppxSelected -Names $n -Deprovision $dep } -OnComplete { param($out) Start-AppxLoad }
})

# ---------- safety page
$UndoLock = @($UI.BtnUndoAll, $UI.BtnUndoHeader, $UI.BtnApplyOpt, $UI.BtnApplyAdapters, $UI.BtnApplyTcp, $UI.BtnDnsBench)
$DoUndo = {
    $count = @(Read-Journal).Count
    if ($count -eq 0) { Show-Info 'Nothing to undo - no changes are recorded.'; return }
    if (-not (Confirm-Action ("Revert all {0} recorded change(s) to their original values?" -f $count))) { return }
    $UI.Tabs.SelectedItem = $UI.TabSafety
    Start-BackgroundTask -Channel 'safety' -Label 'undo all' -Lock $UndoLock -Work { Invoke-UndoAll } -OnComplete {
        param($out)
        Update-JournalView
        $r = Get-LastOutput $out
        if ($r -is [hashtable]) { Show-Info ("Reverted {0} change(s), {1} failed.`n`nRestart Windows so driver-level settings reload." -f $r.Restored, $r.Failed) }
    }
}
$UI.BtnUndoAll.Add_Click($DoUndo)
$UI.BtnUndoHeader.Add_Click($DoUndo)
$UI.BtnMakeRP.Add_Click({
    Start-BackgroundTask -Channel 'safety' -Label 'creating restore point' -Lock @($UI.BtnMakeRP) -Work { $null = Initialize-SafetyNet -Reason 'Manual checkpoint' -Force }
})
$UI.BtnRestoreUI.Add_Click({ Start-Process -FilePath "$env:SystemRoot\System32\rstrui.exe" })
$UI.BtnOpenBackup.Add_Click({
    $dir = $Sync.BackupDir
    if (-not $dir) {
        $dir = Get-ChildItem -LiteralPath ([Environment]::GetFolderPath('Desktop')) -Directory -Filter 'UltimateOptimizer_Backup_*' -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
    }
    if ($dir -and (Test-Path -LiteralPath $dir)) { Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$dir`"" }
    else { Show-Info 'No backup folder yet - one is created on the first change.' }
})
$UI.AllowNoRP.Add_Click({ $Sync.AllowWithoutRestorePoint = [bool]$UI.AllowNoRP.IsChecked })

# ---------- window lifecycle
$Window.Add_SourceInitialized({
    try {
        $script:Hwnd = (New-Object Windows.Interop.WindowInteropHelper($Window)).Handle
        $th = $Themes[$script:Settings.Theme]
        if ($th) { [UO.Native]::StyleTitleBar($script:Hwnd, [bool]$th.Dark, (Get-ColorRef $th.Chrome)) }
    } catch { }
})
$script:Started = $false
$Window.Add_ContentRendered({
    if ($script:Started) { return }
    $script:Started = $true
    $Timer.Start()
    $MonTimer.Start()
    [void]$SamplerPS.BeginInvoke()
    [void][UO.Mem]::CpuPercent()
    Write-UiLog 'safety' "Journal: $($Sync.JournalPath)"
    if ($Sync.AutoPurge) { Write-UiLog 'monitor' "Auto-purge on: below $($Sync.AutoPurgeMb) MB free." }
    $start = $UI[$script:Settings.StartPage]
    if ($start -and $start.Visibility -eq 'Visible') { $UI.Tabs.SelectedItem = $start }
    $Sync.MonitorActive = ($UI.Tabs.SelectedItem -eq $UI.TabLive)
    Update-JournalView
    Update-DnsCurrent
    Start-Audit
    Start-CleanMeasure
})
$Window.Add_Closing({
    param($s, $e)
    if ($script:Jobs.Count -gt 0) {
        if (-not (Confirm-Action 'A task is still running. Close anyway? (Running system tools such as DISM/SFC continue in the background.)')) { $e.Cancel = $true; return }
    }
    $Timer.Stop()
    $MonTimer.Stop()
    $Sync.MonitorStop = $true
    foreach ($j in $script:Jobs) { try { $j.PS.BeginStop($null, $null) | Out-Null } catch { } }
})
$Window.Add_PreviewKeyDown({
    param($s, $e)
    $ctrl = ([Windows.Input.Keyboard]::Modifiers -band [Windows.Input.ModifierKeys]::Control) -ne 0
    $key = $e.Key
    if ($ctrl -and $key -ge [Windows.Input.Key]::D1 -and $key -le [Windows.Input.Key]::D9) {
        $idx = [int]$key - [int][Windows.Input.Key]::D1
        $vis = @($UI.Tabs.Items | Where-Object { $_.Visibility -eq 'Visible' })
        if ($idx -lt $vis.Count) { $UI.Tabs.SelectedItem = $vis[$idx]; $e.Handled = $true }
    }
    elseif ($ctrl -and ($key -eq 'OemPlus' -or $key -eq 'Add')) { Step-Scale 1; $e.Handled = $true }
    elseif ($ctrl -and ($key -eq 'OemMinus' -or $key -eq 'Subtract')) { Step-Scale -1; $e.Handled = $true }
    elseif ($ctrl -and ($key -eq 'D0' -or $key -eq 'NumPad0')) { Step-Scale 0; $e.Handled = $true }
    elseif ($ctrl -and $key -eq 'T') {
        $names = @($Themes.Keys)
        $i = ([Array]::IndexOf($names, $script:Settings.Theme) + 1) % $names.Count
        Set-Theme $names[$i]; Save-Settings
        Write-UiLog 'safety' "Theme: $($names[$i])"
        $e.Handled = $true
    }
    elseif ($key -eq 'F5') {
        switch ($UI.Tabs.SelectedItem.Name) {
            'TabAudit'   { Start-Audit }
            'TabNet'     { Update-DnsCurrent }
            'TabStartup' { Start-StartupLoad }
            'TabClean'   { Start-CleanMeasure }
            'TabSafety'  { Update-JournalView }
        }
        $e.Handled = $true
    }
})
$Window.Dispatcher.Add_UnhandledException({
    param($s, $e)
    $e.Handled = $true
    try { [IO.File]::AppendAllText($Sync.LogFile, ("{0:yyyy-MM-dd HH:mm:ss} [ui] unhandled: {1}`r`n" -f (Get-Date), $e.Exception)) } catch { }
    try { Write-UiLog 'safety' ("internal error: " + $e.Exception.Message) } catch { }
})
# Cleanup list starts measured; app list loads when the cleanup page is first opened.
$script:AppxLoaded = $false
$script:StartupLoaded = $false
$UI.Tabs.Add_SelectionChanged({
    param($s, $e)
    if ($e.OriginalSource -ne $UI.Tabs) { return }
    $Sync.MonitorActive = ($UI.Tabs.SelectedItem -eq $UI.TabLive)
    if ($UI.Tabs.SelectedItem -eq $UI.TabClean -and -not $script:AppxLoaded) { $script:AppxLoaded = $true; Start-AppxLoad }
    if ($UI.Tabs.SelectedItem -eq $UI.TabStartup -and -not $script:StartupLoaded) { $script:StartupLoaded = $true; Start-StartupLoad }
})
#endregion

#region ---------------------------------------------------------------- run
[UO.Native]::HideConsole()
try {
    [void]$Window.ShowDialog()
} catch {
    try { [IO.File]::AppendAllText($Sync.LogFile, ("{0:yyyy-MM-dd HH:mm:ss} fatal: {1}`r`n" -f (Get-Date), $_.Exception)) } catch { }
    [void][Windows.MessageBox]::Show("Ultimate Optimizer stopped unexpectedly:`n`n$($_.Exception.Message)`n`nDetails: $($Sync.LogFile)", 'Ultimate Optimizer', 'OK', 'Error')
} finally {
    $Timer.Stop()
    $Sync.MonitorStop = $true
    try { $SamplerPS.Stop(); $SamplerPS.Dispose(); $SamplerRunspace.Close() } catch { }
    try { $Pool.Close(); $Pool.Dispose() } catch { }
}
#endregion
