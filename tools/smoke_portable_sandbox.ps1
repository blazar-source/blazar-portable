# BLAZAR Portable alpha.5: native NSIS GUI acceptance in Windows Sandbox.
# The .wsb configuration must map only E:\...\payload (read-only) and
# E:\...\results (writeable) to C:\BlazarPilot inside the disposable guest.
# NEVER execute this script on the host desktop or a real user profile.

$ErrorActionPreference = 'Stop'
$guestRoot = 'C:\BlazarPilot'
$installer = Join-Path $guestRoot 'payload\BLAZAR-Portable-Setup-alpha5-unsigned.exe'
$resultDir = Join-Path $guestRoot 'results'

function Write-Receipt([string]$Line) {
    $entry = "$(Get-Date -Format 'yyyy-MM-ddTHH:mm:ssK') $Line"
    Add-Content -LiteralPath (Join-Path $resultDir 'sandbox-test.log') -Value $entry -Encoding UTF8
    Write-Host $entry
}

try {
    if ($env:USERNAME -ne 'WDAGUtilityAccount') {
        throw 'Refusing to run outside a default Windows Sandbox guest (WDAGUtilityAccount).'
    }
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) {
        throw "Private alpha.5 installer is missing from the read-only guest payload folder."
    }
    if (-not (Test-Path -LiteralPath $resultDir -PathType Container)) {
        throw 'The dedicated results folder is not mounted; refusing tests without a log.'
    }

    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.Text;

public static class BlazarNsisDialog {
    private delegate bool EnumWindowProc(IntPtr hwnd, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern bool EnumWindows(EnumWindowProc callback, IntPtr parameter);
    [DllImport("user32.dll")]
    private static extern bool EnumChildWindows(IntPtr parent, EnumWindowProc callback, IntPtr parameter);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetWindowText(IntPtr hwnd, StringBuilder buffer, int size);
    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern int GetClassName(IntPtr hwnd, StringBuilder buffer, int size);
    [DllImport("user32.dll")]
    private static extern bool IsWindowVisible(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern bool IsWindowEnabled(IntPtr hwnd);
    [DllImport("user32.dll")]
    private static extern IntPtr GetDlgItem(IntPtr parent, int id);
    [DllImport("user32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SendMessageTimeout(IntPtr hwnd, uint msg, IntPtr wParam,
        IntPtr lParam, uint flags, uint timeout, out IntPtr result);

    private static string GetText(IntPtr hwnd) {
        var buffer = new StringBuilder(512);
        GetWindowText(hwnd, buffer, buffer.Capacity);
        return buffer.ToString();
    }
    private static string GetClass(IntPtr hwnd) {
        var buffer = new StringBuilder(128);
        GetClassName(hwnd, buffer, buffer.Capacity);
        return buffer.ToString();
    }
    private static IntPtr SendSafe(IntPtr hwnd, uint msg, IntPtr wp, IntPtr lp) {
        IntPtr result;
        if (SendMessageTimeout(hwnd, msg, wp, lp, 2, 5000, out result) == IntPtr.Zero)
            throw new InvalidOperationException("Native NSIS UI message timed out: " + msg);
        return result;
    }

    public static IntPtr FindWizard() {
        IntPtr found = IntPtr.Zero;
        bool ambiguous = false;
        EnumWindows(delegate(IntPtr hwnd, IntPtr parameter) {
            if (IsWindowVisible(hwnd) && GetClass(hwnd) == "#32770" &&
                GetText(hwnd).Contains("BLAZAR MCP Bridge Portable")) {
                if (found != IntPtr.Zero) ambiguous = true;
                found = hwnd;
            }
            return true;
        }, IntPtr.Zero);
        if (ambiguous) throw new InvalidOperationException("Multiple BLAZAR dialogs; refusing UI action.");
        return found;
    }
    public static string NextCaption(IntPtr dialog) {
        var next = GetDlgItem(dialog, 1); // NSIS MUI2 Next/Finish button ID
        if (next == IntPtr.Zero || GetClass(next) != "Button")
            throw new InvalidOperationException("Expected native NSIS Next button ID=1 missing.");
        return GetText(next);
    }
    public static bool NextEnabled(IntPtr dialog) {
        var next = GetDlgItem(dialog, 1);
        return next != IntPtr.Zero && IsWindowEnabled(next);
    }
    public static void Next(IntPtr dialog) {
        if (!NextEnabled(dialog)) throw new InvalidOperationException("NSIS Next is disabled.");
        SendSafe(dialog, 0x0111, new IntPtr(1), GetDlgItem(dialog, 1)); // WM_COMMAND / BN_CLICKED
    }
    public static void DisableAutoLaunch(IntPtr dialog) {
        EnumChildWindows(dialog, delegate(IntPtr child, IntPtr parameter) {
            if (GetClass(child) == "Button" &&
                GetText(child).Contains("Запустить мастер настройки BLAZAR")) {
                if (SendSafe(child, 0x00F0, IntPtr.Zero, IntPtr.Zero) == new IntPtr(1))
                    SendSafe(child, 0x00F5, IntPtr.Zero, IntPtr.Zero); // BM_CLICK
            }
            return true;
        }, IntPtr.Zero);
    }
}
'@

    function Wait-For([scriptblock]$Condition, [int]$Seconds, [string]$Label) {
        $deadline = [DateTime]::UtcNow.AddSeconds($Seconds)
        while ([DateTime]::UtcNow -lt $deadline) {
            $value = & $Condition
            if ($value) { return $value }
            Start-Sleep -Milliseconds 200
        }
        $window = [BlazarNsisDialog]::FindWizard()
        $title = if ($window -ne [IntPtr]::Zero) { [BlazarNsisDialog]::NextCaption($window) } else { 'No NSIS dialog' }
        throw "Timed out waiting for $Label; current Next=$title"
    }
    function Is-Finish([string]$Text) {
        return (($Text -replace '&', '').Trim() -match 'Готово|Завершить|Finish|Close|Закрыть')
    }
    function Invoke-Wizard([string]$File, [string]$Mode, [scriptblock]$Ready) {
        if (-not (Test-Path -LiteralPath $File -PathType Leaf)) { throw "Executable absent: $File" }
        $process = Start-Process -FilePath $File -PassThru
        $window = Wait-For { [BlazarNsisDialog]::FindWizard() } 40 'NSIS welcome dialog'
        $caption = [BlazarNsisDialog]::NextCaption($window)
        if (Is-Finish $caption) { throw 'Unexpected Finish instead of welcome.' }
        Write-Receipt "GUI_VISIBLE $Mode Welcome=$caption"
        [BlazarNsisDialog]::Next($window)
        if ($Mode -eq 'Uninstall') {
            $window = Wait-For {
                $w = [BlazarNsisDialog]::FindWizard()
                if ($w -ne [IntPtr]::Zero -and [BlazarNsisDialog]::NextEnabled($w) -and
                    [BlazarNsisDialog]::NextCaption($w) -match 'Удалить|Uninstall') { return $w }
            } 35 'uninstall confirmation'
            Write-Receipt "GUI_CONFIRM $([BlazarNsisDialog]::NextCaption($window))"
            [BlazarNsisDialog]::Next($window)
        }
        $window = Wait-For {
            $w = [BlazarNsisDialog]::FindWizard()
            if ($w -ne [IntPtr]::Zero -and (& $Ready) -and
                [BlazarNsisDialog]::NextEnabled($w) -and
                (Is-Finish ([BlazarNsisDialog]::NextCaption($w)))) { return $w }
        } 150 "$Mode Finish dialog"
        if ($Mode -ne 'Uninstall') { [BlazarNsisDialog]::DisableAutoLaunch($window) }
        Write-Receipt "GUI_FINISH $Mode $([BlazarNsisDialog]::NextCaption($window))"
        [BlazarNsisDialog]::Next($window)
        $null = Wait-For { [BlazarNsisDialog]::FindWizard() -eq [IntPtr]::Zero } 30 'dialog close'
        if (-not $process.WaitForExit(15000)) { throw "NSIS $Mode launcher did not exit." }
        if ($process.ExitCode -ne 0) { throw "NSIS $Mode exit code $($process.ExitCode)" }
    }

    $target = Join-Path $env:LOCALAPPDATA 'Programs\BLAZAR-MCP-Portable'
    $settings = Join-Path $env:LOCALAPPDATA 'Blazar\Portable\settings.json'
    $uninstallKey = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\BLAZAR-MCP-Portable'
    if ((Test-Path $target) -or (Test-Path $settings) -or (Test-Path $uninstallKey)) {
        throw 'Unexpected preexisting app/user data in Sandbox; refusing overwrite.'
    }
    $core = Join-Path $target 'BLAZAR-Portable.exe'
    $repair = Join-Path $target 'Repair-BLAZAR-Portable.exe'
    $uninstall = Join-Path $target 'Uninstall-BLAZAR-Portable.exe'
    $resource = Join-Path $target '_internal\portable\modules.json'
    $owner = Join-Path $target '.blazar-portable-gui.owner'
    Write-Receipt 'SANDBOX_STARTED network=disabled gpu=disabled payload=read-only'

    Invoke-Wizard $installer 'Install' {
        (Test-Path $core) -and (Test-Path $repair) -and (Test-Path $uninstall) -and
        (Test-Path $owner) -and (Test-Path $resource) -and (Test-Path $uninstallKey)
    }
    if ((Get-Content -LiteralPath $owner -Raw).Trim() -ne 'BLAZAR-MCP-PORTABLE-USER-INSTALL-v1') {
        throw 'Ownership marker incorrect after GUI setup.'
    }
    $receipt = (& $core '--package-check' | Out-String | ConvertFrom-Json)
    if ($LASTEXITCODE -ne 0 -or -not $receipt.ok -or -not $receipt.frozen -or $receipt.core_tools -ne 1) {
        throw 'Bundled Python-free Core package check failed.'
    }
    Write-Receipt 'SANDBOX_NATIVE_GUI_INSTALL_PASS'

    $expectedHash = (Get-FileHash -LiteralPath $resource -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($resource, 'intentionally corrupted in disposable Sandbox')
    $sentinel = Join-Path $target 'my-note.txt'
    [IO.File]::WriteAllText($sentinel, 'KEEP MY NOTE')
    New-Item -ItemType Directory -Path (Split-Path -Parent $settings) -Force | Out-Null
    [IO.File]::WriteAllText($settings, '{"keep":true}')
    Invoke-Wizard $repair 'Repair' {
        (Test-Path $resource) -and ((Get-FileHash -LiteralPath $resource -Algorithm SHA256).Hash -eq $expectedHash)
    }
    if ((Get-Content -LiteralPath $sentinel -Raw) -ne 'KEEP MY NOTE' -or
        (Get-Content -LiteralPath $settings -Raw) -ne '{"keep":true}') {
        throw 'Offline Repair touched user-owned files.'
    }
    Write-Receipt 'SANDBOX_NATIVE_GUI_OFFLINE_REPAIR_PASS'

    Invoke-Wizard $uninstall 'Uninstall' {
        (-not (Test-Path $core)) -and (-not (Test-Path $owner)) -and (-not (Test-Path $uninstallKey))
    }
    if ((Test-Path $uninstall) -or (Test-Path $repair) -or
        (Get-Content -LiteralPath $sentinel -Raw) -ne 'KEEP MY NOTE' -or
        (Get-Content -LiteralPath $settings -Raw) -ne '{"keep":true}') {
        throw 'GUI uninstaller failed to preserve user data or remove managed executables.'
    }
    Write-Receipt 'SANDBOX_NATIVE_GUI_UNINSTALL_PRESERVES_DATA_PASS'
    Write-Receipt 'SANDBOX_NATIVE_GUI_CYCLE_ACCEPTED'
}
catch {
    $message = $_.Exception.Message -replace '[\r\n]+', ' '
    if (Test-Path -LiteralPath $resultDir -PathType Container) {
        try { Write-Receipt "SANDBOX_TEST_FAILED $message" } catch { Write-Host "SANDBOX_TEST_FAILED $message" }
    }
    else { Write-Host "SANDBOX_TEST_FAILED $message" }
    exit 1
}
