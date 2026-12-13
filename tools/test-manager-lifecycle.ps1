param([Parameter(Mandatory=$true)][string]$Exe)
$ErrorActionPreference='Stop'
Add-Type @'
using System;
using System.Runtime.InteropServices;
public static class ManagerWindowTest {
 [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr h);
 [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h,uint m,IntPtr w,IntPtr l);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h,out uint process);
}
'@
$exePath=(Resolve-Path $Exe).Path
$dir=Join-Path ([System.IO.Path]::GetTempPath()) ("pda-lifecycle-"+[Guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Path $dir | Out-Null
$marker=Join-Path $dir 'action.txt'
$ready=[System.IO.Path]::ChangeExtension($marker,'ready')
$paint=[System.IO.Path]::ChangeExtension($marker,'paint')
$argsReview=@('--lifecycle-review', ('"'+$marker+'"'))
$primary=$null
$other=$null
function Wait-Condition([string]$Name,[scriptblock]$Condition,[int]$Seconds=15){
    $until=[DateTime]::UtcNow.AddSeconds($Seconds)
    do{
        if (& $Condition){Write-Host "PASS $Name";return}
        if($primary -and $primary.HasExited){break}
        Start-Sleep -Milliseconds 150
    }while([DateTime]::UtcNow -lt $until)
    $details=@()
    foreach($extension in @('ready','paint','error')){
        $file=[System.IO.Path]::ChangeExtension($marker,$extension)
        if(Test-Path $file){$details+=("$extension="+(Get-Content -Raw $file))}
    }
    if($primary){$primary.Refresh();$details+=("pid="+$primary.Id+" exited="+$primary.HasExited);if($primary.HasExited){$details+=("exitCode="+$primary.ExitCode)}}
    throw ("FAIL "+$Name+" | "+($details -join '; '))
}
function Window-Handle {
    try{$h=[IntPtr]([long](Get-Content -Raw -Path $ready -ErrorAction Stop))}catch{return [IntPtr]::Zero}
    if($h -eq [IntPtr]::Zero -or -not [ManagerWindowTest]::IsWindow($h)){return [IntPtr]::Zero}
    [uint32]$owner=0
    [void][ManagerWindowTest]::GetWindowThreadProcessId($h,[ref]$owner)
    if($owner -ne $primary.Id){return [IntPtr]::Zero}
    return $h
}
function Window-Shown {
    $h=Window-Handle
    return ($h -ne [IntPtr]::Zero -and [ManagerWindowTest]::IsWindowVisible($h) -and -not [ManagerWindowTest]::IsIconic($h))
}
function Window-Hidden {
    $h=Window-Handle
    return ($h -ne [IntPtr]::Zero -and -not [ManagerWindowTest]::IsWindowVisible($h))
}
function Frame-Count {
    try { return [long](Get-Content -Raw -Path $paint -ErrorAction Stop) } catch { return 0 }
}
function Send-TrayAction([string]$Action) {
    $temp=$marker+'.tmp'
    Set-Content -Path $temp -Value $Action -Encoding ascii
    Move-Item -LiteralPath $temp -Destination $marker -Force
}
function Duplicate-Launch {
    $script:other=Start-Process -FilePath $exePath -ArgumentList $argsReview -PassThru
    if(-not $script:other.WaitForExit(10000)){throw 'Duplicate process did not exit'}
    if($script:other.ExitCode -ne 0){throw "Duplicate returned $($script:other.ExitCode)"}
}
function Hide-Primary {
    $h=Window-Handle
    if($h -eq [IntPtr]::Zero -or -not [ManagerWindowTest]::PostMessage($h,0x0010,[IntPtr]::Zero,[IntPtr]::Zero)){throw 'Cannot post WM_CLOSE'}
    Wait-Condition 'X hides original process' { Window-Hidden }
    if($primary.HasExited){throw 'X terminated the primary instead of hiding'}
}
try {
    $primary=Start-Process -FilePath $exePath -ArgumentList ($argsReview+@('--background')) -PassThru
    Wait-Condition 'background startup' { (Test-Path $ready) -and (Window-Hidden) } 30
    $before=Frame-Count
    Duplicate-Launch
    Wait-Condition 'double launch restores same PID and renders' { (Window-Shown) -and (Frame-Count) -gt $before }
    Hide-Primary
    $before=Frame-Count
    Send-TrayAction 'show'
    Wait-Condition 'tray show dispatch restores same PID and renders' { (Window-Shown) -and (Frame-Count) -gt $before }
    Hide-Primary
    $before=Frame-Count
    Duplicate-Launch
    Wait-Condition 'second restoration renders' { (Window-Shown) -and (Frame-Count) -gt $before }
    Hide-Primary
    Send-TrayAction 'exit'
    if(-not $primary.WaitForExit(15000)){throw 'Tray Exit did not terminate the process'}
    if($primary.ExitCode -ne 0){throw "Exit code $($primary.ExitCode)"}
    Write-Host 'PASS tray Exit terminates hidden original'
    Remove-Item -LiteralPath $paint,$ready -ErrorAction SilentlyContinue
    $primary=Start-Process -FilePath $exePath -ArgumentList $argsReview -PassThru
    Wait-Condition 'fresh process starts after Exit' { (Window-Shown) -and (Test-Path $ready) -and (Frame-Count) -gt 0 } 30
    Send-TrayAction 'exit'
    if(-not $primary.WaitForExit(15000) -or $primary.ExitCode -ne 0){throw 'Fresh process failed to exit'}
    Write-Host 'MANAGER_LIFECYCLE_PASS'
} finally {
    if($other -and -not $other.HasExited){$other.Kill()}
    if($primary -and -not $primary.HasExited){$primary.Kill();[void]$primary.WaitForExit(5000)}
    Remove-Item -LiteralPath $dir -Force -Recurse -ErrorAction SilentlyContinue
}
