# SUPRA PDA SETUP 1291 — maintenance adapter candidate for Unified R7.
# No login proof, bearer token, ticket or privileged ADB removal command.
# Call this script in a child PowerShell process from the existing R7 workflow.
param(
    [Parameter(Mandatory=$true)][string]$AdbPath,
    [Parameter(Mandatory=$true)][string]$Device,
    [Parameter(Mandatory=$true)][string]$ManagerExe,
    [Parameter(Mandatory=$true)][string]$ManagerSha256,
    [ValidateSet('VerifyOnly','Uninstall')][string]$Mode='VerifyOnly',
    [string]$HomeComponent
)
$ErrorActionPreference='Stop'
$pkg='vn.supra.pdalauncher'
$guardPattern='^vn\.supra\.pdalauncher/(?:\.|vn\.supra\.pdalauncher\.)GuardService$'
function Normalize-Serial([string]$s){
    if(!$s){return ''}
    return ($s.Trim().Normalize([Text.NormalizationForm]::FormKC).ToUpperInvariant() -replace '[^A-Z0-9]','')
}
function Invoke-TargetAdb([string[]]$Arguments){
    $prior=$ErrorActionPreference
    try{
        $ErrorActionPreference='Continue'
        $out=@(& $script:adb -s $Device @Arguments 2>&1 | ForEach-Object {"$_"})
        $rc=$LASTEXITCODE
    }finally{$ErrorActionPreference=$prior}
    if($rc -ne 0 -or ($out -join ' ') -match '(?i)device offline|unauthorized|no devices|device not found|error:|exception occurred|unknown command'){
        throw 'ADB_COMMAND_FAILED'
    }
    return ($out -join "`n").Trim()
}
function Assert-Target($target){
    if((Invoke-TargetAdb @('get-state')) -ne 'device'){throw 'OFFLINE'}
    if((Invoke-TargetAdb @('shell','am','get-current-user')) -ne '0'){throw 'USER_0_REQUIRED'}
    $s=Normalize-Serial (Invoke-TargetAdb @('shell','getprop','ro.serialno'))
    $boot=Normalize-Serial (Invoke-TargetAdb @('shell','getprop','ro.boot.serialno'))
    $expected=Normalize-Serial ([string]$target.serial)
    if(!$expected -or $expected -eq 'UNKNOWN' -or (($s -ne $expected) -and ($boot -ne $expected))){throw 'DEVICE_MISMATCH_SERIAL'}
    if((Invoke-TargetAdb @('shell','getprop','ro.product.model')) -cne [string]$target.model){throw 'DEVICE_MISMATCH_MODEL'}
    if((Invoke-TargetAdb @('shell','getprop','ro.build.fingerprint')) -cne [string]$target.fingerprint){throw 'DEVICE_MISMATCH_FINGERPRINT'}
}
function Assert-Released{
    $policy=Invoke-TargetAdb @('shell','dumpsys','device_policy')
    # Fail closed on incomplete/unknown OEM dumpsys formats. An empty output
    # or merely HTTP 200 must never mean that the Owner/Admin is absent.
    if($policy.Length -lt 100 -or $policy -notmatch '(?i)Device Policy Manager' -or
        $policy -notmatch '(?im)Enabled Device Admins.*User\s+0'){
        throw 'DEVICE_POLICY_UNVERIFIED'
    }
    if($policy -match '(?i)vn\.supra\.pdalauncher(?:/|\b)'){throw 'REVOKE_PARTIAL'}
}
function Get-SystemHomes{
    $system=@((Invoke-TargetAdb @('shell','pm','list','packages','-s','--user','0')) -split '\r?\n' | ForEach-Object {if($_ -match '^package:([A-Za-z0-9_.]+)$'){$Matches[1]}})
    $lines=(Invoke-TargetAdb @('shell','cmd','package','query-activities','--brief','--components','--user','0','-a','android.intent.action.MAIN','-c','android.intent.category.HOME')) -split '\r?\n'
    $homes=@($lines | ForEach-Object{
        $line=$_.Trim()
        if($line -match '(?i)FallbackHome|ResolverActivity|SetupWizard|Provision'){return}
        if($line -match '^([A-Za-z0-9_.]+)/[A-Za-z0-9_.$]+$' -and $Matches[1] -ne $pkg -and $system -contains $Matches[1]){$line}
    } | Sort-Object -Unique)
    if($homes.Count -eq 0){throw 'NO_VERIFIED_SYSTEM_HOME'}
    return $homes
}
function Normalize-Home([string]$value){
    if($value -notmatch '^([A-Za-z0-9_.]+)/([A-Za-z0-9_.$]+)$'){return ''}
    $p=$Matches[1];$a=$Matches[2]
    if($a.StartsWith('.')){$a=$p+$a}
    return "$p/$a"
}
function Assert-Home([string]$Expected){
    $resolved=Invoke-TargetAdb @('shell','cmd','package','resolve-activity','--brief','--user','0','-a','android.intent.action.MAIN','-c','android.intent.category.HOME')
    $rows=@($resolved -split '\r?\n' | ForEach-Object {$_.Trim()} | Where-Object {$_ -match '^[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+$'})
    if($rows.Count -ne 1 -or (Normalize-Home $rows[0]) -cne (Normalize-Home $Expected)){throw 'HOME_VERIFY_FAILED'}
}
function Get-GuardServices{
    $raw=Invoke-TargetAdb @('shell','settings','--user','0','get','secure','enabled_accessibility_services')
    return @($raw -split ':' | Where-Object {$_ -and $_ -ne 'null'})
}
try{
    $script:adb=(Resolve-Path -LiteralPath $AdbPath).Path
    $exe=(Resolve-Path -LiteralPath $ManagerExe).Path
    if([IO.Path]::GetExtension($exe) -ine '.exe' -or $ManagerSha256 -notmatch '^[A-Fa-f0-9]{64}$'){throw 'MANAGER_PROVENANCE_REQUIRED'}
    if((Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash -ine $ManagerSha256){throw 'MANAGER_CHECKSUM_MISMATCH'}
    $cap=Join-Path ([IO.Path]::GetTempPath()) ("pdam-cap-"+[Guid]::NewGuid().ToString()+".json")
    try{
        $p=Start-Process -FilePath $exe -ArgumentList @('--maintenance-capabilities',('"'+$cap+'"')) -PassThru
        if(!$p.WaitForExit(10000)){$p.Kill();throw 'UNSUPPORTED'}
        if($p.ExitCode -ne 0 -or !(Test-Path -LiteralPath $cap)){throw 'UNSUPPORTED'}
        $c=Get-Content -LiteralPath $cap -Raw | ConvertFrom-Json
        if($c.protocol -ne 'OWNER_MAINTENANCE_GUI_V1' -or [version]$c.version -lt [version]'1.0.3'){throw 'UNSUPPORTED'}
    }finally{Remove-Item -LiteralPath $cap -ErrorAction SilentlyContinue}
    Write-Host 'Su dung phan mem SUPRA PDA Manager da xac minh. Chon dung 1 PDA da tra may; xac thuc lai OWNER; gui yeu cau bao tri va kiem tra ket qua.'
    Write-Host 'Chi dan ket qua moi sao chep truc tiep tu giao dien Manager da xac thuc.'
    $receipt=(Read-Host 'Dan JSON ket qua (result JSON)') | ConvertFrom-Json
    $target=(Read-Host 'Dan JSON anh xa thiet bi (target mapping JSON)') | ConvertFrom-Json
    if($receipt.requestId -notmatch '^[a-f0-9-]{36}$' -or $receipt.requestId -cne $target.requestId -or
        $receipt.status -ne 'REVOKE_PASS' -or $receipt.errorCode -ne '' -or $target.device_key -notmatch '^[a-f0-9]{64}$'){
        throw 'REVOKE_NOT_CONFIRMED'
    }
    if((Read-Host 'Nhap dung ma request ID hien thi tren Manager de xac nhan') -cne $receipt.requestId){throw 'CANCELLED'}
    Assert-Target $target
    Assert-Released
    $homes=@(Get-SystemHomes)
    if($Mode -eq 'VerifyOnly'){
        if(@(Get-GuardServices | Where-Object {$_ -match $guardPattern}).Count -ne 0){throw 'REVOKE_PARTIAL_GUARD'}
        Write-Host 'REVOKE_PASS: Android Owner/Admin/Guard verified; APK retained. No mutation.'
        exit 0
    }
    if(!$HomeComponent){
        if($homes.Count -eq 1){$HomeComponent=$homes[0]}
        else{
            for($i=0;$i -lt $homes.Count;$i++){Write-Host "$($i+1): $($homes[$i])"}
            $choice=0
            if(![int]::TryParse((Read-Host 'Chon man hinh chinh he thong (so thu tu) hoac de trong de huy'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $homes.Count){throw 'CANCELLED'}
            $HomeComponent=$homes[$choice-1]
        }
    }
    if($homes -notcontains $HomeComponent){throw 'HOME_NOT_VERIFIED'}
    if((Read-Host 'Nhap UNINSTALL LAUNCHER de go rieng APK nay va khoi phuc man hinh chinh he thong') -cne 'UNINSTALL LAUNCHER'){throw 'CANCELLED'}
    Assert-Target $target
    Assert-Released
    if(@(Get-SystemHomes) -cnotcontains $HomeComponent){throw 'HOME_NOT_VERIFIED'}
    $services=@(Get-GuardServices)
    $kept=@($services | Where-Object {$_ -notmatch $guardPattern})
    if($kept.Count -ne $services.Count){
        $joined=$kept -join ':'
        if($joined){[void](Invoke-TargetAdb @('shell','settings','--user','0','put','secure','enabled_accessibility_services',$joined))}
        else{[void](Invoke-TargetAdb @('shell','settings','--user','0','delete','secure','enabled_accessibility_services'))}
        $actual=@(Get-GuardServices)
        if(($actual -join ':') -cne ($kept -join ':')){throw 'GUARD_VERIFY_FAILED'}
    }
    Assert-Target $target
    [void](Invoke-TargetAdb @('shell','cmd','package','set-home-activity','--user','0',$HomeComponent))
    Assert-Home $HomeComponent
    [void](Invoke-TargetAdb @('shell','am','start','--user','0','-a','android.intent.action.MAIN','-c','android.intent.category.HOME','-n',$HomeComponent))
    Assert-Target $target
    Assert-Released
    Assert-Home $HomeComponent
    $uninstall=Invoke-TargetAdb @('shell','pm','uninstall','--user','0',$pkg)
    if($uninstall -notmatch '^Success$'){throw 'UNINSTALL_FAILED'}
    $packages=Invoke-TargetAdb @('shell','pm','list','packages','--user','0',$pkg)
    if(($packages -split '\r?\n') -contains "package:$pkg"){throw 'UNINSTALL_NOT_VERIFIED'}
    Assert-Home $HomeComponent
    Write-Host 'UNINSTALL_PASS: exact Launcher removed for user 0; system HOME verified.'
    exit 0
}catch{
    # Never print raw ADB dump, JSON, secret, serial or fingerprint to logs.
    $code=$_.Exception.Message
    if($code -notmatch '^[A-Z0-9_]+$'){$code='MAINTENANCE_UNVERIFIED'}
    Write-Host "STOP: $code"
    exit 2
}
