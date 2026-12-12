param([string]$Apk,[string]$AdbPath,[switch]$SkipEnrollment,[switch]$Silent,[string]$Device,[string]$Connect,[switch]$SkipDebloat)
$ErrorActionPreference='Stop'
$pkg='vn.supra.pdalauncher'
$component="$pkg/.MainActivity"
$admin="$pkg/.LauncherAdminReceiver"
$guard="$pkg/.GuardService"
$api='https://inventory.supra.cc.cd'
$root=$PSScriptRoot
$logDir=Join-Path $root 'setup-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log=Join-Path $logDir ("PDA-"+(Get-Date -Format 'yyyyMMdd-HHmmss')+".log")
function Write-Setup([string]$line){
    $record="[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $line"
    Write-Host $record
    Add-Content -LiteralPath $log -Value $record -Encoding UTF8
}
function Invoke-Adb([string[]]$Arguments,[string]$Label,[switch]$Quiet){
    $prior=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $out=@(& $script:adb @Arguments 2>&1 | ForEach-Object { "$_" })
        $rc=$LASTEXITCODE
    }finally{$ErrorActionPreference=$prior}
    Write-Setup "$Label exit=$rc"
    if(!$Quiet){foreach($line in $out){Write-Setup $line}}
    [pscustomobject]@{Code=$rc;Text=($out -join "`n")}
}
function Device-Adb([string[]]$Arguments,[string]$Label,[switch]$Quiet){
    Invoke-Adb -Arguments (@('-s',$script:device)+$Arguments) -Label $Label -Quiet:$Quiet
}
function Has-Owner([string]$value){
    # Android 10/11 dumpsys output varies. Match the device-owner block,
    # not a similarly named active admin listed elsewhere.
    return $value -match '(?is)Device Owner\s*:\s*(?:\r?\n[^\r\n]*){0,3}?[^\r\n]*vn\.supra\.pdalauncher/[^ \r\n}]*LauncherAdminReceiver'
}
try {
    if($AdbPath){
        $script:adb=(Resolve-Path -LiteralPath $AdbPath).Path
    }else{
        $local=Join-Path $root 'platform-tools\adb.exe'
        $known='C:\ADB\platform-tools\adb.exe'
        if(Test-Path $local){$script:adb=$local}
        elseif(Test-Path $known){$script:adb=$known}
        else{$script:adb=(Get-Command adb.exe -ErrorAction Stop).Source}
    }
    if(!$Apk){
        $files=@(Get-ChildItem -LiteralPath $root -Filter 'SUPRA-PDA-Launcher-v*.apk' -File)
        if($files.Count -ne 1){throw 'Specify -Apk PATH; exactly one signed release APK is required by default.'}
        $Apk=$files[0].FullName
    }
    $Apk=(Resolve-Path -LiteralPath $Apk).Path
    $actualHash=(Get-FileHash -LiteralPath $Apk -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Setup "APK SHA256 $actualHash"
    $manifest=Join-Path $root 'SHA256SUMS.txt'
    if(Test-Path -LiteralPath $manifest){
        $fileName=[IO.Path]::GetFileName($Apk)
        $entry=@(Get-Content -LiteralPath $manifest | Where-Object {$_ -match ('^[a-fA-F0-9]{64}\s+\*?'+[regex]::Escape($fileName)+'
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION')
    if($Connect){
        if($Connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($Device){
        if($devices -notcontains $Device){throw 'Requested device is not authorized and online'}
        $script:device=$Device
    }elseif($devices.Count -eq 1){$script:device=$devices[0]}
    elseif($Silent){throw 'Multiple devices; specify -Device'}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){
        if($install.Text -match 'VERIFICATION|BLOCKED|USER_RESTRICTED|INSTALL_FAILED_ABORTED'){
            Write-Setup 'INSTALL_BLOCKED_BY_VERIFICATION_OR_DEVICE_POLICY; retain the APK and security controls. Review Play Protect or administrator policy.'
        }
        throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'
    }
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        [void](Device-Adb -Arguments @('shell','pm','list','users') -Label 'OWNER_USER_PREFLIGHT')
        [void](Device-Adb -Arguments @('shell','dpm','help') -Label 'OWNER_COMMAND_SUPPORT')
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; inspect exact dpm result. Existing owner, accounts, profiles or OEM provisioning constraints may block this. No reset or account removal.'
    }
    # Guard registration is attempted only on an authorized ADB connection.
    # Preserve other accessibility services; never disable Play Protect or restricted-setting checks.
    # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','settings','put','global','auto_time','1') -Label 'AUTO_TIME_ENABLE')
    [void](Device-Adb -Arguments @('shell','settings','put','global','auto_time_zone','1') -Label 'AUTO_ZONE_ENABLE')
    $autoTime=(Device-Adb -Arguments @('shell','settings','get','global','auto_time') -Label 'AUTO_TIME_VERIFY').Text.Trim()
    $autoZone=(Device-Adb -Arguments @('shell','settings','get','global','auto_time_zone') -Label 'AUTO_ZONE_VERIFY').Text.Trim()
    $timeOk=$autoTime -eq '1' -and $autoZone -eq '1'
    if($timeOk){Write-Setup 'AUTO_TIME_ZONE_FLAGS PASS'}else{Write-Setup 'AUTO_TIME_ZONE_FLAGS NOT_CONFIRMED'}
    [void](Device-Adb -Arguments @('shell','date','+%s') -Label 'DEVICE_CLOCK_EPOCH')
    # Disable a narrow list of known consumer entertainment apps only; never
    # remove packages, Google services/store, WebView, IME, scanner or OEM tools.
    if(!$SkipDebloat){
        $optional=@('com.google.android.youtube','com.google.android.music','com.google.android.videos','com.google.android.play.games','com.google.android.apps.youtube.music')
        $disabled=@((Device-Adb -Arguments @('shell','pm','list','packages','-d','--user','0') -Label 'DISABLED_BEFORE').Text -split '\r?\n')
        $installed=@((Device-Adb -Arguments @('shell','pm','list','packages','--user','0') -Label 'INSTALLED_PACKAGES').Text -split '\r?\n')
        $restore=Join-Path $logDir (([IO.Path]::GetFileNameWithoutExtension($log))+'-restore.txt')
        foreach($p in $optional){
            if(($installed -contains "package:$p") -and ($disabled -notcontains "package:$p")){
                $result=Device-Adb -Arguments @('shell','pm','disable-user','--user','0',$p) -Label "DISABLE_OPTIONAL $p"
                if($result.Code -eq 0 -and $result.Text -match 'disabled'){
                    Add-Content -LiteralPath $restore -Value "adb shell pm enable --user 0 $p" -Encoding ASCII
                }
            }
        }
    }
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    $enrolled=$false
    if($Silent -and !$SkipEnrollment){
        Write-Setup 'ENROLL_REQUIRES_AUTHENTICATED_MANAGER; silent device setup does not store credentials. Run interactive enrollment once.'
    }elseif(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or !$timeOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
)})
        if($entry.Count -ne 1 -or $entry[0].Substring(0,64).ToLowerInvariant() -ne $actualHash){throw 'APK_CHECKSUM_MISMATCH'}
        Write-Setup 'APK_CHECKSUM PASS'
    }elseif($Silent){throw 'Silent setup requires the release SHA256SUMS.txt'}
    else{Write-Setup 'APK_CHECKSUM manifest unavailable; use the official release bundle.'}
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION')
    $mode=Read-Host 'Connection: 1=existing USB/Wi-Fi, 2=wireless debug pairing, 3=connect existing port'
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($devices.Count -eq 1){$script:device=$devices[0]}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'}
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Code -ne 0 -and $owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; standard mode only. See policy output. No reset, account removal or other admin removal.'
        # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    }
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    if(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$Connect) -Label 'ADB_CONNECT')
    }
    $ready=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($devices.Count -eq 1){$script:device=$devices[0]}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'}
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Code -ne 0 -and $owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; standard mode only. See policy output. No reset, account removal or other admin removal.'
        # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    }
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    if(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
)})
        if($entry.Count -ne 1 -or $entry[0].Substring(0,64).ToLowerInvariant() -ne $actualHash){throw 'APK_CHECKSUM_MISMATCH'}
        Write-Setup 'APK_CHECKSUM PASS'
    }elseif($Silent){throw 'Silent setup requires the release SHA256SUMS.txt'}
    else{Write-Setup 'APK_CHECKSUM manifest unavailable; use the official release bundle.'}
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION')
    $mode=Read-Host 'Connection: 1=existing USB/Wi-Fi, 2=wireless debug pairing, 3=connect existing port'
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($devices.Count -eq 1){$script:device=$devices[0]}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'}
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Code -ne 0 -and $owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; standard mode only. See policy output. No reset, account removal or other admin removal.'
        # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    }
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    if(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
){$Matches[1]}})
    if($Silent -or $Connect -or $Device -or $ready.Count -eq 1){$mode='1'}
    else{$mode=Read-Host 'Connection: 1=existing USB/Wi-Fi, 2=wireless debug pairing, 3=connect existing port'}
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($devices.Count -eq 1){$script:device=$devices[0]}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'}
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Code -ne 0 -and $owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; standard mode only. See policy output. No reset, account removal or other admin removal.'
        # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    }
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    if(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
)})
        if($entry.Count -ne 1 -or $entry[0].Substring(0,64).ToLowerInvariant() -ne $actualHash){throw 'APK_CHECKSUM_MISMATCH'}
        Write-Setup 'APK_CHECKSUM PASS'
    }elseif($Silent){throw 'Silent setup requires the release SHA256SUMS.txt'}
    else{Write-Setup 'APK_CHECKSUM manifest unavailable; use the official release bundle.'}
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION')
    $mode=Read-Host 'Connection: 1=existing USB/Wi-Fi, 2=wireless debug pairing, 3=connect existing port'
    if($mode -eq '2'){
        $pair=Read-Host 'Pairing IP:port (from Pair device with pairing code)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Debug IP:port shown on Wireless debugging main screen (not pairing port)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($devices.Count -eq 1){$script:device=$devices[0]}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Device number'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK'
    if($install.Code -ne 0 -or $install.Text -notmatch 'Success'){throw 'INSTALL_FAILED; preserve current app and signature. No uninstall attempted.'}
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE'
    if(!(Has-Owner $before.Text)){
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Code -ne 0 -and $owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER'
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{
        Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; standard mode only. See policy output. No reset, account removal or other admin removal.'
        # Preserve pre-existing accessibility services; add only this app's
        # service on this explicitly authorized ADB setup.
        $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE').Text.Trim()
        $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
        if($services -notcontains $guard){$services+=@($guard)}
        [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD')
        [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY')
        [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER')
    }
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE')
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    if(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Inventory PDA Manager account (tamnv2/admin/vps)'
        if((Read-Host 'Request OTP Email now? (y/N)') -eq 'y'){
            [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
            Write-Setup 'OTP_EMAIL requested'
        }
        $proof=Read-Host 'HHmm / OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Invalid Manager session'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body (@{serial=$serial}|ConvertTo-Json -Compress)
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Invalid setup ticket'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            $start=Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet
            $issued=$null
            if($start.Code -ne 0){throw 'Ticket delivery failed'}
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'ENROLL NOT_CONFIRMED; check PDA network, registry and default Home. Ticket retries remain time-limited.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'SETUP COMPLETE; read individual PASS/NOT_CONFIRMED results. Device Owner depends on Android provisioning eligibility.'
    Write-Host "Log: $log"
    if(!$ownerOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    exit 1
}
