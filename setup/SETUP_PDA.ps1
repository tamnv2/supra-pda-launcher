param([string]$Apk,[string]$AdbPath,[switch]$SkipEnrollment,[switch]$Silent,[string]$Device,[string]$Connect,[switch]$SkipDebloat,[string]$AaptPath,[switch]$Optimize,[switch]$SelfTest)
$ErrorActionPreference='Stop'
try{[Console]::InputEncoding=[Text.UTF8Encoding]::new($false);[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false)}catch{}
$OutputEncoding=[Text.UTF8Encoding]::new($false)
$pkg='vn.supra.pdalauncher'
$component="$pkg/.MainActivity"
$admin="$pkg/.LauncherAdminReceiver"
$guard="$pkg/.GuardService"
$api='https://inventory.supra.cc.cd'
$root=$PSScriptRoot
$logDir=Join-Path $root 'setup-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$script:log=$null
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

function Find-Aapt {
    if($AaptPath){return (Resolve-Path -LiteralPath $AaptPath).Path}
    foreach($name in @('aapt2.exe','aapt.exe')){
        foreach($dir in @($root,(Split-Path $script:adb))){
            $p=Join-Path $dir $name
            if(Test-Path -LiteralPath $p){return $p}
        }
        $c=Get-Command $name -ErrorAction SilentlyContinue
        if($c){return $c.Source}
        foreach($sdk in @($env:ANDROID_HOME,$env:ANDROID_SDK_ROOT,(Join-Path $env:LOCALAPPDATA 'Android\Sdk'))){
            if(!$sdk){continue}
            $bt=Join-Path $sdk 'build-tools'
            if(Test-Path -LiteralPath $bt){
                foreach($d in @(Get-ChildItem -LiteralPath $bt -Directory | Sort-Object Name -Descending)){
                    $p=Join-Path $d.FullName $name
                    if(Test-Path -LiteralPath $p){return $p}
                }
            }
        }
    }
    Write-Setup 'Thiếu aapt2.exe/aapt.exe từ Android SDK Build-Tools. Không cài khi chưa đọc được phiên bản.'
    throw 'AAPT_REQUIRED'
}
function Parse-ApkBadging([string]$badging){
    $line=@($badging -split '\r?\n' | Where-Object {$_ -match '^package: '})
    if($line.Count -ne 1 -or $line[0] -notmatch "name='([A-Za-z0-9_]+(?:\.[A-Za-z0-9_]+)+)'"){throw 'APK_PACKAGE_UNKNOWN'}
    $id=$Matches[1]
    if($line[0] -notmatch "versionCode='([0-9]+)'"){throw 'APK_VERSION_UNKNOWN'}
    $code=[long]$Matches[1]
    if($line[0] -match "versionCodeMajor='([0-9]+)'"){
        $major=[long]$Matches[1]
        if($major -gt 0){$code=($major -shl 32) -bor ($code -band 4294967295L)}
    }
    if($line[0] -match "split='[^']+'"){throw 'SPLIT_APK_UNSUPPORTED'}
    if($code -lt 1){throw 'APK_VERSION_UNKNOWN'}
    [pscustomobject]@{Package=$id;Code=$code}
}
function Version-Action([long]$candidate,$installed){
    if($null -eq $installed){return 'INSTALL'}
    if($candidate -gt $installed){return 'UPDATE'}
    if($candidate -eq $installed){return 'SKIP_SAME'}
    return 'SKIP_NEWER'
}
function Installed-Version([string]$id){
    $r=Device-Adb -Arguments @('shell','pm','list','packages','--show-versioncode','--user','0',$id) -Label "VERSION $id"
    if($r.Code -ne 0 -or $r.Text -match '(?i)error|exception|unknown option|usage:'){throw 'VERSION_QUERY_FAILED'}
    $exact=@($r.Text -split '\r?\n' | Where-Object {$_ -match ('^package:'+ [regex]::Escape($id)+'(?:\s|$)')})
    if($exact.Count -eq 0){return $null}
    if($exact.Count -ne 1 -or $exact[0] -notmatch '\bversionCode:(\d+)\s*$'){throw 'INSTALLED_VERSION_UNKNOWN'}
    return [long]$Matches[1]
}
function Get-ApkPlan {
    $files=@()
    if($Apk){
        $p=(Resolve-Path -LiteralPath $Apk).Path
        if(Test-Path -LiteralPath $p -PathType Container){$files=@(Get-ChildItem -LiteralPath $p -Filter '*.apk' -File)}
        else{$files=@(Get-Item -LiteralPath $p)}
    }else{
        foreach($dir in @((Join-Path $root 'setup-apk'),(Join-Path (Split-Path $script:adb) 'setup-apk'))){
            if(Test-Path -LiteralPath $dir -PathType Container){
                $files=@(Get-ChildItem -LiteralPath $dir -Filter '*.apk' -File)
                if($files.Count){break}
            }
        }
        if(!$files.Count){$files=@(Get-ChildItem -LiteralPath $root -Filter 'SUPRA-PDA-Launcher-v*.apk' -File)}
    }
    if(!$files.Count){Write-Setup 'Không tìm thấy APK trong setup-apk.';throw 'APK_NOT_FOUND'}
    $aapt=Find-Aapt
    $plan=@{}
    foreach($f in $files){
        if($f.Extension -ne '.apk'){throw 'APK_EXTENSION_REQUIRED'}
        $hash=(Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        $manifest=Join-Path $f.DirectoryName 'SHA256SUMS.txt'
        if(!(Test-Path -LiteralPath $manifest)){$manifest=Join-Path $root 'SHA256SUMS.txt'}
        if(Test-Path -LiteralPath $manifest){
            $entry=@(Get-Content -LiteralPath $manifest | Where-Object {$_ -match ('^[a-fA-F0-9]{64}\s+\*?'+[regex]::Escape($f.Name)+'$')})
            if($entry.Count -ne 1 -or $entry[0].Substring(0,64).ToLowerInvariant() -ne $hash){throw 'APK_CHECKSUM_MISMATCH'}
        }elseif($Silent){throw 'SILENT_CHECKSUM_REQUIRED'}
        else{Write-Setup "Không có SHA256SUMS.txt cho $($f.Name); chỉ dùng APK đã duyệt."}
        $out=@(& $aapt dump badging $f.FullName 2>&1)
        if($LASTEXITCODE -ne 0){throw 'AAPT_FAILED'}
        $meta=Parse-ApkBadging ($out -join [Environment]::NewLine)
        $item=[pscustomobject]@{Package=$meta.Package;Code=$meta.Code;Path=$f.FullName;Hash=$hash}
        if($plan.ContainsKey($item.Package)){
            $prev=$plan[$item.Package]
            if($prev.Code -eq $item.Code -and $prev.Hash -ne $item.Hash){throw 'DUPLICATE_APK_VERSION_DIFFERENT_HASH'}
            if($prev.Code -ge $item.Code){continue}
        }
        $plan[$item.Package]=$item
    }
    return @($plan.Values | Sort-Object Package)
}
function Install-ApkPlan($plan){
    foreach($item in $plan){
        $installed=Installed-Version $item.Package
        $action=Version-Action $item.Code $installed
        Write-Setup "$($item.Package): máy=$installed, APK=$($item.Code), $action"
        if($action -in @('SKIP_SAME','SKIP_NEWER')){continue}
        if((Get-FileHash -LiteralPath $item.Path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $item.Hash){throw 'APK_CHANGED_AFTER_PREFLIGHT'}
        $r=Device-Adb -Arguments @('install','-r','--user','0',$item.Path) -Label "INSTALL $($item.Package)"
        if($r.Code -ne 0 -or $r.Text -notmatch '(?m)^Success\s*$'){Write-Setup 'Cài đặt thất bại. Không gỡ ứng dụng hoặc bỏ qua xác minh Android.';throw 'INSTALL_FAILED'}
        if((Installed-Version $item.Package) -ne $item.Code){throw 'INSTALL_VERSION_VERIFY_FAILED'}
        Write-Setup "PASS $($item.Package)"
    }
}
function Optional-Packages {
    @('com.google.android.youtube','com.google.android.music','com.google.android.videos','com.google.android.play.games','com.google.android.apps.youtube.music','com.google.android.apps.books','com.google.android.apps.magazines','com.google.android.apps.podcasts')
}
function Optimization-Settings([string]$profile){
    $brightness='102';$timeout='120000'
    if($profile -eq 'BATTERY'){$brightness='77';$timeout='60000'}
    @(
        @{N='global';K='window_animation_scale';V='0.5'}
        @{N='global';K='transition_animation_scale';V='0.5'}
        @{N='global';K='animator_duration_scale';V='0.5'}
        @{N='system';K='screen_off_timeout';V=$timeout}
        @{N='system';K='screen_brightness_mode';V='0'}
        @{N='system';K='screen_brightness';V=$brightness}
        @{N='system';K='accelerometer_rotation';V='0'}
        @{N='system';K='haptic_feedback_enabled';V='0'}
        @{N='system';K='sound_effects_enabled';V='0'}
        @{N='global';K='stay_on_while_plugged_in';V='0'}
    )
}
function Package-State([string]$id){
    $r=Device-Adb -Arguments @('shell','dumpsys','package',$id) -Label "PACKAGE_STATE $id" -Quiet
    $line=@($r.Text -split '\r?\n' | Where-Object {$_ -match '^\s*User 0:'})
    if($r.Code -ne 0 -or $line.Count -ne 1 -or $line[0] -notmatch '\benabled=([0-4])\b'){throw 'PACKAGE_STATE_UNKNOWN'}
    return [int]$Matches[1]
}
function Save-Backup($b,[string]$path){
    $tmp="$path.tmp"
    $b | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $tmp -Encoding UTF8
    if(Test-Path -LiteralPath $path){[IO.File]::Replace($tmp,$path,"$path.previous")}
    else{[IO.File]::Move($tmp,$path)}
}
function Optimize-Device([string]$serial,[string]$profile){
    $model=(Device-Adb -Arguments @('shell','getprop','ro.product.model') -Label 'MODEL').Text.Trim()
    $fp=(Device-Adb -Arguments @('shell','getprop','ro.build.fingerprint') -Label 'FINGERPRINT').Text.Trim()
    if(!$serial -or $serial -eq 'unknown' -or !$fp){throw 'IDENTITY_REQUIRED'}
    if($model -notmatch '(?i)^(NLS[- ]?)?MT90(?:[- ].*)?$|^DT50(?:[- ].*)?$'){Write-Setup 'Model chưa được hỗ trợ tự động.';return $false}
    $sha=[Security.Cryptography.SHA256]::Create()
    try{$key=([BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($serial)))).Replace('-','')}
    finally{$sha.Dispose()}
    $path=Join-Path $logDir "optimizer-$key.json"
    $b=[pscustomobject]@{Serial=$serial;Fingerprint=$fp;Settings=@();Packages=@()}
    if(Test-Path -LiteralPath $path){
        $b=Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
        if($b.Serial -ne $serial -or $b.Fingerprint -ne $fp){throw 'BACKUP_DEVICE_OR_FIRMWARE_MISMATCH'}
    }elseif($profile -eq 'RESTORE'){Write-Setup 'Chưa có bản sao lưu.';return $false}
    $ok=$true
    if($profile -eq 'RESTORE'){
        $allowed=@(Optimization-Settings 'BALANCED' | ForEach-Object {"$($_.N)/$($_.K)"})
        foreach($e in @($b.Settings)){
            if("$($e.N)/$($e.K)" -notin $allowed -or $e.V -notmatch '^(null|-?\d+(?:\.\d+)?)$'){throw 'INVALID_BACKUP_SETTING'}
            $a=@('shell','settings','--user','0')
            if($e.V -eq 'null'){$a+=@('delete',$e.N,$e.K)}else{$a+=@('put',$e.N,$e.K,$e.V)}
            $r=Device-Adb -Arguments $a -Label "RESTORE $($e.K)"
            $c=Device-Adb -Arguments @('shell','settings','--user','0','get',$e.N,$e.K) -Label "VERIFY $($e.K)"
            if($r.Code -ne 0 -or $c.Code -ne 0 -or $c.Text.Trim() -ne $e.V){$ok=$false}
        }
        foreach($e in @($b.Packages)){
            if($e.Package -notin (Optional-Packages) -or $e.State -notin @(0,1)){throw 'INVALID_BACKUP_PACKAGE'}
            $verb='default-state';if($e.State -eq 1){$verb='enable'}
            $r=Device-Adb -Arguments @('shell','pm',$verb,'--user','0',$e.Package) -Label "RESTORE $($e.Package)"
            if($r.Code -ne 0 -or (Package-State $e.Package) -ne $e.State){$ok=$false}
        }
        Write-Setup "Kết quả khôi phục: $ok"
        return $ok
    }
    foreach($e in (Optimization-Settings $profile)){
        try{
            $old=Device-Adb -Arguments @('shell','settings','--user','0','get',$e.N,$e.K) -Label "READ $($e.K)"
            if($old.Code -ne 0 -or $old.Text.Trim() -notmatch '^(null|-?\d+(?:\.\d+)?)$'){throw 'SETTING_READ_FAILED'}
            if(!(@($b.Settings | Where-Object {$_.N -eq $e.N -and $_.K -eq $e.K}).Count)){
                $b.Settings+=@([pscustomobject]@{N=$e.N;K=$e.K;V=$old.Text.Trim()})
            }
            Save-Backup $b $path
            $r=Device-Adb -Arguments @('shell','settings','--user','0','put',$e.N,$e.K,$e.V) -Label "SET $($e.K)"
            $c=Device-Adb -Arguments @('shell','settings','--user','0','get',$e.N,$e.K) -Label "VERIFY $($e.K)"
            if($r.Code -ne 0 -or $c.Code -ne 0 -or $c.Text.Trim() -ne $e.V){throw 'SETTING_VERIFY_FAILED'}
        }catch{$ok=$false;Write-Setup "FAIL $($e.K)"}
    }
    if(!$SkipDebloat){
        $policy=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'OPTIMIZER_POLICY' -Quiet
        $sys=Device-Adb -Arguments @('shell','pm','list','packages','-s','--user','0') -Label 'SYSTEM_PACKAGES' -Quiet
        if($policy.Code -ne 0 -or $policy.Text -notmatch '(?i)Device Policy' -or $sys.Code -ne 0 -or $sys.Text -notmatch '(?m)^package:'){
            Write-Setup 'Không xác minh được chính sách/danh sách ứng dụng; bỏ qua tắt app.';$ok=$false
        }else{
            foreach($id in (Optional-Packages)){
                if(($sys.Text -split '\r?\n') -notcontains "package:$id" -or $policy.Text -match [regex]::Escape($id)){continue}
                try{
                    $state=Package-State $id
                    if($state -notin @(0,1)){continue}
                    if(!(@($b.Packages | Where-Object {$_.Package -eq $id}).Count)){$b.Packages+=@([pscustomobject]@{Package=$id;State=$state})}
                    Save-Backup $b $path
                    $r=Device-Adb -Arguments @('shell','pm','disable-user','--user','0',$id) -Label "DISABLE $id"
                    $d=Device-Adb -Arguments @('shell','pm','list','packages','-d','--user','0',$id) -Label "VERIFY_DISABLED $id"
                    if($r.Code -ne 0 -or $d.Code -ne 0 -or ($d.Text -split '\r?\n') -notcontains "package:$id" -or (Package-State $id) -ne 3){throw 'DISABLE_VERIFY_FAILED'}
                    $a=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','--user','0','-a','android.intent.action.MAIN','-c','android.intent.category.LAUNCHER','-p',$id) -Label "VERIFY_ACTIVITY $id"
                    if($a.Code -ne 0 -or $a.Text -notmatch '(?i)no activity found' -or $a.Text -match [regex]::Escape("$id/")){throw 'ACTIVITY_NOT_CONFIRMED'}
                    Write-Setup "PASS $id"
                }catch{$ok=$false;Write-Setup "FAIL $id"}
            }
        }
    }
    Write-Setup "Kết quả tối ưu: $ok. Sao lưu: $path"
    return $ok
}
function Invoke-SetupSession([string]$operation){
    $script:device=$null
    $script:log=Join-Path $logDir ("PDA-"+(Get-Date -Format 'yyyyMMdd-HHmmss-fff')+"-"+[guid]::NewGuid().ToString('N').Substring(0,8)+".log")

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
    $plan=@()
    if($operation -eq 'SETUP'){$plan=@(Get-ApkPlan)}
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION')
    if($Connect){
        if($Connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        [void](Invoke-Adb -Arguments @('connect',$Connect) -Label 'ADB_CONNECT')
    }
    $ready=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($Silent -or $Connect -or $Device){$mode='1'}
    else{$mode=Read-Host 'Kết nối: 1=USB/Wi-Fi đã kết nối, 2=ghép nối Wi-Fi, 3=kết nối cổng debug'}
    if($mode -notin @('1','2','3')){throw 'INVALID_CONNECTION_MODE'}
    $targetAddress=$Connect
    if($mode -eq '2'){
        $pair=Read-Host 'IP:cổng ghép nối (màn hình mã ghép nối)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid pairing address'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair | Out-Host
        if($LASTEXITCODE -ne 0){throw 'ADB_PAIR_FAILED'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'IP:cổng debug trên màn hình chính (không phải cổng ghép nối)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Invalid debug address'}
        $targetAddress=$connect
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT')
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'No authorized online ADB device.'}
    if($Device){
        if($devices -notcontains $Device){throw 'Requested device is not authorized and online'}
        $script:device=$Device
    }elseif($targetAddress){
        if($devices -notcontains $targetAddress){throw 'TARGET_NOT_ONLINE'}
        $script:device=$targetAddress
    }elseif($devices.Count -eq 1){$script:device=$devices[0]}
    elseif($Silent){throw 'Multiple devices; specify -Device'}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Số thứ tự thiết bị'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Invalid device selection'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $serial=(Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL').Text.Trim()
    if(!$serial -or $serial -eq 'unknown'){$serial=(Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL').Text.Trim()}
    foreach($property in @('ro.product.model','ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property)
    }

    if($operation -eq 'AUDIT'){
        $a=Device-Adb -Arguments @('shell','pm','list','packages','-s','-f','--user','0') -Label 'AUDIT_SYSTEM'
        $d=Device-Adb -Arguments @('shell','pm','list','packages','-d','--user','0') -Label 'AUDIT_DISABLED'
        $f=Device-Adb -Arguments @('shell','getprop','ro.build.fingerprint') -Label 'FINGERPRINT'
        if($a.Code -ne 0 -or $d.Code -ne 0 -or $f.Code -ne 0){return 2};return 0
    }
    if($operation -in @('BALANCED','BATTERY','RESTORE')){if(Optimize-Device $serial $operation){return 0};return 2}
    if($pkg -notin @($plan | ForEach-Object {$_.Package}) -and $null -eq (Installed-Version $pkg)){throw 'LAUNCHER_APK_REQUIRED'}
    Install-ApkPlan $plan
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
    else{Write-Setup 'DEVICE_OWNER NOT_CONFIRMED; inspect exact dpm result. No reset, account removal or other admin removal.'}
    # Preserve existing accessibility services in either mode.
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
    $clock=(Device-Adb -Arguments @('shell','date','+%s') -Label 'DEVICE_CLOCK_EPOCH').Text.Trim()
    $epoch=0L
    $clockOk=[long]::TryParse($clock,[ref]$epoch) -and [Math]::Abs($epoch-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -le 60
    if($clockOk){Write-Setup 'DEVICE_CLOCK_WITHIN_PC_60S PASS'}
    else{Write-Setup 'DEVICE_CLOCK_NOT_CONFIRMED; verify network time and PC clock. Auto sync remains enabled.'}
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME')
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME'
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME NOT_CONFIRMED; select Launcher PDA in Android Home settings.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER')
    $enrolled=$false
    if($Silent -and !$SkipEnrollment){
        Write-Setup 'ENROLL_REQUIRES_AUTHENTICATED_MANAGER; run interactive enrollment once.'
    }elseif(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'unknown'){throw 'Hardware serial unavailable; cannot securely bind enrollment.'}
        $username=Read-Host 'Tài khoản Inventory PDA Manager (tamnv2/admin/vps)'
        if((Read-Host 'Gửi OTP email ngay? (y/N)') -eq 'y'){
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

    Write-Setup 'Hoàn tất các bước setup. Kiểm tra từng trạng thái trước khi bàn giao.'
    $rc=0
    if(!$ownerOk -or !$timeOk -or !$clockOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){$rc=2}
    Write-Host "Kết quả setup: $rc | Nhật ký: $log"
    if($Optimize){if(!(Optimize-Device $serial 'BALANCED')){$rc=2}}
    elseif(!$Silent){
        do{
            Write-Host '[1] Tối ưu cân bằng  [2] Ưu tiên pin  [3] Bỏ qua / máy tiếp theo  [4] Xem nhật ký'
            $next=Read-Host 'Lựa chọn'
            if($next -eq '4'){Get-Content -LiteralPath $log | Out-Host}
        }while($next -notin @('1','2','3'))
        if($next -in @('1','2')){
            $profile='BALANCED';if($next -eq '2'){$profile='BATTERY'}
            if(!(Optimize-Device $serial $profile)){$rc=2}
        }
    }
    return $rc
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("SETUP_FAILED "+$_.Exception.GetType().Name)
    Write-Host "Log: $log"
    return 1
}finally{
    if(!$Silent -and $script:device -match ':\d+$'){
        try{[void](Invoke-Adb -Arguments @('disconnect',$script:device) -Label 'ADB_DISCONNECT')}catch{}
    }
}
}

if($SelfTest){
    $m=Parse-ApkBadging "package: name='vn.supra.pdalauncher' versionCode='402' versionName='0.4.2'"
    if($m.Code -ne 402 -or $m.Package -ne 'vn.supra.pdalauncher'){throw 'METADATA_TEST_FAILED'}
    if((Version-Action 402 $null) -ne 'INSTALL' -or (Version-Action 402 401) -ne 'UPDATE' -or (Version-Action 402 402) -ne 'SKIP_SAME' -or (Version-Action 402 403) -ne 'SKIP_NEWER'){throw 'VERSION_TEST_FAILED'}
    $rejected=$false
    try{[void](Parse-ApkBadging "package: name='vn.supra.pdalauncher'")}catch{$rejected=$true}
    if(!$rejected){throw 'INVALID_METADATA_TEST_FAILED'}
    Write-Host 'PASS: APK metadata + version decisions'
    exit 0
}
if($Silent){exit (Invoke-SetupSession 'SETUP')}
while($true){
    Write-Host ''
    Write-Host '=== SUPRA PDA SETUP 1291 ==='
    Write-Host '[1] Cài đặt PDA'
    Write-Host '[2] Tối ưu cân bằng'
    Write-Host '[3] Tối ưu ưu tiên pin'
    Write-Host '[4] Khôi phục cấu hình tối ưu'
    Write-Host '[5] Kiểm tra ứng dụng / thông tin PDA'
    Write-Host '[0] Thoát'
    $choice=Read-Host 'Lựa chọn'
    $operation=switch($choice){'1'{'SETUP'} '2'{'BALANCED'} '3'{'BATTERY'} '4'{'RESTORE'} '5'{'AUDIT'} '0'{'EXIT'} default{'INVALID'}}
    if($operation -eq 'EXIT'){exit 0}
    if($operation -eq 'INVALID'){continue}
    $result=Invoke-SetupSession $operation
    Write-Host "Mã kết quả: $result. Quay lại menu."
}
