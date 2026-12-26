param([string]$Apk,[string]$AdbPath,[switch]$SkipEnrollment,[switch]$Silent,[string]$Device,[string]$Connect,[switch]$SkipDebloat)
$ErrorActionPreference='Stop'
$pkg='vn.supra.pdalauncher'
$component="$pkg/.MainActivity"
$admin="$pkg/.LauncherAdminReceiver"
$guard="$pkg/.GuardService"
$api='https://inventory.supra.cc.cd'
$expectedMinVersion='0.4.14'
$root=$PSScriptRoot
$logDir=Join-Path $root 'setup-logs'
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
$log=Join-Path $logDir ("PDA-"+(Get-Date -Format 'yyyyMMdd-HHmmss')+".log")
function Write-Setup([string]$line){
    $record="[$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] $line"
    Write-Host $record
    Add-Content -LiteralPath $log -Value $record -Encoding UTF8
}
function Invoke-Adb([string[]]$Arguments,[string]$Label,[switch]$Quiet,[switch]$RequireOk){
    Write-Setup "$Label START"
    $prior=$ErrorActionPreference
    try {
        $ErrorActionPreference='Continue'
        $out=@(& $script:adb @Arguments 2>&1 | ForEach-Object { "$_" })
        $rc=$LASTEXITCODE
    }finally{$ErrorActionPreference=$prior}
    $text=($out -join "`n")
    Write-Setup "$Label exit=$rc"
    if(!$Quiet){foreach($line in $out){Write-Setup $line}}
    if($RequireOk -and ($rc -ne 0 -or $text -match '(?i)device offline|unauthorized|no devices|device not found|protocol fault|cannot connect')){
        throw "ADB_FAILED_$Label"
    }
    [pscustomobject]@{Code=$rc;Text=$text}
}
function Device-Adb([string[]]$Arguments,[string]$Label,[switch]$Quiet,[switch]$RequireOk){
    Invoke-Adb -Arguments (@('-s',$script:device)+$Arguments) -Label $Label -Quiet:$Quiet -RequireOk:$RequireOk
}
function Has-Owner([string]$value){
    # Android 10/11 dumpsys output varies. Match the device-owner block,
    # not a similarly named active admin listed elsewhere.
    return $value -match '(?is)Device Owner\s*:\s*(?:\r?\n[^\r\n]*){0,3}?[^\r\n]*vn\.supra\.pdalauncher/[^ \r\n}]*LauncherAdminReceiver'
}
function Normalize-Serial([string]$value){
    if(!$value){return ''}
    return ($value.Trim().Normalize([Text.NormalizationForm]::FormKC).ToUpperInvariant() -replace '[^A-Z0-9]','')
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
        if($files.Count -ne 1){throw 'Khong tim thay dung 1 file APK phat hanh (SUPRA-PDA-Launcher-v*.apk). Hay truyen tham so -Apk PATH.'}
        $Apk=$files[0].FullName
    }
    $Apk=(Resolve-Path -LiteralPath $Apk).Path
    $apkFileName=[IO.Path]::GetFileName($Apk)
    if($apkFileName -match 'v(\d+\.\d+\.\d+)' -and [version]$Matches[1] -lt [version]$expectedMinVersion){
        Write-Setup "CANH BAO: Phien ban APK ($($Matches[1])) thap hon ban khuyen nghi $expectedMinVersion."
    }
    $actualHash=(Get-FileHash -LiteralPath $Apk -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Setup "APK SHA256 $actualHash"
    $manifest=Join-Path $root 'SHA256SUMS.txt'
    if(Test-Path -LiteralPath $manifest){
        $entry=@(Get-Content -LiteralPath $manifest | Where-Object {$_ -match ('^[a-fA-F0-9]{64}\s+\*?'+[regex]::Escape($apkFileName)+'$')})
        if($entry.Count -ne 1 -or $entry[0].Substring(0,64).ToLowerInvariant() -ne $actualHash){throw 'SAI_MA_KIEM_TRA_APK'}
        Write-Setup 'APK_CHECKSUM PASS'
    }elseif($Silent){throw 'Che do Silent bat buoc co file SHA256SUMS.txt de xac minh APK.'}
    else{Write-Setup 'Khong tim thay SHA256SUMS.txt; khuyen nghi dung goi phat hanh chinh thuc.'}

    Write-Setup 'BUOC 1/5: KET NOI ADB'
    [void](Invoke-Adb -Arguments @('version') -Label 'ADB_VERSION' -RequireOk)
    if($Connect){
        if($Connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Dia chi IP:Port ADB khong hop le.'}
        [void](Invoke-Adb -Arguments @('connect',$Connect) -Label 'ADB_CONNECT' -RequireOk)
    }
    $ready=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($Silent -or $Connect -or $Device -or $ready.Count -eq 1){$mode='1'}
    else{$mode=Read-Host 'Chon ket noi: 1=USB/Wi-Fi da san sang, 2=Ghep noi go loi khong day, 3=Ket noi cong da co'}
    if($mode -eq '2'){
        $pair=Read-Host 'Nhap IP:Port ghep noi (trong muc Ghep noi bang ma)'
        if($pair -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Dia chi ghep noi khong hop le.'}
        # ADB reads the pairing code interactively; never capture it in the log.
        & $script:adb pair $pair
        if($LASTEXITCODE -ne 0){throw 'GHEP_NOI_ADB_THAT_BAI'}
        Write-Setup 'ADB_PAIR PASS'
    }
    if($mode -in @('2','3')){
        $connect=Read-Host 'Nhap IP:Port go loi (hien thi o man hinh chinh Go loi khong day)'
        if($connect -notmatch '^[a-zA-Z0-9.:\[\]-]+:\d{1,5}$'){throw 'Dia chi go loi khong hop le.'}
        [void](Invoke-Adb -Arguments @('connect',$connect) -Label 'ADB_CONNECT' -RequireOk)
    }
    $devices=@(& $script:adb devices | ForEach-Object {if($_ -match '^(\S+)\s+device\s*$'){$Matches[1]}})
    if($devices.Count -eq 0){throw 'Khong tim thay thiet bi PDA dang ket noi va da cap quyen ADB.'}
    if($Device){
        if($devices -notcontains $Device){throw 'Thiet bi duoc chi dinh chua ket noi hoac chua cap quyen ADB.'}
        $script:device=$Device
    }elseif($devices.Count -eq 1){$script:device=$devices[0]}
    elseif($Silent){throw 'Co nhieu PDA cung ket noi; hay chi dinh -Device.'}
    else{
        for($i=0;$i -lt $devices.Count;$i++){Write-Host "$($i+1): $($devices[$i])"}
        $choice=0
        if(![int]::TryParse((Read-Host 'Chon so thu tu PDA'),[ref]$choice) -or $choice -lt 1 -or $choice -gt $devices.Count){throw 'Lua chon PDA khong hop le.'}
        $script:device=$devices[$choice-1]
    }
    Write-Setup "ADB_DEVICE $script:device"
    $state=(Device-Adb -Arguments @('get-state') -Label 'ADB_STATE' -RequireOk).Text.Trim()
    if($state -ne 'device'){throw 'Thiet bi PDA khong o trang thai san sang.'}

    $serial=Normalize-Serial (Device-Adb -Arguments @('shell','getprop','ro.serialno') -Label 'DEVICE_SERIAL' -RequireOk).Text
    if(!$serial -or $serial -eq 'UNKNOWN'){
        $serial=Normalize-Serial (Device-Adb -Arguments @('shell','getprop','ro.boot.serialno') -Label 'BOOT_SERIAL' -RequireOk).Text
    }
    $model=(Device-Adb -Arguments @('shell','getprop','ro.product.model') -Label 'DEVICE_MODEL' -RequireOk).Text.Trim()
    foreach($property in @('ro.build.version.release','ro.build.display.id','ro.build.version.sdk')){
        [void](Device-Adb -Arguments @('shell','getprop',$property) -Label $property -RequireOk)
    }
    Write-Setup "THIET_BI serial=$serial model=$model"

    Write-Setup 'BUOC 2/5: CAI DAT APK LAUNCHER'
    $install=Device-Adb -Arguments @('install','-r',$Apk) -Label 'INSTALL_APK' -RequireOk
    if($install.Text -notmatch 'Success'){
        if($install.Text -match 'VERIFICATION|BLOCKED|USER_RESTRICTED|INSTALL_FAILED_ABORTED'){
            Write-Setup 'Cai dat bi chan boi xac minh ung dung hoac chinh sach thiet bi. Giu nguyen ung dung hien tai.'
        }
        throw 'CAI_DAT_APK_THAT_BAI'
    }

    Write-Setup 'BUOC 3/5: QUYEN QUAN TRI THIET BI VA CHINH SACH'
    $before=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_BEFORE' -RequireOk
    if(!(Has-Owner $before.Text)){
        [void](Device-Adb -Arguments @('shell','pm','list','users') -Label 'OWNER_USER_PREFLIGHT' -RequireOk)
        [void](Device-Adb -Arguments @('shell','dpm','help') -Label 'OWNER_COMMAND_SUPPORT')
        $owner=Device-Adb -Arguments @('shell','dpm','set-device-owner','--user','0',$admin) -Label 'SET_DEVICE_OWNER'
        if($owner.Text -match 'unknown option|invalid option|Unknown command|usage:'){
            [void](Device-Adb -Arguments @('shell','dpm','set-device-owner',$admin) -Label 'SET_DEVICE_OWNER_COMPAT')
        }
    }
    $after=Device-Adb -Arguments @('shell','dumpsys','device_policy') -Label 'DEVICE_POLICY_AFTER' -RequireOk
    $ownerOk=Has-Owner $after.Text
    if($ownerOk){Write-Setup 'DEVICE_OWNER PASS'}
    else{Write-Setup 'DEVICE_OWNER CHUA_XAC_NHAN; kiem tra ket qua lenh dpm. Khong reset may hoac xoa tai khoan.'}

    # Preserve pre-existing accessibility services; add only this app's service.
    $current=(Device-Adb -Arguments @('shell','settings','get','secure','enabled_accessibility_services') -Label 'ACCESSIBILITY_BEFORE' -RequireOk).Text.Trim()
    $services=@($current -split ':' | Where-Object {$_ -and $_ -ne 'null'})
    if($services -notcontains $guard){$services+=@($guard)}
    [void](Device-Adb -Arguments @('shell','settings','put','secure','enabled_accessibility_services',($services -join ':')) -Label 'ENABLE_LAUNCHER_GUARD' -RequireOk)
    [void](Device-Adb -Arguments @('shell','settings','put','secure','accessibility_enabled','1') -Label 'ENABLE_ACCESSIBILITY' -RequireOk)
    [void](Device-Adb -Arguments @('shell','dumpsys','accessibility') -Label 'ACCESSIBILITY_AFTER' -RequireOk)
    [void](Device-Adb -Arguments @('shell','pm','grant',$pkg,'android.permission.READ_PHONE_STATE') -Label 'READ_PHONE_STATE' -RequireOk)
    [void](Device-Adb -Arguments @('shell','settings','put','global','auto_time','1') -Label 'AUTO_TIME_ENABLE' -RequireOk)
    [void](Device-Adb -Arguments @('shell','settings','put','global','auto_time_zone','1') -Label 'AUTO_ZONE_ENABLE' -RequireOk)
    $autoTime=(Device-Adb -Arguments @('shell','settings','get','global','auto_time') -Label 'AUTO_TIME_VERIFY' -RequireOk).Text.Trim()
    $autoZone=(Device-Adb -Arguments @('shell','settings','get','global','auto_time_zone') -Label 'AUTO_ZONE_VERIFY' -RequireOk).Text.Trim()
    $timeOk=$autoTime -eq '1' -and $autoZone -eq '1'
    if($timeOk){Write-Setup 'AUTO_TIME_ZONE_FLAGS PASS'}else{Write-Setup 'AUTO_TIME_ZONE_FLAGS CHUA_XAC_NHAN'}
    $clock=(Device-Adb -Arguments @('shell','date','+%s') -Label 'DEVICE_CLOCK_EPOCH' -RequireOk).Text.Trim()
    $epoch=0L
    $clockOk=[long]::TryParse($clock,[ref]$epoch) -and [Math]::Abs($epoch-[DateTimeOffset]::UtcNow.ToUnixTimeSeconds()) -le 60
    if($clockOk){Write-Setup 'DEVICE_CLOCK_WITHIN_PC_60S PASS'}
    else{Write-Setup 'DONG_HO_PDA_CHUA_DONG_BO; kiem tra mang va dong ho may tinh.'}

    # S4: Shared ringer & alert max-volume policy (normal + Device Owner).
    # Dynamically reads device max volume for RING (2) and ALARM (4) only; never touches CALL or MEDIA.
    $zenMode=(Device-Adb -Arguments @('shell','settings','get','global','zen_mode') -Label 'RINGER_ZEN_CHECK').Text.Trim()
    if($zenMode -and $zenMode -ne '0' -and $zenMode -ne 'null'){
        Write-Setup "RINGER_POLICY CANH_BAO: DND dang bat (zen_mode=$zenMode); OEM/DND co the han che chuong."
    }
    $ringerCmd=Device-Adb -Arguments @('shell','cmd','audio','set-ringer-mode','NORMAL') -Label 'RINGER_MODE_NORMAL'
    if($ringerCmd.Code -ne 0){
        [void](Device-Adb -Arguments @('shell','settings','put','system','mode_ringer','2') -Label 'RINGER_MODE_FALLBACK')
    }
    [void](Device-Adb -Arguments @('shell','settings','put','system','vibrate_when_ringing','0') -Label 'RINGER_NO_VIBRATE')
    [void](Device-Adb -Arguments @('shell','settings','put','system','apply_ramping_ringer','0') -Label 'RINGER_NO_RAMP')
    $ringerPolicyOk=$true
    foreach($streamPair in @(@{Name='RING';Id='2'},@{Name='ALARM';Id='4'})){
        $sName=$streamPair.Name; $sId=$streamPair.Id
        $q=Device-Adb -Arguments @('shell','cmd','media_session','volume','--stream',$sId,'--get') -Label "RINGER_GET_$sName"
        if($q.Text -match 'range=\[\d+\.\.(\d+)\]'){
            $maxVol=$Matches[1]
            $setRes=Device-Adb -Arguments @('shell','cmd','media_session','volume','--stream',$sId,'--set',$maxVol) -Label "RINGER_SET_${sName}_MAX"
            $chkRes=Device-Adb -Arguments @('shell','cmd','media_session','volume','--stream',$sId,'--get') -Label "RINGER_VERIFY_$sName"
            if($setRes.Code -ne 0 -or $chkRes.Text -notmatch "volume is $maxVol\b"){
                $ringerPolicyOk=$false
                Write-Setup "RINGER_POLICY CANH_BAO ($sName): chua dat muc toi da $maxVol (co the bi DND/OEM/fixed volume han che)."
            }
        }else{
            $ringerPolicyOk=$false
            Write-Setup "RINGER_POLICY CANH_BAO ($sName): thiet bi khong ho tro doc muc am luong toi da qua media_session."
        }
    }
    if($ringerPolicyOk){Write-Setup 'RINGER_POLICY PASS'}
    else{Write-Setup 'RINGER_POLICY CHUA_XAC_NHAN; kiem tra quyen DND hoac gioi han OEM tren PDA.'}

    Write-Setup 'BUOC 4/5: DAT MAN HINH CHINH MAC DINH'
    [void](Device-Adb -Arguments @('shell','cmd','package','set-home-activity','--user','0',$component) -Label 'SET_DEFAULT_HOME' -RequireOk)
    $homeCheck=Device-Adb -Arguments @('shell','cmd','package','resolve-activity','--brief','-a','android.intent.action.MAIN','-c','android.intent.category.HOME') -Label 'VERIFY_DEFAULT_HOME' -RequireOk
    if($homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/'){Write-Setup 'HOME CHUA_XAC_NHAN; vui long chon Launcher PDA trong cai dat Man hinh chinh.'}
    [void](Device-Adb -Arguments @('shell','am','start','-n',$component) -Label 'START_LAUNCHER' -RequireOk)

    Write-Setup 'BUOC 5/5: DANG KY THIET BI VA XAC MINH CUOI'
    $enrolled=$false
    if($Silent -and !$SkipEnrollment){
        Write-Setup 'Dang ky thiet bi can dang nhap quan tri vien; hay chay tuong tac 1 lan.'
    }elseif(!$SkipEnrollment){
        if(!$serial -or $serial -eq 'UNKNOWN'){throw 'Khong doc duoc so Serial phan cung; khong the dang ky an toan.'}
        if(!$model){throw 'Khong doc duoc Model thiet bi (ro.product.model); khong the dang ky an toan.'}
        $username=Read-Host 'Tai khoan quan tri (ADMIN / PICKPACK_ADMIN / ROOT)'
        if((Read-Host 'Gui ma OTP qua Email ngay bay gio? (y/N)') -eq 'y'){
            try{
                [void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/code" -Method Post -ContentType 'application/json' -Body (@{username=$username}|ConvertTo-Json -Compress))
                Write-Setup 'Da gui yeu cau OTP Email.'
            }catch{
                Write-Setup 'Khong phat hanh OTP Email; tai khoan dung mat khau co the nhap mat khau truc tiep.'
            }
        }
        $proof=Read-Host 'Mat khau / HHmm / ma OTP Email' -AsSecureString
        $plain=[System.Net.NetworkCredential]::new('', $proof).Password
        $session=$null
        try{
            $session=Invoke-RestMethod -Uri "$api/api/pda-manager/auth/login" -Method Post -ContentType 'application/json' -Body (@{username=$username;password=$plain}|ConvertTo-Json -Compress)
            $plain=$null
            if($session.token -notmatch '^[a-f0-9]{64}$'){throw 'Phien dang nhap quan tri khong hop le.'}
            $headers=@{Authorization="Bearer $($session.token)"}
            $ticketBody=@{serial=$serial;model=$model} | ConvertTo-Json -Compress
            $issued=Invoke-RestMethod -Uri "$api/api/agent/pda-manager/v1/setup-ticket" -Method Post -Headers $headers -ContentType 'application/json' -Body $ticketBody
            if($issued.ticket -notmatch '^[a-f0-9]{64}$'){throw 'Phieu cai dat tu may chu khong hop le.'}
            $bytes=[Text.Encoding]::ASCII.GetBytes($issued.ticket)
            $sha=[Security.Cryptography.SHA256]::Create()
            try{$correlation=([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant().Substring(0,12)}
            finally{$sha.Dispose();[Array]::Clear($bytes,0,$bytes.Length)}
            # Never include the one-time ticket or proof in setup logs.
            [void](Device-Adb -Arguments @('shell','am','start','-n',$component,'--es','pdam_setup_ticket',$issued.ticket) -Label 'PROVISION_TICKET_DELIVERY' -Quiet -RequireOk)
            $issued=$null
            $enrolled=$false
            for($i=0;$i -lt 12;$i++){
                Start-Sleep -Seconds 5
                $lines=@(& $script:adb -s $script:device logcat -d -s 'SUPRA_SETUP:I' '*:S' 2>&1 | Where-Object { "$_" -match [regex]::Escape($correlation) })
                foreach($line in $lines){Write-Setup "$line"}
                if(($lines -join ' ') -match 'ENROLL_PASS'){$enrolled=$true;break}
            }
            if(!$enrolled){Write-Setup 'DANG_KY CHUA_XAC_NHAN; kiem tra ket noi mang tren PDA, danh ba thiet bi va man hinh chinh mac dinh.'}
        }finally{
            $plain=$null;$proof=$null
            if($session -and $session.token){
                try{[void](Invoke-RestMethod -Uri "$api/api/pda-manager/auth/logout" -Method Post -Headers @{Authorization="Bearer $($session.token)"} -ContentType 'application/json' -Body '{}')}catch{}
            }
        }
    }
    Write-Setup 'HOAN TAT CAI DAT; kiem tra tung muc PASS/CHUA_XAC_NHAN o tren.'
    Write-Host "Nhat ky: $log"
    if(!$ownerOk -or !$timeOk -or !$clockOk -or $homeCheck.Text -notmatch 'vn\.supra\.pdalauncher/' -or (!$SkipEnrollment -and !$enrolled)){exit 2}
    exit 0
}catch{
    # Deliberately do not print HTTP bodies or command arguments that might
    # contain a credential. The ADB steps above have already logged diagnostics.
    Write-Setup ("CAI_DAT_THAT_BAI "+$_.Exception.GetType().Name)
    Write-Host "Nhat ky: $log"
    exit 1
}
