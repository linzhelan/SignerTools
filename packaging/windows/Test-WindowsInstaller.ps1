#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string]$InstallerPath,
    [string]$ApkFixture,
    [string]$AabFixture,
    [switch]$DesktopShortcut
)

$ErrorActionPreference = 'Stop'
$installer = (Resolve-Path -LiteralPath $InstallerPath).Path
if ((Get-AuthenticodeSignature -LiteralPath $installer).Status -ne 'NotSigned') {
    throw 'Expected an unsigned SignerTools installer.'
}
if ($ApkFixture) { $ApkFixture = (Resolve-Path -LiteralPath $ApkFixture).Path }
if ($AabFixture) { $AabFixture = (Resolve-Path -LiteralPath $AabFixture).Path }

$uninstallEntry = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{B80A0C6D-6071-41E4-B882-E9F95F12F478}_is1'
if (Test-Path -LiteralPath $uninstallEntry) {
    throw 'Run this installer test under a Windows account without an existing SignerTools installation.'
}
$shortcut = Join-Path ([Environment]::GetFolderPath('DesktopDirectory')) 'SignerTools.lnk'
if ($DesktopShortcut -and (Test-Path -LiteralPath $shortcut)) {
    throw "The desktop shortcut already exists: $shortcut"
}

$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$work = Join-Path $repo "target\windows-package\test-$([guid]::NewGuid().ToString('N'))"
$install = Join-Path $work 'Installed SignerTools'
$installLog = Join-Path $work 'install.log'
$uninstallLog = Join-Path $work 'uninstall.log'
$keystore = Join-Path $work 'fixture.p12'
$aligned = Join-Path $work 'aligned.apk'
$apk = Join-Path $work 'signed.apk'
$bundle = Join-Path $work 'signed.aab'
New-Item -ItemType Directory -Path $work -Force | Out-Null
Write-Host "Installer test logs: $work"

function Invoke-VerifiedTool([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Program exited with code $LASTEXITCODE." }
}

$previousEnvironment = @{}
foreach ($variable in @('JAVA_HOME', 'SIGNERTOOLS_JAVA_HOME', 'SIGNERTOOLS_BUILD_TOOLS', 'SIGNERTOOLS_INSTALLER_TEST_PASSWORD')) {
    $previousEnvironment[$variable] = [Environment]::GetEnvironmentVariable($variable)
    [Environment]::SetEnvironmentVariable($variable, $null)
}

$app = $null
try {
    $setupOptions = @('/SP-', '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/DIR=`"$install`"", "/LOG=`"$installLog`"")
    if ($DesktopShortcut) {
        $setupOptions += '/TASKS=desktopicon'
    } else {
        $setupOptions += '/NOICONS'
    }
    $setup = Start-Process -FilePath $installer -ArgumentList $setupOptions -WindowStyle Hidden -Wait -PassThru
    if ($setup.ExitCode -ne 0) { throw "Installer exited with code $($setup.ExitCode). Check $installLog." }

    $appPath = Join-Path $install 'signer-tools.exe'
    if ($DesktopShortcut) {
        if (!(Test-Path -LiteralPath $shortcut -PathType Leaf)) { throw 'Setup did not create the desktop shortcut.' }
        $link = (New-Object -ComObject WScript.Shell).CreateShortcut($shortcut)
        if ($link.TargetPath -ne $appPath) { throw "Unexpected desktop shortcut target: $($link.TargetPath)" }
        Write-Host 'Desktop shortcut points to the installed application.'
    }
    $java = Join-Path $install 'tools\java\bin'
    $android = Join-Path $install 'tools\android'
    foreach ($file in @(
        $appPath, "$java\java.exe", "$java\keytool.exe", "$java\jarsigner.exe", "$android\zipalign.exe",
        "$android\lib\apksigner.jar", "$android\NOTICE.txt", "$install\tools\java\LICENSE",
        "$install\tools\java\NOTICE", "$install\THIRD-PARTY-NOTICES.txt"
    )) {
        if (!(Test-Path -LiteralPath $file -PathType Leaf)) { throw "Missing installed file: $file" }
    }

    Invoke-VerifiedTool "$java\java.exe" @('-version')
    Invoke-VerifiedTool "$java\java.exe" @('-jar', "$android\lib\apksigner.jar", 'version')
    Invoke-VerifiedTool "$java\jarsigner.exe" @('-help') | Out-Null
    $env:SIGNERTOOLS_INSTALLER_TEST_PASSWORD = [guid]::NewGuid().ToString('N')
    $passwordVariable = 'SIGNERTOOLS_INSTALLER_TEST_PASSWORD'
    Invoke-VerifiedTool "$java\keytool.exe" @(
        '-J-Duser.language=en', '-genkeypair', '-storetype', 'PKCS12', '-keystore', $keystore, '-storepass:env', $passwordVariable,
        '-alias', 'fixture', '-keyalg', 'RSA', '-keysize', '2048', '-dname', 'CN=SignerTools Installer Test', '-validity', '2'
    )

    if ($ApkFixture) {
        Invoke-VerifiedTool "$android\zipalign.exe" @('-P', '16', '4', $ApkFixture, $aligned)
        Invoke-VerifiedTool "$java\java.exe" @(
            '-jar', "$android\lib\apksigner.jar", 'sign', '--ks', $keystore, '--ks-key-alias', 'fixture',
            '--ks-pass', "env:$passwordVariable", '--v4-signing-enabled', 'false', '--out', $apk, $aligned
        )
        Invoke-VerifiedTool "$java\java.exe" @('-jar', "$android\lib\apksigner.jar", 'verify', '--print-certs', $apk)
        Write-Host 'APK signing and verification passed.'
    }

    if ($AabFixture) {
        Invoke-VerifiedTool "$java\jarsigner.exe" @(
            '-J-Duser.language=en', '-keystore', $keystore, '-storepass:env', $passwordVariable, '-signedjar', $bundle, $AabFixture, 'fixture'
        )
        $verification = Invoke-VerifiedTool "$java\jarsigner.exe" @(
            '-J-Duser.language=en', '-J-Duser.country=US', '-verify', '-strict', '-keystore', $keystore,
            '-storepass:env', $passwordVariable, $bundle, 'fixture'
        )
        if ('jar verified.' -notin $verification) { throw 'Expected jarsigner to report a verified AAB.' }
        Write-Host 'AAB signing and verification passed.'
    }

    # Keep the test instance from migrating the current user's legacy keystores.
    New-Item -ItemType Directory -Path (Join-Path $install 'data\keystores') -Force | Out-Null
    $app = Start-Process -FilePath $appPath -WorkingDirectory $work -WindowStyle Minimized -PassThru
    $deadline = [DateTime]::UtcNow.AddSeconds(15)
    do {
        Start-Sleep -Milliseconds 250
        $app.Refresh()
    } until ($app.HasExited -or $app.MainWindowTitle -eq 'SignerTools' -or [DateTime]::UtcNow -gt $deadline)
    if ($app.HasExited -or $app.MainWindowTitle -ne 'SignerTools') { throw 'Installed SignerTools did not open its window.' }
    Write-Host 'Installed application opened its window.'
} finally {
    foreach ($pair in $previousEnvironment.GetEnumerator()) {
        [Environment]::SetEnvironmentVariable($pair.Key, $pair.Value)
    }
    if ($app -and !$app.HasExited) {
        if (!$app.CloseMainWindow() -or !$app.WaitForExit(4000)) { Stop-Process -InputObject $app }
    }
    foreach ($file in @($keystore, $aligned, $apk, $bundle)) {
        if (Test-Path -LiteralPath $file) { Remove-Item -LiteralPath $file -Force }
    }
    $uninstaller = Join-Path $install 'unins000.exe'
    if (Test-Path -LiteralPath $uninstaller -PathType Leaf) {
        $uninstall = Start-Process -FilePath $uninstaller -ArgumentList @(
            '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', "/LOG=`"$uninstallLog`""
        ) -WindowStyle Hidden -Wait -PassThru
        if ($uninstall.ExitCode -ne 0) { throw "Uninstaller exited with code $($uninstall.ExitCode). Check $uninstallLog." }
    }
}

if ((Test-Path -LiteralPath $install) -or (Test-Path -LiteralPath $uninstallEntry)) {
    throw 'The test install directory or uninstall entry remains after removal.'
}
if ($DesktopShortcut -and (Test-Path -LiteralPath $shortcut)) {
    throw 'The desktop shortcut remains after uninstall.'
}
Write-Host 'Installer is unsigned. Installation, launch and uninstall passed.'
