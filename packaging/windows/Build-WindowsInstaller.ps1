#Requires -Version 5.1
[CmdletBinding()]
param([string]$InnoSetupCompiler)

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\..')).Path
$packageRoot = Join-Path $repo 'target\windows-package'
$localBuildTools = Join-Path $env:LOCALAPPDATA 'SignerTools-build'
$cache = Join-Path $packageRoot 'downloads'
$output = Join-Path $repo 'target\dist'
$tools = Join-Path $repo 'tools\windows-x64'
$javaRelease = '21.0.13.1_2'
$javaBaseUrl = "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-$($javaRelease.Replace('_', '%2B'))"
$javaSource = "OpenJDK21U-jdk-sources_${javaRelease}.tar.gz"

function Invoke-Native([string]$Program, [string[]]$Arguments) {
    & $Program @Arguments
    if ($LASTEXITCODE -ne 0) {
        throw "$Program exited with code $LASTEXITCODE."
    }
}

function Initialize-WindowsToolchain {
    if (!(Get-Command cargo.exe -CommandType Application -ErrorAction SilentlyContinue)) {
        $cargoBin = Join-Path $env:USERPROFILE '.cargo\bin'
        if (!(Test-Path -LiteralPath (Join-Path $cargoBin 'cargo.exe') -PathType Leaf)) {
            throw 'Install Rust with rustup and ensure cargo.exe is on PATH.'
        }
        $env:Path = "$cargoBin;$env:Path"
    }

    if (!$env:VCToolsInstallDir) {
        $vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
        if (!(Test-Path -LiteralPath $vswhere -PathType Leaf)) { throw 'Install the Visual Studio C++ Build Tools.' }
        $visualStudio = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
        if (!$visualStudio) { throw 'Install the x64 MSVC tools using the Visual Studio Installer.' }
        Import-Module (Join-Path $visualStudio 'Common7\Tools\Microsoft.VisualStudio.DevShell.dll')
        Enter-VsDevShell -VsInstallPath $visualStudio -SkipAutomaticLocation -DevCmdArguments '-arch=x64 -host_arch=x64'
    }

    if ($env:WindowsSdkDir -and $env:WindowsSDKLibVersion) {
        $sdkLibrary = Join-Path $env:WindowsSdkDir "Lib\$($env:WindowsSDKLibVersion.TrimEnd('\'))\um\x64\kernel32.lib"
        if (Test-Path -LiteralPath $sdkLibrary -PathType Leaf) { return }
    }

    $sdk = Join-Path $localBuildTools 'windows-sdk'
    $include = Join-Path $sdk 'microsoft.windows.sdk.cpp\c\Include\10.0.26100.0'
    $lib = Join-Path $sdk 'microsoft.windows.sdk.cpp.x64\c'
    $bin = Join-Path $sdk 'microsoft.windows.sdk.cpp\c\bin\10.0.26100.0\x64'
    if (!(Test-Path -LiteralPath "$lib\um\x64\kernel32.lib" -PathType Leaf) -or
        !(Test-Path -LiteralPath "$bin\fxc.exe" -PathType Leaf)) {
        throw 'Install a Windows SDK using the Visual Studio Installer.'
    }
    $env:INCLUDE = "$env:INCLUDE;$include\ucrt;$include\shared;$include\um;$include\winrt"
    $env:LIB = "$env:LIB;$lib\ucrt\x64;$lib\um\x64"
    $env:Path = "$bin;$env:Path"
    $env:GPUI_FXC_PATH = Join-Path $bin 'fxc.exe'
}

function Get-TemurinArchive([string]$Name, [string]$Sha256) {
    $archive = Join-Path $cache $Name
    if (!(Test-Path -LiteralPath $archive -PathType Leaf)) {
        $partial = "$archive.$([guid]::NewGuid().ToString('N')).part"
        try {
            Invoke-Native 'curl.exe' @('--fail', '--location', '--silent', '--show-error', '--retry', '3', '--output', $partial, "$javaBaseUrl/$Name")
            if ((Get-FileHash -LiteralPath $partial).Hash -ne $Sha256) {
                throw "SHA-256 mismatch for $Name."
            }
            Move-Item -LiteralPath $partial -Destination $archive -Force
        } finally {
            if (Test-Path -LiteralPath $partial) { Remove-Item -LiteralPath $partial -Force }
        }
    } elseif ((Get-FileHash -LiteralPath $archive).Hash -ne $Sha256) {
        throw "SHA-256 mismatch for cached archive $archive."
    }
    return $archive
}

foreach ($file in @(
    'android\lib\apksigner.jar', 'android\zipalign.exe', 'android\NOTICE.txt',
    'java\bin\java.exe', 'java\bin\jarsigner.exe', 'java\bin\keytool.exe', 'java\lib\modules',
    'java\LICENSE', 'java\NOTICE', 'THIRD-PARTY-NOTICES.txt'
)) {
    if (!(Test-Path -LiteralPath (Join-Path $tools $file) -PathType Leaf)) {
        throw "Missing vendored Windows tool file: $(Join-Path $tools $file)"
    }
}

if (!$InnoSetupCompiler) {
    $compilerCommand = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    $InnoSetupCompiler = @(
        $compilerCommand.Source
        (Join-Path $localBuildTools 'Inno Setup 7\ISCC.exe')
        (Join-Path $packageRoot 'inno\ISCC.exe')
        "$env:LOCALAPPDATA\Programs\Inno Setup 7\ISCC.exe"
        "$env:ProgramFiles\Inno Setup 7\ISCC.exe"
        "${env:ProgramFiles(x86)}\Inno Setup 7\ISCC.exe"
    ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) } | Select-Object -First 1
}
if (!$InnoSetupCompiler) {
    throw 'Install Inno Setup 7 or specify -InnoSetupCompiler with the path to ISCC.exe.'
}
$InnoSetupCompiler = (Resolve-Path -LiteralPath $InnoSetupCompiler).Path

Initialize-WindowsToolchain
New-Item -ItemType Directory -Force -Path $cache, $output | Out-Null
$sourceArchive = Get-TemurinArchive $javaSource '427e3eaec042f61c93258b5a42c86f3ddbad45a2ba95132dd4a3e3c07414bc8c'
$work = Join-Path $packageRoot "build-$([guid]::NewGuid().ToString('N'))"
$stage = Join-Path $work 'payload'
$stageTools = Join-Path $stage 'tools'
New-Item -ItemType Directory -Path $stageTools -Force | Out-Null

$savedRustFlags = $env:RUSTFLAGS
Push-Location $repo
try {
    $metadata = (cargo metadata --format-version 1 --no-deps --locked) | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Unable to read the Cargo project version.' }
    $version = $metadata.packages[0].version
    $target = 'x86_64-pc-windows-msvc'
    $env:RUSTFLAGS = '-C target-feature=+crt-static'
    Invoke-Native 'cargo' @('build', '--locked', '--release', '--target', $target, '--target-dir', (Join-Path $repo 'target'))

    Copy-Item -LiteralPath "target\$target\release\signer-tools.exe", 'LICENSE' -Destination $stage
    Copy-Item -LiteralPath "$tools\THIRD-PARTY-NOTICES.txt" -Destination $stage
    Copy-Item -LiteralPath "$tools\android", "$tools\java" -Destination $stageTools -Recurse

    $javaExe = Join-Path $stageTools 'java\bin\java.exe'
    Invoke-Native $javaExe @('-version')
    Invoke-Native $javaExe @('-jar', "$stageTools\android\lib\apksigner.jar", 'version')
    Invoke-Native $InnoSetupCompiler @(
        '-Qp', '-ns', "-DPackageVersion=$version", "-DStageDirectory=$stage", "-DOutputDirectory=$work",
        (Join-Path $PSScriptRoot 'SignerTools.iss')
    )

    $baseName = "SignerTools-$version-windows-x64-setup"
    $exe = "$baseName.exe"
    Copy-Item -LiteralPath $sourceArchive -Destination $output -Force
    Move-Item -LiteralPath (Join-Path $work $exe) -Destination $output -Force
    $checksums = foreach ($name in @($exe, $javaSource)) {
        $hash = (Get-FileHash -LiteralPath (Join-Path $output $name)).Hash.ToLowerInvariant()
        "$hash  $name"
    }
    $checksums | Set-Content -LiteralPath (Join-Path $output "$baseName.sha256.txt") -Encoding ascii
    Write-Host "Output directory: $output"
    Write-Host "Installer: $(Join-Path $output $exe)"
    Write-Host "SHA-256: $(Join-Path $output "$baseName.sha256.txt")"
    Write-Host "Temurin source: $(Join-Path $output $javaSource)"
} finally {
    Pop-Location
    $env:RUSTFLAGS = $savedRustFlags
    $resolvedWork = (Resolve-Path -LiteralPath $work).Path
    if ((Split-Path -Parent $resolvedWork) -eq (Resolve-Path -LiteralPath $packageRoot).Path) {
        Remove-Item -LiteralPath $resolvedWork -Recurse -Force
    }
}
