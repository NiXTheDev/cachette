param(
    [Parameter(Mandatory = $true)] [string] $Version,
    [Parameter(Mandatory = $true)] [string] $Dist,
    [Parameter(Mandatory = $true)] [string] $Out
)

$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

$msvcX64 = Join-Path $Dist 'cachette-x86_64-pc-windows-msvc.exe'
$msvcArm = Join-Path $Dist 'cachette-aarch64-pc-windows-msvc.exe'
foreach ($path in @($msvcX64, $msvcArm)) {
    if (-not (Test-Path $path)) { throw "missing binary: $path" }
}

# WiX source for a per-architecture MSI. The service is registered but not
# started: auth.secret must be filled in before the server can run.
foreach ($leg in @(
    @{ Arch = 'x64';   Bin = $msvcX64; Upgrade = 'A1B2C3D4-0000-4000-8000-000000000001' },
    @{ Arch = 'arm64'; Bin = $msvcArm; Upgrade = 'A1B2C3D4-0000-4000-8000-000000000002' }
)) {
    $work = Join-Path $Out "msi-$($leg.Arch)"
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    Copy-Item $leg.Bin (Join-Path $work 'cachette.exe') -Force
    Copy-Item (Join-Path $PSScriptRoot '..\..\cachette.example.toml') (Join-Path $work 'cachette.example.toml') -Force
    $wxs = Join-Path $work 'cachette.wxs'
    @"
<Wix xmlns="http://wixtoolset.org/schemas/v4/wxs">
  <Package Name="cachette ($($leg.Arch))" Manufacturer="NiXTheDev" Version="$Version"
           UpgradeCode="$($leg.Upgrade)" Compressed="yes">
    <MajorUpgrade DowngradeErrorMessage="A newer version of cachette is installed." />
    <MediaTemplate EmbedCab="yes" />
    <Feature Id="Main" Title="cachette" Level="1">
      <ComponentGroupRef Id="CachetteComponents" />
    </Feature>
    <Directory Id="TARGETDIR" Name="SourceDir">
      <Directory Id="ProgramFiles64Folder">
        <Directory Id="INSTALLFOLDER" Name="cachette">
          <Component Id="Binary" Guid="*" Directory="INSTALLFOLDER">
            <File Id="CachetteExe" Source="cachette.exe" KeyPath="yes" />
            <ServiceInstall Id="CachetteService" Name="cachette" DisplayName="cachette CI cache server"
                            Start="demand" Type="ownProcess" Arguments="serve" ErrorControl="normal" />
            <ServiceControl Id="CachetteServiceControl" Name="cachette" Start="install" Stop="both" Remove="uninstall" Wait="yes" />
          </Component>
          <Component Id="Config" Guid="*" Directory="INSTALLFOLDER">
            <File Id="ExampleConfig" Source="cachette.example.toml" KeyPath="yes" />
          </Component>
        </Directory>
      </Directory>
    </Directory>
    <ComponentGroup Id="CachetteComponents">
      <ComponentRef Id="Binary" />
      <ComponentRef Id="Config" />
    </ComponentGroup>
  </Package>
</Wix>
"@ | Set-Content -Path $wxs -Encoding UTF8
    & wix build $wxs -o (Join-Path $Out "cachette-$Version-$($leg.Arch).msi")
    if ($LASTEXITCODE -ne 0) { throw "wix build failed for $($leg.Arch)" }
}
