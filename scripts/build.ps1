[CmdletBinding()]
param(
    [string]$OpenSSLRoot,
    [ValidateSet('Release','Debug')][string]$Configuration='Release'
)
$ErrorActionPreference='Stop'
$root=Split-Path -Parent $PSScriptRoot
$cmake=(Get-Command cmake -ErrorAction Stop).Source
if(-not $OpenSSLRoot -and $env:OPENSSL_ROOT_DIR){$OpenSSLRoot=$env:OPENSSL_ROOT_DIR}
# Construct a child-only case-insensitive environment to avoid duplicated
# NO_PROXY/no_proxy entries emitted by some launchers into older MSBuild tasks.
function Invoke-Clean([string[]]$Arguments){
    $psi=New-Object Diagnostics.ProcessStartInfo
    $psi.FileName=$cmake
    $psi.UseShellExecute=$false
    $psi.CreateNoWindow=$true
    $psi.WorkingDirectory=$root
    foreach($v in $Arguments){[void]$psi.ArgumentList.Add($v)}
    $psi.Environment.Clear()
    foreach($item in [Environment]::GetEnvironmentVariables().GetEnumerator()){$psi.Environment[[string]$item.Key]=[string]$item.Value}
    $proc=[Diagnostics.Process]::Start($psi)
    try{$proc.WaitForExit();if($proc.ExitCode -ne 0){throw ('CMake returned '+$proc.ExitCode)}}finally{$proc.Dispose()}
}
$configure=@('-S',$root,'-B',(Join-Path $root 'build'),'-G','Visual Studio 17 2022','-A','x64')
if($OpenSSLRoot){$configure+=('-DOPENSSL_ROOT_DIR='+$OpenSSLRoot)}
Invoke-Clean $configure
Invoke-Clean @('--build',(Join-Path $root 'build'),'--config',$Configuration,'--parallel','6')
Write-Output ('Built executables: '+(Join-Path $root 'build\bin'))
