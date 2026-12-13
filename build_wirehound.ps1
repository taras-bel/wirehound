$ErrorActionPreference = 'Continue'

$dir = 'D:\kali_blackarch_tools\implemented\cpp\above'
Set-Location $dir

$vcvars = @(
  'C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat',
  'C:\Program Files\Microsoft Visual Studio\2022\Enterprise\VC\Auxiliary\Build\vcvars64.bat',
  'C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Auxiliary\Build\vcvars64.bat'
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $vcvars) { Write-Host 'vcvars64.bat not found'; exit 1 }
Write-Host "Using: $vcvars"

$srcs = 'wirehound.cpp pcap_file.cpp protocols.cpp oui.cpp capture.cpp'
$cmd = "`"$vcvars`" >nul 2>&1 && cl /EHsc /std:c++17 /O2 /nologo /Fe:`"$dir\wirehound.exe`" $srcs"
& cmd.exe /c $cmd 2>&1

if ($LASTEXITCODE -eq 0) {
    Write-Host '[OK] wirehound.exe built'
    Get-Item "$dir\wirehound.exe" | Select-Object Name, Length
} else {
    Write-Host "[FAIL] build failed (exit $LASTEXITCODE)"
}
