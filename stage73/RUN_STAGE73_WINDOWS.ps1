[CmdletBinding()]
param([switch]$UseExistingEnvironment)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$Root=$PSScriptRoot
if (Get-Command py -ErrorAction SilentlyContinue) { $Launcher='py' }
elseif (Get-Command python -ErrorAction SilentlyContinue) { $Launcher='python' }
else { throw 'PYTHON_NOT_FOUND' }
if ($UseExistingEnvironment) {
  if ($Launcher -eq 'py') { $Python='py'; $PyArgs=@('-3') }
  else { $Python='python'; $PyArgs=@() }
} else {
  $Venv=Join-Path $Root '.stage73-venv'
  if ($Launcher -eq 'py') { & py -3 -m venv $Venv }
  else { & python -m venv $Venv }
  if ($LASTEXITCODE -ne 0) { throw 'VENV_CREATION_FAILED' }
  $Python=Join-Path $Venv 'Scripts\python.exe'
  $PyArgs=@()
  & $Python -m pip install --disable-pip-version-check -r (Join-Path $Root 'requirements.txt')
  if ($LASTEXITCODE -ne 0) { throw 'STAGE73_DEPENDENCIES_FAILED' }
}
Push-Location $Root
try {
  $Commands=@(
    @('-m','unittest','discover','-s','tests','-v'),
    @('stage73.py'),
    @('asgi_native.py')
  )
  foreach($Cmd in $Commands) {
    & $Python @PyArgs @Cmd
    if ($LASTEXITCODE -ne 0) { throw ('STAGE73_STEP_FAILED: '+($Cmd -join ' ')) }
  }
  $Zip=Join-Path $HOME ('Downloads\Exchange_Stage73_Return_'+(Get-Date -Format 'yyyyMMdd_HHmmss')+'.zip')
  if (Test-Path $Zip) { Remove-Item -LiteralPath $Zip -Force }
  Compress-Archive -Path (Join-Path $Root 'outputs\*'),(Join-Path $Root 'generated\*.py') -DestinationPath $Zip
  Write-Host 'STAGE73_NATIVE_REPRODUCTION_PASS' -ForegroundColor Green
  Write-Host "STAGE73_RETURN_ZIP=$Zip"
}
finally { Pop-Location }
