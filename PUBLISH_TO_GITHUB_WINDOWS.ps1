[CmdletBinding()]
param([string]$RepositoryUrl = '')
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

if (-not (Get-Command git -ErrorAction SilentlyContinue)) { throw 'GIT_NOT_INSTALLED_OR_NOT_IN_PATH' }
$Root = $PSScriptRoot
if (-not (Test-Path -LiteralPath (Join-Path $Root '.github\workflows\exchange-stage69-netbox.yml'))) {
  throw 'GITHUB_ACTION_WORKFLOW_MISSING'
}
if (-not $RepositoryUrl) {
  $RepositoryUrl = Read-Host 'Paste the HTTPS URL of your NEW EMPTY GitHub repository'
}
$RepositoryUrl = $RepositoryUrl.Trim()
if ($RepositoryUrl -notmatch '^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?/?$') {
  throw 'INVALID_GITHUB_REPOSITORY_URL'
}
if ($RepositoryUrl -notmatch '\.git$') { $RepositoryUrl = $RepositoryUrl.TrimEnd('/') + '.git' }
if (Test-Path -LiteralPath (Join-Path $Root '.git')) {
  throw 'THIS_EXTRACTED_PACKAGE_ALREADY_HAS_A_GIT_REPOSITORY'
}
$User = (& git config user.name | Out-String).Trim()
$Email = (& git config user.email | Out-String).Trim()
if (-not $User -or -not $Email) {
  throw 'GIT_IDENTITY_NOT_CONFIGURED: Configure your own git user.name and user.email before publishing'
}
& git -C $Root init -b main
if ($LASTEXITCODE -ne 0) { throw 'GIT_INIT_FAILED' }
& git -C $Root add -- .github .gitignore README.md PUBLISH_TO_GITHUB_WINDOWS.ps1 stage69
if ($LASTEXITCODE -ne 0) { throw 'GIT_ADD_FAILED' }
& git -C $Root commit -m 'Add isolated historical NetBox native validation'
if ($LASTEXITCODE -ne 0) { throw 'GIT_COMMIT_FAILED' }
& git -C $Root remote add origin $RepositoryUrl
if ($LASTEXITCODE -ne 0) { throw 'GIT_REMOTE_FAILED' }
& git -C $Root push -u origin main
if ($LASTEXITCODE -ne 0) { throw 'GITHUB_PUSH_HOLD: Check that the repository is empty and your GitHub credentials permit pushing' }
Write-Host 'EXCHANGE_STAGE69_GITHUB_UPLOAD_COMPLETED'
Write-Host ('REPOSITORY=' + $RepositoryUrl)
Write-Host 'Open the GitHub Actions tab and manually run Exchange Stage 69 - NetBox native validation.'
