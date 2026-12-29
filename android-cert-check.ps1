# Android versions only. cert-check.ps1 does the work and checks iOS too.
param(
    [Parameter(Mandatory = $true)][string]$Url,
    [string[]]$Certificate,
    [int[]]$Android
)
& "$PSScriptRoot/cert-check.ps1" -Url $Url -Only Android -Certificate $Certificate -Android $Android
exit $LASTEXITCODE
