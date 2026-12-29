# Android versions only. cert-check.ps1 does the work and checks iOS too.
param(
    [Parameter(Mandatory = $true)][string]$Url,
    [string[]]$Certificate,
    [ValidateSet(7, 8, 9, 10, 11, 12, 13, 14, 15, 16)][int[]]$Android = @(7, 8, 9, 10, 11, 12, 13, 14, 15, 16)
)
& "$PSScriptRoot\cert-check.ps1" -Url $Url -Certificate $Certificate -Android $Android
exit $LASTEXITCODE
