# Writes the license texts of everything that is built into Kestrel to one file, which
# has to come with the program.
param([Parameter(Mandatory)][string]$Out)
$ErrorActionPreference = 'Stop'
Set-Location (Split-Path $PSScriptRoot)
$json = cargo metadata --format-version 1 --locked --filter-platform x86_64-pc-windows-msvc
if ($LASTEXITCODE -ne 0) { throw 'cargo metadata failed' }
$packages = ($json | ConvertFrom-Json).packages | Where-Object { $_.source } | Sort-Object name, version
$texts = @{}
$list = foreach ($p in $packages) {
    $folder = Split-Path $p.manifest_path
    $files = Get-ChildItem $folder -Recurse -File -Depth 2 | Where-Object { $_.Name -match '^(LICEN[CS]E|COPYING|NOTICE|COPYRIGHT|UNLICENSE|OFL|UFL)' -and $_.Extension -notin '.rs', '.py' }
    foreach ($f in $files) {
        $t = [IO.File]::ReadAllText($f.FullName).Replace("`r`n", "`n").Trim()
        if ($t) { $texts[$t] = @($texts[$t]) + "$($p.name) $($p.version)" | Where-Object { $_ } | Select-Object -Unique }
    }
    "$($p.name) $($p.version) | $($p.license) | $($p.repository)"
}
if (@($list).Count -lt 100) { throw 'Too few packages. Something is wrong.' }
$line = '=' * 78
$parts = @("Kestrel is built with the following software. Its source code is at the given addresses.`n`n" + ($list -join "`n"))
$parts += $texts.GetEnumerator() | Sort-Object { $_.Value[0] } | ForEach-Object { "$line`nFor: $($_.Value -join ', ')`n`n$($_.Key)" }
[IO.File]::WriteAllText($Out, (($parts -join "`n`n") + "`n").Replace("`n", "`r`n"))
Write-Host "License texts: $($texts.Count) for $(@($list).Count) packages"
