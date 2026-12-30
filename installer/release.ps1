# Builds a release for Windows into dist\<version>: the setup program, the zip file, the checksums and
# the signed file that tells installed copies about the update.
#
#     installer\release.ps1             only builds
#     installer\release.ps1 -Unsigned   the same without the signed file, for tests
#     installer\release.ps1 -Publish    also publishes it, with dist\RELEASE-NOTES-<version>.md
#
# Needs Rust, Inno Setup 6 and the signing key. Publishing needs the GitHub CLI, logged in.
# Keep a copy of the key in a safe place: installed copies only accept updates signed with it.
param(
    [switch]$Publish,
    [switch]$Unsigned,
    [string]$Key = "$env:USERPROFILE\.kestrel-release\signing-key"
)
$ErrorActionPreference = 'Stop'
$repo = 'dabhans/Kestrel'
Set-Location (Split-Path $PSScriptRoot)

function Invoke-Checked([scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "Failed: $Command" }
}
function Get-Sha256($Path) { (Get-FileHash $Path -Algorithm SHA256).Hash.ToLower() }

$version = [regex]::Match((Get-Content Cargo.toml -Raw), '(?m)^version = "(\d+\.\d+\.\d+)"').Groups[1].Value
if (-not $version) { throw 'No version in Cargo.toml' }
$tag = "v$version"
$notes = "dist\RELEASE-NOTES-$version.md"

if ($Publish) {
    if ($Unsigned) { throw 'A release has to be signed.' }
    if (git status --porcelain) { throw 'There are uncommitted changes. Commit them first.' }
    Invoke-Checked { git fetch -q origin }
    if ((git rev-parse HEAD) -ne (git rev-parse origin/master)) { throw 'This is not the newest commit of master on GitHub.' }
    if (-not (Test-Path $notes)) { throw "Write the release notes first: $notes" }
    if (git ls-remote --tags origin $tag) { throw "$tag exists already. Raise the version in Cargo.toml." }
}

$iscc = @("$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is not installed: winget install JRSoftware.InnoSetup' }
if (-not $Unsigned -and -not (Test-Path $Key)) { throw "The signing key is missing: $Key" }

# A folder of its own, so a Kestrel that runs from target\release is not in the way.
# The C runtime goes into the program, because not every computer has it, and the path of
# the user folder is taken out.
$target = "target\dist"
$cargo = if ($env:CARGO_HOME) { $env:CARGO_HOME } else { "$env:USERPROFILE\.cargo" }
$before = $env:CARGO_ENCODED_RUSTFLAGS
$env:CARGO_ENCODED_RUSTFLAGS = @('-Ctarget-feature=+crt-static', "--remap-path-prefix=$env:USERPROFILE=~", "--remap-path-prefix=$cargo=cargo") -join [char]0x1f
try { Invoke-Checked { cargo build --release --locked --bin kestrel --target-dir $target } }
finally { $env:CARGO_ENCODED_RUSTFLAGS = $before }
$exe = "$target\release\kestrel.exe"
$text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes((Resolve-Path $exe)))
if ($text.IndexOf($env:USERPROFILE, [StringComparison]::OrdinalIgnoreCase) -ge 0) { throw 'The program contains the path of the user folder.' }

$name = "kestrel-$version-windows-x64"
$setup = "kestrel-$version-setup.exe"
if (Test-Path "dist\$version") { Remove-Item "dist\$version" -Recurse }
$out = (New-Item -ItemType Directory "dist\$version").FullName
New-Item -ItemType Directory "$out\$name" | Out-Null
Copy-Item $exe, README.md "$out\$name"
& "$PSScriptRoot\notices.ps1" -Out "$out\$name\THIRD-PARTY-NOTICES.txt"
Compress-Archive "$out\$name" "$out\$name.zip"
Invoke-Checked { & $iscc /Qp "/DVersion=$version" "/DFiles=$out\$name" "/DOut=$out" installer\kestrel.iss }
if (-not $Unsigned) { Invoke-Checked { cargo run -q --locked --example sign-update -- sign $Key $version "$out\$setup" "$out\kestrel-update.txt" } }
$sums = foreach ($f in $setup, "$name.zip", "$name\kestrel.exe") { "$(Get-Sha256 "$out\$f") *$($f.Replace('\', '/'))" }
[IO.File]::WriteAllText("$out\SHA256SUMS.txt", ($sums -join "`n") + "`n")
Write-Host "Built Kestrel $version in $out"
if (-not $Publish) { return }

Invoke-Checked { git tag -a $tag -m "Kestrel $version" }
Invoke-Checked { git push origin $tag }
# A draft until all files are there: installed copies ask for the newest release.
Invoke-Checked { gh release create $tag --repo $repo --verify-tag --draft --title "Kestrel $version" --notes-file $notes "$out\$setup" "$out\$name.zip" "$out\SHA256SUMS.txt" "$out\kestrel-update.txt" }
Invoke-Checked { gh release edit $tag --repo $repo --draft=false --latest }
Write-Host "Published: https://github.com/$repo/releases/tag/$tag"
