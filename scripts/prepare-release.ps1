$ErrorActionPreference = 'Stop'
$tag = $env:GITHUB_REF_NAME
if ($tag -cnotmatch '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$') {
    throw 'Expected a stable tag in the form vMAJOR.MINOR.PATCH.'
}
git merge-base --is-ancestor HEAD origin/main
if ($LASTEXITCODE -ne 0) { throw 'Tag must point to a commit on main.' }
$metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
if ($LASTEXITCODE -ne 0) { throw 'Cannot read Cargo metadata.' }
$package = @($metadata.packages | Where-Object name -eq 'signet')
if ($package.Count -ne 1 -or $package[0].version -cne $tag.Substring(1)) {
    throw 'Tag and Cargo package version do not match.'
}
$changelog = Get-Content CHANGELOG.md -Raw
$pattern = '(?ms)^## \[' + [regex]::Escape($tag.Substring(1)) + '\][ \t]*\r?\n(.*?)(?=^## \[|\z)'
$entry = [regex]::Match($changelog, $pattern)
if (-not $entry.Success -or [string]::IsNullOrWhiteSpace($entry.Groups[1].Value)) {
    throw 'A nonempty changelog entry for this exact version is required.'
}
$entry.Groups[1].Value.Trim() | Set-Content -Encoding utf8 release-notes.txt
