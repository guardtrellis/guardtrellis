# Parse a PowerShell script without running it (scripts/release/dry_run.py, the `syntax`
# check of install.ps1). The path comes in GT_PS1_PATH, never as command text, so nothing
# of it is ever evaluated. Exit 0: it parses; 1: parse errors (each on stderr); 2: no path
# or the parser could not read it.
$ErrorActionPreference = 'Stop'
$path = $env:GT_PS1_PATH
if ([string]::IsNullOrEmpty($path)) {
    [Console]::Error.WriteLine('GT_PS1_PATH is not set')
    exit 2
}
$tokens = $null
$errors = $null
try {
    [void][System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
} catch {
    [Console]::Error.WriteLine("cannot parse: $($_.Exception.Message)")
    exit 2
}
if ($null -ne $errors -and $errors.Count -gt 0) {
    foreach ($problem in $errors) {
        [Console]::Error.WriteLine("line $($problem.Extent.StartLineNumber): $($problem.Message)")
    }
    exit 1
}
[Console]::Out.WriteLine('parsed')
exit 0
