param([string]$Path = ".")
$files = Get-ChildItem -Path $Path -File
foreach ($f in $files) {
    Write-Output ("{0} {1}" -f $f.Name, $f.Length)
}
