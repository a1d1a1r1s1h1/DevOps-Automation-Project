$root = 'https://servicereference.us-east-1.amazonaws.com/'
$index = Invoke-RestMethod $root
$rows = $index | ForEach-Object -ThrottleLimit 16 -Parallel {
    $entry = $_
    $ErrorActionPreference = 'Stop'
    $ref = Invoke-RestMethod $entry.url -MaximumRetryCount 3
    foreach ($action in $ref.Actions) {
        [pscustomobject]@{
            name = "$($entry.service):$($action.Name)"
            scoped = [bool]$action.Resources.Count
        }
    }
}
if ($Error.Count -or $rows.Count -lt 10000) { throw 'Catalog download incomplete' }
$data = [ordered]@{ source = $root; actions = @($rows | Sort-Object name | ForEach-Object { ,@($_.name, [int]$_.scoped) }) }
$json = ConvertTo-Json -InputObject $data -Depth 5 -Compress
Set-Content -LiteralPath (Join-Path $PSScriptRoot '../catalog.js') -Value "globalThis.AccessLensCatalog = $json;" -Encoding utf8
Write-Output "Bundled $($rows.Count) IAM actions."
