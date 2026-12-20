$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot -Parent
$build = Join-Path $root 'build'
$fixture = Join-Path $build ('mail-batch-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$assembly = [Reflection.Assembly]::LoadFile((Join-Path $build 'GestioneCertificati.exe'))
$code = $assembly.GetType('CertificatiWeb.RenewalRunner').GetMethod('ExitCode', [Reflection.BindingFlags]'Static, NonPublic')
foreach ($test in @(@($true,$false,$true,0), @($false,$false,$true,1), @($true,$true,$true,10),
                    @($false,$true,$true,11), @($true,$true,$false,0), @($false,$true,$false,1))) {
    if ($code.Invoke($null, @($test[0],$test[1],$test[2])) -ne $test[3]) { throw 'Unexpected renewal exit code' }
}
$mock = Join-Path $fixture 'Mock.exe'
Add-Type -OutputAssembly $mock -OutputType ConsoleApplication -TypeDefinition @'
using System;
using System.IO;
class Mock {
    public static int Main(string[] args) {
        string tool = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]);
        if (tool == "GestioneCertificati")
            return args.Length == 2 && args[0] == "--renew-all" && args[1] == "--report-renewal"
                ? (int.Parse(Environment.GetEnvironmentVariable("MOCK_RENEW"))) : 99;
        if (tool == "sc")
            return int.Parse(Environment.GetEnvironmentVariable("MOCK_SC"));
        File.AppendAllText(Environment.GetEnvironmentVariable("MOCK_TRACE"), string.Join(" ", args) + Environment.NewLine);
        return int.Parse(Environment.GetEnvironmentVariable(args[0] == "stop" ? "MOCK_STOP" : "MOCK_START"));
    }
}
'@
foreach ($name in 'GestioneCertificati','sc','net') {
    Copy-Item -LiteralPath $mock -Destination (Join-Path $fixture "$name.exe")
}
# Route only the copied batch to dummy service tools. No Windows service is touched.
$batch = Join-Path $fixture 'AggiornaCertificati.bat'
$source = Get-Content -Raw -LiteralPath (Join-Path $root 'release/AggiornaCertificati.bat')
[IO.File]::WriteAllText($batch, $source.Replace('%SystemRoot%\System32\', '%~dp0'), [Text.Encoding]::ASCII)
$cases = @(
    @(0,0,0,0,0,''),
    @(1,0,0,0,1,''),
    @(10,0,0,0,0,'stop hMailServer|start hMailServer'),
    @(11,0,0,0,1,'stop hMailServer|start hMailServer'),
    @(10,1060,0,0,0,''),
    @(10,5,0,0,1,''),
    @(10,0,2,0,1,'stop hMailServer'),
    @(10,0,0,2,1,'stop hMailServer|start hMailServer')
)
$index = 0
foreach ($test in $cases) {
    $env:MOCK_RENEW = $test[0]
    $env:MOCK_SC = $test[1]
    $env:MOCK_STOP = $test[2]
    $env:MOCK_START = $test[3]
    $env:MOCK_TRACE = Join-Path $fixture "trace-$index.txt"
    $output = & cmd.exe /d /c ('call "' + $batch + '"')
    $result = $LASTEXITCODE
    $trace = if (Test-Path -LiteralPath $env:MOCK_TRACE) { (Get-Content -LiteralPath $env:MOCK_TRACE) -join '|' } else { '' }
    if ($result -ne $test[4] -or $trace -ne $test[5]) { throw "Batch case $index failed: $result / $trace / $output" }
    $index++
}
Write-Output 'Renewal exit codes: 6 passed. Batch lifecycle with mock services: 8 passed.'
