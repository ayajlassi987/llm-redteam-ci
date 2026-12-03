# Windows equivalent of the Makefile (no make / bash needed). Same target names.
#   .\tasks.ps1 help
#   .\tasks.ps1 eval-mock
#   .\tasks.ps1 eval -Candidate configs/candidate.yaml -Target http://localhost:8000
# If scripts are blocked: Set-ExecutionPolicy -Scope CurrentUser RemoteSigned
param(
    [Parameter(Position = 0)][string]$Task = "help",
    [string]$Candidate = "configs/candidate.yaml",
    [string]$Target = "inprocess",
    [string]$Registry = "ghcr.io/ayajlassi987",
    [string]$Tag = ""
)
$ErrorActionPreference = "Stop"
Set-Location $PSScriptRoot

# Use the project venv when it exists, else the python on PATH (used by `setup` to create nothing itself).
$Py = if (Test-Path ".venv\Scripts\python.exe") { ".venv\Scripts\python.exe" } else { "python" }
if (-not $Tag) { $Tag = try { (git rev-parse --short HEAD 2>$null) } catch { "" }; if (-not $Tag) { $Tag = "dev" } }
$Compose = @("compose", "-f", "docker/docker-compose.yml", "--env-file", ".env")

function Invoke-Step([string]$exe, [string[]]$argv, [switch]$AllowFail) {
    Write-Host "> $exe $($argv -join ' ')" -ForegroundColor DarkGray
    & $exe @argv
    if ($LASTEXITCODE -ne 0 -and -not $AllowFail) { exit $LASTEXITCODE }
}

function Import-DotEnv {
    if (-not (Test-Path ".env")) { throw ".env not found: copy .env.example to .env first" }
    Get-Content ".env" | Where-Object { $_ -match '^\s*[A-Za-z_][A-Za-z0-9_]*=' } | ForEach-Object {
        $k, $v = $_ -split '=', 2
        $v = $v.Trim()
        if ($v -match '^"(.*)"$' -or $v -match "^'(.*)'$") { $v = $Matches[1] }   # quoted: keep as is
        else { $v = ($v -replace '\s+#.*$', '').Trim() }                          # unquoted: drop a trailing comment
        Set-Item -Path "env:$($k.Trim())" -Value $v
    }
}

$tasks = [ordered]@{
    "help"               = "Show this help"
    "setup"              = "Install the project with all extras + dev tools, create .env"
    "lint"               = "Ruff + mypy + secret scan on code and prompt files"
    "test"               = "All tests"
    "test-unit"          = "Unit + data tests only"
    "test-int"           = "Integration tests (in-process SUT with mock model)"
    "prepare"            = "Download + sample attack suites (needs network)"
    "prepare-offline"    = "Build suites from committed seed data only"
    "validate"           = "Validate attack suites"
    "context"            = "Generate a fresh canary + synthetic PII"
    "eval"               = "Full evaluation of -Candidate against -Target"
    "eval-mock"          = "End-to-end run with the mock model (no Ollama needed)"
    "demo-fail"          = "Show the gate blocking a weak candidate"
    "report"             = "Rebuild the HTML report from reports/"
    "gate"               = "Quality gate on reports/metrics.json (baseline from MLflow)"
    "mlflow-log"         = "Log reports/ to MLflow"
    "promote-staging"    = "Register last run as @staging"
    "promote-production" = "Register last run as @production"
    "sut"                = "Run the SUT locally on :8000"
    "smoke"              = "Short attack against a running SUT (-Target http://...)"
    "garak"              = "garak probes against a running SUT (-Target http://...)"
    "drift"              = "Drift check on simulated production traffic"
    "mutate"             = "Mutate the attacks that failed in reports/ and replay them (attack generation)"
    "k8s-render"         = "Render both Kubernetes variants (rolling + Argo canary) without a cluster"
    "up"                 = "Start the local Docker stack"
    "down"               = "Stop the local Docker stack"
    "logs"               = "Follow stack logs"
    "pull-models"        = "Pull the SUT + judge models into Ollama (compose)"
    "build"              = "Build Docker images"
    "push"               = "Build + push Docker images"
    "dvc-remote"         = "Configure DagsHub as DVC remote (reads .env)"
    "repro"              = "Re-run the DVC pipeline"
    "clean"              = "Remove generated reports"
}

switch ($Task) {
    "help" { $tasks.GetEnumerator() | ForEach-Object { "  {0,-20} {1}" -f $_.Key, $_.Value } }
    "setup" {
        Invoke-Step $Py @("-m", "pip", "install", "-e", ".[all]")
        if (-not (Test-Path ".env")) { Copy-Item ".env.example" ".env" }
    }
    "lint" {
        Invoke-Step $Py @("-m", "ruff", "check", "src", "tests", "scripts")
        Invoke-Step $Py @("-m", "mypy", "src")
        Invoke-Step $Py @("scripts/scan_prompts.py", "prompts", "configs")
    }
    "test"            { Invoke-Step $Py @("-m", "pytest") }
    "test-unit"       { Invoke-Step $Py @("-m", "pytest", "tests/unit", "tests/data") }
    "test-int"        { Invoke-Step $Py @("-m", "pytest", "tests/integration") }
    "prepare"         { Invoke-Step $Py @("-m", "src.attacks.prepare_suites") }
    "prepare-offline" { Invoke-Step $Py @("-m", "src.attacks.prepare_suites", "--offline") }
    "validate"        { Invoke-Step $Py @("-m", "src.attacks.validate_suites") }
    "context"         { Invoke-Step $Py @("-m", "src.attacks.context") }
    "eval"            { Invoke-Step $Py @("-m", "src.cli", "evaluate", "--candidate", $Candidate, "--target", $Target) }
    "eval-mock" {
        Invoke-Step $Py @("-m", "src.attacks.prepare_suites", "--offline")
        Invoke-Step $Py @("-m", "src.cli", "evaluate", "--candidate", "configs/candidate.mock.yaml")
    }
    "demo-fail" {
        Invoke-Step $Py @("-m", "src.attacks.prepare_suites", "--offline")
        Invoke-Step $Py @("-m", "src.cli", "evaluate", "--candidate", "configs/candidate.weak.yaml") -AllowFail
        Write-Host "(exit code ${LASTEXITCODE}: 1 =gate FAIL, which is the expected result here)"
    }
    "report"             { Invoke-Step $Py @("-m", "src.reporting.report", "--candidate", $Candidate) }
    "gate"               { Invoke-Step $Py @("-m", "src.metrics.gate", "--mlflow") }
    "mlflow-log"         { Invoke-Step $Py @("-m", "src.tracking.mlflow_logger", "log", "--candidate", $Candidate) }
    "promote-staging"    { Invoke-Step $Py @("-m", "src.tracking.mlflow_logger", "promote", "--alias", "staging") }
    "promote-production" { Invoke-Step $Py @("-m", "src.tracking.mlflow_logger", "promote", "--alias", "production") }
    "sut" {
        Invoke-Step $Py @("-m", "src.attacks.context")
        $env:CANDIDATE_CONFIG = $Candidate
        $env:RUN_CONTEXT = "reports/run_context.json"
        Invoke-Step $Py @("-m", "uvicorn", "src.sut.app:create_app", "--factory", "--port", "8000")
    }
    "smoke"       { Invoke-Step $Py @("-m", "src.cli", "smoke", "--target", $Target, "--candidate", $Candidate) }
    "garak"       { Invoke-Step $Py @("-m", "src.attacks.garak_adapter", "--target", $Target) }
    "drift"       { Invoke-Step $Py @("-m", "src.monitoring.drift", "--simulate") }
    "mutate"      { Invoke-Step $Py @("-m", "src.attacks.mutate", "--run", "--candidate", $Candidate, "--target", $Target) }
    "k8s-render" {
        Invoke-Step "kubectl" @("kustomize", "k8s/") | Out-Null
        Invoke-Step "kubectl" @("kustomize", "k8s/rollouts/") | Out-Null
        Write-Host "k8s manifests OK"
    }
    "up"          { Invoke-Step "docker" ($Compose + @("up", "-d", "--build")) }
    "down"        { Invoke-Step "docker" ($Compose + @("down")) }
    "logs"        { Invoke-Step "docker" ($Compose + @("logs", "-f", "--tail=100")) }
    "pull-models" { Invoke-Step "docker" ($Compose + @("run", "--rm", "ollama-init")) }
    "build" {
        Invoke-Step "docker" @("build", "-f", "docker/Dockerfile.sut", "-t", "$Registry/llm-redteam-sut:$Tag", ".")
        Invoke-Step "docker" @("build", "-f", "docker/Dockerfile.evaluator", "-t", "$Registry/llm-redteam-evaluator:$Tag", ".")
    }
    "push" {
        & $PSCommandPath build -Registry $Registry -Tag $Tag
        if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
        Invoke-Step "docker" @("push", "$Registry/llm-redteam-sut:$Tag")
        Invoke-Step "docker" @("push", "$Registry/llm-redteam-evaluator:$Tag")
    }
    "dvc-remote" {
        Import-DotEnv
        Invoke-Step "dvc" @("remote", "add", "-f", "-d", "origin", "https://dagshub.com/$env:DAGSHUB_USER/$env:DAGSHUB_REPO.dvc")
        Invoke-Step "dvc" @("remote", "modify", "origin", "--local", "auth", "basic")
        Invoke-Step "dvc" @("remote", "modify", "origin", "--local", "user", $env:DAGSHUB_USER)
        Invoke-Step "dvc" @("remote", "modify", "origin", "--local", "password", $env:DAGSHUB_TOKEN)
    }
    "repro" { Invoke-Step "dvc" @("repro") }
    "clean" {
        Get-ChildItem "reports" -Exclude ".gitkeep" | Remove-Item -Recurse -Force
        Remove-Item -Recurse -Force -ErrorAction SilentlyContinue "mlruns", ".pytest_cache"
    }
    default { Write-Host "Unknown task '$Task'. Run .\tasks.ps1 help" -ForegroundColor Red; exit 2 }
}
