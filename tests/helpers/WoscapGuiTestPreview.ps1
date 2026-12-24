# Dot-source inside InModuleScope woscap. Delivers a mocked preview run's OnSettled AFTER
# Invoke-WoscapGuiScan returned, as the real runner's timer does. Calling it inside the mock body
# would start the follow-up run from there, and since Pester 6.3 a mocked command called from its
# own mock body is the REAL command: the test would launch a real background update or remediation.

$script:testPreview = $null   # the module runs in strict mode

function script:Save-TestPreview {
    <# For the mock body: keeps the preview's outcome for Complete-TestPreview. #>
    param([scriptblock] $OnSettled, [scriptblock] $OnError, [object[]] $Results, $Outcome)
    $script:testPreview = @{ OnSettled = $OnSettled; OnError = $OnError; Results = $Results; Outcome = $Outcome }
}

function script:Complete-TestPreview {
    <# For the test, after the action: delivers the saved preview, if any. #>
    $p = $script:testPreview
    $script:testPreview = $null
    if (-not $p) { return }
    # Mirrors the runner's tick catch: a throwing OnSettled is routed to OnError.
    try { & $p.OnSettled -Results $p.Results -Outcome $p.Outcome } catch { & $p.OnError -Message $_.Exception.Message }
}
