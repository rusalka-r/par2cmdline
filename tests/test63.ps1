#!/usr/bin/env pwsh
# Test 59: Scanning a long run of a block that the set has thousands of times

$ErrorActionPreference = "Stop"

# Source common test functions
. (Join-Path $PSScriptRoot "testfuncs.ps1")

$testname = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.MyCommand.Name)

try {
    Initialize-Test -TestName $testname

    Expand-TarGz -Archive (Join-Path $TESTDATA "zero-run-many.tar.gz") -Destination "."

    Write-Banner "Scanning a long run of a block that the set has thousands of times"

    # The set has 32752 zero blocks of 64 bytes, and data.bin has 8 MiB more
    # zeros after them. When all of them are found, each window of zeros matches
    # none of them. It must not cost a visit to each zero block for each byte.
    # CMakeLists.txt gives this test a timeout. The verify finds all blocks only
    # if it gives 1, because the set has no recovery blocks. test62 repairs such
    # a file, so this test only verifies, which keeps it fast under valgrind.
    $verify = Invoke-Par2 -Arguments @("v", "-q", "-t1", "recovery.par2") -ReturnObject
    if ($verify.ExitCode -ne 1) {
        Exit-TestWithError "verify gave $($verify.ExitCode), expected 1`n$($verify.StdOut)$($verify.StdErr)"
    }

    Complete-Test
    exit 0
}
catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    Complete-Test
    exit 1
}
