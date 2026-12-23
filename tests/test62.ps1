#!/usr/bin/env pwsh
# Test 58: Scanning a long run of a block that the set has many times

$ErrorActionPreference = "Stop"

# Source common test functions
. (Join-Path $PSScriptRoot "testfuncs.ps1")

$testname = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.MyCommand.Name)

try {
    Initialize-Test -TestName $testname

    Expand-TarGz -Archive (Join-Path $TESTDATA "zero-run.tar.gz") -Destination "."

    Write-Banner "Scanning a long run of a block that the set has many times"

    # The set has four zero blocks, and data.bin has 2 MiB more zeros after
    # them. Every window of zeros has the checksum of the zero blocks. When all
    # four are found, a window of zeros can match none of them, so it must not
    # cost a full block hash for each byte. CMakeLists.txt gives this test a
    # timeout. The blocks after the zeros are not at their own offsets, so the
    # search must find them byte by byte. All blocks are found, so the file can
    # be repaired without recovery blocks.
    $verify = Invoke-Par2 -Arguments @("v", "-q", "-t1", "recovery.par2") -ReturnObject
    if ($verify.ExitCode -ne 1) {
        Exit-TestWithError "verify gave $($verify.ExitCode), expected 1`n$($verify.StdOut)$($verify.StdErr)"
    }

    $repair = Invoke-Par2 -Arguments @("r", "-q", "recovery.par2") -ReturnObject
    if ($repair.ExitCode -ne 0) {
        Exit-TestWithError "repair gave $($repair.ExitCode), expected 0`n$($repair.StdOut)$($repair.StdErr)"
    }

    $verify = Invoke-Par2 -Arguments @("v", "-q", "recovery.par2") -ReturnObject
    if ($verify.ExitCode -ne 0) {
        Exit-TestWithError "verify after repair gave $($verify.ExitCode), expected 0`n$($verify.StdOut)$($verify.StdErr)"
    }

    Complete-Test
    exit 0
}
catch {
    Write-Host "ERROR: $_" -ForegroundColor Red
    Complete-Test
    exit 1
}
