#!/usr/bin/env pwsh
# Test 60: Scanning a file that ends in zeros and is too short

$ErrorActionPreference = "Stop"

# Source common test functions
. (Join-Path $PSScriptRoot "testfuncs.ps1")

$testname = [System.IO.Path]::GetFileNameWithoutExtension($MyInvocation.MyCommand.Name)

try {
    Initialize-Test -TestName $testname

    Expand-TarGz -Archive (Join-Path $TESTDATA "zero-tail.tar.gz") -Destination "."

    Write-Banner "Scanning a file that ends in zeros and is too short"

    # The last block of the set is a zero block of 1 MiB. data.bin has one other
    # byte before it and is too short. Near the end of the file, the scan fills
    # the window with zeros, so each window has the checksum of the zero block,
    # but it is too short to be that block. That must not cost a full block hash
    # for each byte. CMakeLists.txt gives this test a timeout. The one recovery
    # block rebuilds the zero block.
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
