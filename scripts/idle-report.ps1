#!/usr/bin/env pwsh
# Longer-window idle report. Informational only: both tests always pass.
#
# `scripts/gates.ps1` keeps the short 10s window so the pre-push gate stays
# quick. Run this separately when you want a steadier signal after changing
# background tasks (heartbeat, mDNS, backfill, sweeps).
param([int] $WindowSecs = 60)

$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)
$env:CACHETTE_IDLE_WINDOW_SECS = "$WindowSecs"
cargo test --test idle_footprint -- --nocapture
