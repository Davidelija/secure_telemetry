#!/usr/bin/env bash
# Stop both services.
tmux kill-session -t telemetry-api 2>/dev/null && echo "download stopped" || echo "download was not running"
tmux kill-session -t telemetry-ingest 2>/dev/null && echo "ingest stopped" || echo "ingest was not running"
