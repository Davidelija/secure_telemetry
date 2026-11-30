# Secure Telemetry

A vehicle agent records CAN traffic (every frame by default, or only an
allowlist of signals with `--allowlist`), encrypts each trip with AES-256-GCM under a key derived from the VIN and a password,
sends it over ISO-TP on the CAN bus to a gateway, and uploads it over HTTPS.
The server stores only ciphertext. A stakeholder with the VIN and password can
list and download each trip, decrypted or exactly as stored (encrypted), from a
web page; everyone else is denied.

```
vehicle_agent.py  ECU -> node (encrypt)           -> ISO-TP -> gateway --HTTPS--> ingest.py (4107)
                                                                                      |
                                                              encrypted_logs/ (ciphertext only)
                                                                                      |
browser (web/)  --HTTPS, X-Password header-->  api.py (4106)  -- decrypts on request --+
```

| File | Purpose |
| --- | --- |
| `securelog.py` | Shared core: key derivation, log format v2, ISO-TP framing, CAN allowlist |
| `vehicle_agent.py` | The deployable asset: bus replay, encrypt (optional allowlist), ISO-TP, upload |
| `ingest.py` | Upload service: device-token auth, validation, replay rejection |
| `api.py` | Download service and web page: VIN + password, list, download decrypted or encrypted |
| `service_common.py` | Security headers, rate limiting, request log shared by both services |
| `web/` | The VIN + password page; calls `api.py` with `fetch()` |
| `encrypt_log.py`, `decrypt_log.py` | Offline tools for the same format |
| `tools/provision_device.py` | Registers a vehicle and prints its upload token once |
| `deploy/` | Certificate, start and stop scripts for daily-server |
| `tests/` | `unit/`, `integration/`, `regression/` |
| `docs/IMPLEMENTATION_NOTES.md` | What was built, why, the demo script and known weaknesses |

## Run the tests

```
pip install -r requirements.txt
pytest -q                     # all 70
pytest -q tests/unit          # or one level at a time
```

## Try it on one machine (no TLS)

```
uvicorn ingest:app --port 4107          # terminal 1
uvicorn api:app --port 4106             # terminal 2
python tools/provision_device.py 1HGCM82633A004352     # prints a token
set DEVICE_TOKEN=<token>                 # PowerShell: $env:DEVICE_TOKEN="<token>"
python vehicle_agent.py --vin 1HGCM82633A004352 --log logs/log.txt --server http://127.0.0.1:4107
```

Enter a 12-20 character password when asked, then open http://127.0.0.1:4106 and
unlock with the same VIN and password.

## Deploy on daily-server

```
ssh delijah4@daily-server.research.colostate.edu
git clone https://github.com/Davidelija/secure_telemetry.git && cd secure_telemetry
python3 -m venv .venv && .venv/bin/pip install -r requirements.txt
.venv/bin/pytest -q
deploy/make_cert.sh                      # certificate in ~/certs, outside the repo
deploy/start.sh                          # API on 4106, ingest on 4107, both in tmux
.venv/bin/python tools/provision_device.py <VIN>       # note the token
```

Ports and certificate paths can be changed with `API_PORT`, `INGEST_PORT`, `CERT`
and `KEY`. Stop with `deploy/stop.sh`. Update with `git pull`, then stop and start.

From the laptop (copy `~/certs/cert.pem` from the server first):

```
python vehicle_agent.py --vin <VIN> --log logs/log.txt \
    --server https://daily-server.research.colostate.edu:4107 --cacert cert.pem
```

Then open https://daily-server.research.colostate.edu:4106 (accept the
self-signed certificate warning) and unlock with the VIN and password.
