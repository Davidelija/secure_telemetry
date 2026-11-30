# Secure Telemetry

CAN logs are encrypted with AES-256-GCM under a key derived from the VIN and a
password, sent as ISO-TP frames, and stored only in encrypted form. The API and
web page let someone with the right VIN and password list and download them.

## Setup

```
pip install -r requirements.txt
```

## Run the tests

```
pytest -q
```

## Try it locally

1. Encrypt a log (saved to `encrypted_logs/` under a UTC timestamp):
   ```
   python encrypt_log.py 1HGCM82633A004352 correcthorse12 logs/log.txt
   ```
2. Start the server:
   ```
   uvicorn api:app --host 127.0.0.1 --port 4106
   ```
3. Open http://127.0.0.1:4106, enter the VIN and password, then download a log.
   A wrong password shows `401 Invalid VIN or password.`

The API on its own:

```
curl -H "X-Password: correcthorse12" "http://127.0.0.1:4106/files?vin=1HGCM82633A004352"
curl -H "X-Password: correcthorse12" "http://127.0.0.1:4106/files/<name>?vin=1HGCM82633A004352"
```

## On daily-server

```
uvicorn api:app --host 0.0.0.0 --port 4106 --ssl-certfile ~/certs/cert.pem --ssl-keyfile ~/certs/key.pem
```

Keep certificates outside the repo, and run inside `tmux` so the service keeps
running after you log out.

## Files

| File | Purpose |
| --- | --- |
| `encrypt_log.py` | Encrypts a candump log into ISO-TP frames (the node side) |
| `decrypt_log.py` | Decrypts a stored log from the command line |
| `api.py` | FastAPI service: `GET /files`, `GET /files/{name}`, serves `web/` |
| `web/` | The VIN + password page; calls the API with `fetch()` |
| `tests/test_api.py` | Happy path and every denial |
