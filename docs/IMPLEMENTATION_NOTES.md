# Implementation notes

What was built, why, and how to show it. Written for the presentation and the
write-up.

## 1. What changed on the `fastapi-app` branch

| Change | Why | Rubric item |
| --- | --- | --- |
| `securelog.py`: one shared module for the key, log format, ISO-TP framing and allowlist | Jon's encrypt, decrypt and API each had their own copy of the parsing; now the format is defined once | Code review: clean separation |
| Log format v2: header and end messages; every message's AAD = VIN + session ID + index | v1 had no AAD, so a duplicated, reordered, deleted or truncated message still decrypted. Now all of those fail the GCM tag | Denial scenarios |
| Timestamps kept inside the encrypted frame | v1 dropped them; telemetry without time loses most of its value | Technical content |
| Every CAN frame is sent by default; `--allowlist` keeps only EEC1, EEC2, CCVS and VD | Sending everything lets the demo compare the decrypted download with the original log line for line. The allowlist shows data minimization: with it, request traffic such as PGN EA00 (`18EAFF31`) never leaves the vehicle | "Not all CAN messages need to be harvested" |
| Encrypted download (`GET /files/{name}/encrypted`, "Encrypted" button) | Shows exactly what the server stores and what crossed the bus, next to the decrypted version. It needs the same VIN + password, because ciphertext handed to anyone is material for offline password guessing | Live demo; technical content |
| `vehicle_agent.py`: ECU replay, node, real ISO-TP (can-isotp) and gateway on a python-can virtual bus, then HTTPS upload | Before, nothing travelled from the vehicle to the server | Deployable asset; real network traffic |
| `ingest.py` on its own port with per-device upload tokens (SHA-256 stored only) | Uploads need their own credential, separate from the read password; the server can accept data without being able to read it | Separation of services; secret handling |
| Upload replay rejected (SHA-256 of each upload remembered) | A captured upload cannot be resent | Denial scenarios |
| `service_common.py`: security headers, rate limiting, request log with request IDs on both services | Same protections everywhere; the request log is the source for sequence diagrams and never contains a password or token | Code review; sequence diagrams |
| Tests split into `unit/` (35), `integration/` (27), `regression/` (8) | The assignment asks for all three levels | pytest requirement |
| `deploy/` scripts and `.gitignore` for `encrypted_logs/`, `instance/`, `run/`, certificates | Repeatable deployment; no secrets or server data in git | Deployment; code review |
| Removed v1 logs from git (they stay on disk) | They cannot be opened by format v2 and server data does not belong in the repo | Code review |

## 2. Architecture in one breath

The vehicle agent filters and encrypts on the vehicle side, so the CAN data is
ciphertext from the moment it leaves the node. The ingest service authenticates
the device and checks the upload is a well-formed ISO-TP log, but holds no
decryption key. The download service derives the key from the VIN and password
on each request and only returns logs whose every GCM tag verifies.

## 3. Live demo script

Start with the happy path, then run the denials. Each line names the response
to expect.

| # | Step | Expected |
| --- | --- | --- |
| H1 | Agent uploads a trip: `python vehicle_agent.py --vin ... --server https://...:4107 --cacert cert.pem --save bus.txt` | `Sending all 32`, 141+ ISO-TP frames, `Upload: 201` |
| H2 | Web page: unlock with VIN + password | Trip listed, `200 OK` shown under the form |
| H3 | Click **Decrypted** and **Encrypted** | Decrypted = `logs/log.txt` line for line; encrypted = only `700#`/`708#` ISO-TP frames, no CAN ID or data in the clear, identical to `bus.txt` |
| H4 | (Optional) rerun H1 with `--allowlist` | Kept 14 of 32; that trip's decrypted download has no `18EAFF31` |
| D1 | Agent with a made-up token | `401 Unknown device.` |
| D2 | Re-send the same upload (`--save bus.txt`, then curl it again) | `409 This log was already uploaded.` |
| D3 | Wrong password on the page | `401 Invalid VIN or password.` |
| D4 | A real VIN that has no logs, or another vehicle's password | Same 401, word for word: no hint which part was wrong |
| D5 | Flip one character in a stored log on the server, then list | The altered log disappears from the list |
| D6 | Five wrong passwords in a row | `429 Too many attempts.` |
| D7 | Password in the URL: `/files?vin=...&password=...` | `401`: credentials are only read from the header |
| D8 | Upload a malformed file | `400 Not a valid ISO-TP log.` with no stack trace |

Run `pytest -q` live at the end: 70 tests, all levels.

## 4. Capturing traffic for the sequence diagrams

* **On the bus (ECU to node to gateway):** `--save bus.txt` writes every ISO-TP
  frame the gateway saw, flow control included.
* **Agent to ingest, browser to API:** each service writes one line per request
  to `run/ingest.log` / `run/api.log` with a request ID that is also returned in
  the `X-Request-ID` response header, so a browser request (F12, Network tab)
  can be matched to the server line.
* **Packets:** run Wireshark on the laptop with a capture filter
  `host daily-server.research.colostate.edu`. To decrypt TLS, set the
  `SSLKEYLOGFILE` environment variable before starting the browser and point
  Wireshark at that file (Preferences, Protocols, TLS). Recent versions of
  Python's `requests` honor the same variable for the agent's upload; if the
  file stays empty for the agent, use the request log for that leg.

## 5. Assumptions

* The CAN bus is simulated with python-can's virtual interface; frames come
  from a recorded J1939 log (`logs/log.txt`).
* The vehicle agent is not compromised and keeps its device token and the VIN
  password in environment variables.
* daily-server is trusted; services run as user processes with a self-signed
  certificate.
* Devices are provisioned by an admin with `tools/provision_device.py`.
* Read-only system: nothing is ever sent back to the vehicle.

## 6. Known weaknesses (say these before someone else does)

* **The key comes from the password.** The vehicle must know the VIN password,
  everyone with access shares one password, and changing it means old trips
  stay under the old one. Fix: key wrapping (a random data key per vehicle,
  wrapped per user).
* **Offline guessing.** A stolen log can be attacked offline; PBKDF2 at 600,000
  iterations slows this but a weak password still falls.
* **The download server sees plaintext while serving a request.** Data at rest
  is protected; a server compromised during a download is not.
* **Ingest cannot tell a garbage-but-well-formed upload from a real one,** since
  it cannot decrypt. A stolen device token could fill the disk (bounded by the
  512 KB upload limit and the rate limit).
* **Rate limits and upload history live in memory or a flat file;** they reset
  or grow without bound. Fine for a prototype.
* **The in-vehicle bus is unauthenticated.** Anything on the bus can inject
  frames before the node; the real-world fix is AUTOSAR SecOC.
* **Every frame is sent by default.** Good for the demo, but a deployment would
  turn the allowlist on. The allowlist matches exact 29-bit IDs; a J1939 filter
  should match on PGN and ignore priority and source address.

## 7. How the requirements changed once the prototype worked

* Upload and download needed separate credentials, which was not in the first
  design.
* Replay had to be handled twice: inside a log (AAD with position) and across
  uploads (hash of the upload).
* Windows line endings and MIME types became requirements (regression tests
  R1 and R4).
* Next round: key wrapping per user, mutual TLS for devices, PGN-based
  filtering, persistent rate limiting, and SecOC-style authentication on the bus.
