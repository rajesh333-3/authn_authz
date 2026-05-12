# Experiment 01 — HTTP Basic Authentication

## What You Will Learn

| Topic | Where it appears | 
|---|---|
| How Basic Auth works at the wire level | This README + `/v3` endpoint |
| Why `==` is a timing oracle | `server.py` Part 1 + Attack 2 |
| What `secrets.compare_digest` does | `server.py` Part 2 |
| Why base64 is not encryption | `/v3` endpoint + Attack 1 |
| The replay vulnerability | Attack 3 |
| The only valid use case for Basic Auth | `server.py` Part 4 |
| What the server can see (credential logging risk) | `_log_attempt` function in `server.py` |

---

## Setup

Dependencies are managed from the repo root. If you haven't done this yet:

```bash
# From repo root (authn_authz/)
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
```

Start the server (from repo root or from inside this directory):

```bash
# From repo root
uvicorn exp01_basic_auth.server:app --reload --port 8001

# OR from inside exp01_basic_auth/
uvicorn server:app --reload --port 8001
```

In a second terminal, run the attack demonstrations:

```bash
# From repo root
python exp01_basic_auth/attack_demo.py

# OR from inside exp01_basic_auth/
python attack_demo.py
```

---

## The Four Endpoints

### What credentials to use

| Username | Password |
|---|---|
| `admin` | `supersecret` |
| `viewer` | `viewonly123` |

---

### GET /v1/insecure/data — The Broken Version

Demonstrates three compounding anti-patterns in one endpoint.

**Anti-pattern 1 — Plaintext password storage**

The server stores `"supersecret"` as a plain string in a Python dict. If that
dict is ever serialised (debug page, log line, memory dump, crash report), every
account is instantly compromised with zero work.

**Anti-pattern 2 — `==` comparison (timing oracle)**

Python's `==` and C's `strcmp` terminate at the first mismatching character.
A wrong password whose first character differs is rejected in ~1 iteration; one
that shares a long prefix is rejected after n-1 iterations. Response time leaks
the length of the common prefix, allowing character-by-character password
recovery.

**Anti-pattern 3 — Short-circuit username check**

Checking `if username not in DB: return 401` before checking the password means
unknown usernames return faster than known ones. An attacker can enumerate valid
usernames via timing before attempting passwords.

**Curl examples**

```bash
# Success — correct credentials
curl -u admin:supersecret http://localhost:8001/v1/insecure/data

# Same request with explicit header (what curl builds under the hood)
curl -H "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=" http://localhost:8001/v1/insecure/data

# Failure — wrong password
curl -u admin:wrongpassword http://localhost:8001/v1/insecure/data

# Missing header — triggers 401 + WWW-Authenticate
curl http://localhost:8001/v1/insecure/data
```

Watch the server terminal — it prints every attempt including the decoded password.

---

### GET /v2/secure/data — The Correct Implementation

Fixes all three anti-patterns from v1.

**Fix 1 — No plaintext storage**

Credentials are held as pre-encoded bytes. In a real application you would call
`bcrypt.checkpw()` or `argon2.verify()`. The raw password string is never kept
after startup.

**Fix 2 — `secrets.compare_digest` for constant-time comparison**

`secrets.compare_digest(a, b)` iterates the full length of both arguments
regardless of where they differ. The execution time depends only on the input
length, not on the content. There is no early exit; no timing information is
leaked.

**Fix 3 — Both comparisons always run**

```python
# WRONG — still leaks username via timing
if not secrets.compare_digest(incoming_username, stored_username):
    return 401  # password check never runs for unknown users

# CORRECT — both computations complete before any branch
username_known = username in SECURE_USER_DB
password_ok    = secrets.compare_digest(incoming_password, stored_password)
if not (username_known and password_ok):
    return 401
```

**Curl examples**

```bash
# Success
curl -u admin:supersecret http://localhost:8001/v2/secure/data

# Success with raw header
curl -H "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=" http://localhost:8001/v2/secure/data

# Failure — wrong credentials
curl -u admin:wrongpassword http://localhost:8001/v2/secure/data

# Observe the 401 headers (note WWW-Authenticate)
curl -v -u admin:wrong http://localhost:8001/v2/secure/data 2>&1 | grep -E "< (HTTP|WWW)"
```

---

### GET /v3/show-exposure — The Dangerous Exposure Demo

This endpoint proves, interactively, that base64 is not encryption. It accepts
any credentials, decodes them, and returns everything it saw.

**This is what every proxy, load balancer, CDN edge node, and misconfigured
access log can do with your Basic Auth header.**

```bash
# Send your credentials and watch them come back in plaintext
curl -u admin:supersecret http://localhost:8001/v3/show-exposure

# You can also craft any credentials and see them decoded
curl -H "Authorization: Basic $(echo -n 'alice:mysecretpass' | base64)" \
     http://localhost:8001/v3/show-exposure

# Manual base64 round-trip — same thing a wireshark observer does
echo -n "admin:supersecret" | base64          # encode → YWRtaW46c3VwZXJzZWNyZXQ=
echo "YWRtaW46c3VwZXJzZWNyZXQ=" | base64 -d  # decode → admin:supersecret
```

**Example response:**
```json
{
  "what_the_server_received": {
    "raw_authorization_header": "Basic YWRtaW46c3VwZXJzZWNyZXQ=",
    "base64_token_only": "YWRtaW46c3VwZXJzZWNyZXQ="
  },
  "what_a_network_observer_sees": {
    "decoded_value_colon_separated": "admin:supersecret",
    "username_in_plaintext": "admin",
    "password_in_plaintext": "supersecret"
  }
}
```

---

### GET /v4/internal-tool/metrics — The Only Valid Use Case

Models a CI/CD metrics endpoint — the one scenario where Basic Auth is
acceptable. Adds an HTTPS enforcement guard that rejects plaintext connections.

```bash
# Rejected — no TLS (simulated)
curl -u admin:supersecret http://localhost:8001/v4/internal-tool/metrics
# → HTTP 421 Misdirected Request

# Accepted — simulate TLS termination via X-Forwarded-Proto header
curl -u admin:supersecret \
     -H "X-Forwarded-Proto: https" \
     http://localhost:8001/v4/internal-tool/metrics

# Same with raw header
curl -H "Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=" \
     -H "X-Forwarded-Proto: https" \
     http://localhost:8001/v4/internal-tool/metrics

# Failure — bad credentials (still over simulated TLS)
curl -u admin:wrongpassword \
     -H "X-Forwarded-Proto: https" \
     http://localhost:8001/v4/internal-tool/metrics
```

---

## The Five Fatal Vulnerabilities

### 1. Base64 is not encryption

**Exploitation:**
```bash
# Capture header from any log, packet trace, or curl -v output
# Then decode immediately
echo "YWRtaW46c3VwZXJzZWNyZXQ=" | base64 --decode
# Output: admin:supersecret
```

**Fix:** Enforce HTTPS end-to-end. Prefer token-based authentication (OAuth2
Bearer, API keys) so the password is never transmitted in requests at all.

---

### 2. Timing oracle via `==` operator

**Exploitation (conceptual):**
```python
# Measure response time for passwords with different first characters
import time, httpx

for candidate_first_char in "abcdefghijklmnopqrstuvwxyz":
    times = []
    for _ in range(500):
        start = time.perf_counter()
        httpx.get("http://localhost:8001/v1/insecure/data",
                  auth=("admin", candidate_first_char + "XXXX"))
        times.append(time.perf_counter() - start)
    print(f"  '{candidate_first_char}': mean={sum(times)/len(times)*1000:.4f}ms")
# The first character with the highest mean time is likely correct
```

**Fix:**
```python
# Always use secrets.compare_digest — never ==
password_ok = secrets.compare_digest(incoming_password.encode(), stored_password)
```

---

### 3. No replay protection

**Exploitation:**
```bash
# Capture the header once (from a log, a network dump, a Slack message)
CAPTURED="Basic YWRtaW46c3VwZXJzZWNyZXQ="

# Replay it a week later — still works
curl -H "Authorization: $CAPTURED" http://localhost:8001/v1/insecure/data
curl -H "Authorization: $CAPTURED" http://localhost:8001/v1/insecure/data
curl -H "Authorization: $CAPTURED" http://localhost:8001/v1/insecure/data
# All succeed identically
```

**Fix:** Use OAuth2 tokens with short `exp` claims (15 min), or session cookies
with CSRF protection. Tokens can be revoked without rotating the master
credential.

---

### 4. Credentials in access logs

**Exploitation:** Most reverse proxies log the full request URI and headers
by default. If a developer accidentally includes credentials in a URL:

```bash
# Credentials in the URL — nginx logs them in access.log
curl "http://admin:supersecret@localhost:8001/v1/insecure/data"
# access.log: GET http://admin:supersecret@localhost:8001/v1/insecure/data HTTP/1.1
```

Basic Auth headers in logs are equally dangerous — any log aggregation system
(Splunk, CloudWatch, ELK) becomes a credential store.

**Fix:** Never log the Authorization header. Scrub credentials from URLs before
logging. Use token-based auth; a leaked expired token is useless.

---

### 5. No per-request freshness / mutual authentication

**Exploitation:** Basic Auth provides no proof that the server is who it claims
to be (unless paired with certificate pinning). A man-in-the-middle that
presents a valid-looking TLS certificate (e.g. via a rogue CA trusted by the
client) can harvest credentials silently.

```bash
# A MITM proxy (mitmproxy) terminates TLS and sees credentials in plaintext
# mitmproxy running on :8080
curl --proxy http://localhost:8080 -u admin:supersecret https://target.internal/api
# mitmproxy shows: Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=
```

**Fix:** Certificate pinning, mTLS (mutual TLS), or OIDC/OAuth2 flows where
the client never sends a static password at all.

---

## Running the Attack Demonstrations

```bash
# Make sure the server is running first
uvicorn server:app --reload --port 8001

# In a separate terminal
python attack_demo.py
```

**What to look for in the output:**

| Attack | What you see | What it proves |
|---|---|---|
| Base64 Decode | Password printed back in plaintext | base64 reversal takes one line of code |
| Timing | Mean response time table with stdev | v1 shows timing variance correlated with prefix; v2 is flat |
| Replay | 5 requests, all HTTP 200 | Same captured header works indefinitely |

**Reading the timing table (Attack 2):**

- Look at the `Mean (ms)` column for v1 rows. The password `sWRONG` (shares `s` prefix with `supersecret`) should have a slightly higher mean than `XWRONG` (no prefix match).
- The v2 rows should show much smaller or reversed delta, demonstrating that `secrets.compare_digest` removes the correlation.
- Network jitter on localhost is low, making the signal cleaner. Against a remote server you need more samples (10k–100k per candidate character) and statistical noise filtering.

---

## The Valid Use Case Decision Tree

```
Need to protect an endpoint?
│
├─► Is the client a human using a browser?
│   └─► YES → Use OAuth2 / OIDC / session cookie. Basic Auth is NOT suitable.
│
├─► Is the connection always HTTPS (enforced at the network edge)?
│   └─► NO → Do not use Basic Auth. Full stop.
│
├─► Is the client a machine (CI pipeline, monitoring agent, script)?
│   └─► NO → Prefer OAuth2 client_credentials or API key.
│
├─► Are credentials stored in a secrets manager (Vault, K8s Secrets)?
│   └─► NO → Fix this first before choosing an auth scheme.
│
├─► Is the endpoint internal-only (VPN/perimeter enforced)?
│   └─► NO → Use OAuth2 + short-lived tokens.
│
└─► All YES? → Basic Auth is acceptable. Use secrets.compare_digest,
               return 401 + WWW-Authenticate, rotate credentials regularly,
               and prefer migrating to mTLS or API keys as soon as practical.
```

---

## Project File Map

```
authn_authz/                   — repo root
├── .venv/                     — shared virtual environment (not committed)
├── requirements.txt           — all experiment dependencies
└── exp01_basic_auth/
    ├── requirements.txt       — exp-specific deps (reference copy)
    ├── server.py              — four-endpoint teaching server (heavily annotated)
    ├── attack_demo.py         — three attack scripts with rich terminal output
    └── README.md              — this file
```

### server.py sections

| Lines | Content |
|---|---|
| 1–70 | Module docstring: what Basic Auth is, why base64 is not encryption |
| 71–120 | Credential stores: `INSECURE_USER_DB` (plaintext) vs `SECURE_USER_DB` (bytes) |
| 121–175 | `parse_basic_auth()` — annotated RFC 7617 decoding |
| 176–195 | `unauthorized_response()` — correct 401 + WWW-Authenticate |
| 196–295 | `/v1/insecure/data` — three anti-patterns, inline explanations |
| 296–385 | `/v2/secure/data` — constant-time, non-short-circuit, correct |
| 386–455 | `/v3/show-exposure` — base64 decode mirror |
| 456–560 | `/v4/internal-tool/metrics` — HTTPS gate, valid use case |
| 561–600 | `_log_attempt()` — audit logger with teaching notes |

---

## Key Takeaways

1. **HTTP Basic Auth transmits your password on every request.** TLS is the
   only thing protecting it. Remove TLS (or trust the wrong CA) and the
   password is broadcast in plaintext.

2. **`==` is not safe for credential comparison.** Use `secrets.compare_digest`.
   Always run both comparisons (username and password) before branching.

3. **Captured headers never expire.** Basic Auth has no replay protection.
   A stolen header is a permanent credential until the password is changed.

4. **Logs are credential stores.** Any system that logs Authorization headers
   (access logs, debug output, CI logs) stores passwords in plaintext.

5. **The only valid use case is narrow:** machine clients, HTTPS-only, internal
   network, credentials from a secrets manager. If any of those conditions
   is not met, choose a different auth scheme.
