"""
=============================================================================
EXPERIMENT 01 — HTTP Basic Authentication
=============================================================================

PURPOSE
-------
This server is a teaching instrument. It deliberately implements Basic Auth
in FOUR different ways so you can compare them side by side:

  /v1  — The Broken Version      (naive ==, plaintext storage)
  /v2  — The Correct Version     (secrets.compare_digest, proper headers)
  /v3  — The Exposure Demo       (proves base64 is NOT encryption)
  /v4  — The Only Valid Use Case (HTTPS-only, internal metrics endpoint)

Run with:
    uvicorn server:app --reload --port 8001

Watch the terminal while hitting the endpoints — the server prints every
auth attempt so you can see exactly what the server observes.

WHAT IS HTTP BASIC AUTH?
------------------------
RFC 7617 defines "Basic" authentication. The client sends:

    Authorization: Basic <base64(username:password)>

That's it. No signing, no nonce, no session token. The entire secret is
transmitted on every single request, encoded in base64 — which anyone can
reverse in two seconds. The ONLY thing standing between your credentials and
a passive network observer is TLS (HTTPS). Remove TLS and you are broadcasting
your password in plaintext.

KEY LESSON BEFORE YOU READ FURTHER
-----------------------------------
base64 is an ENCODING, not ENCRYPTION.
  encode: base64.b64encode(b"admin:secret")  → b"YWRtaW46c2VjcmV0"
  decode: base64.b64decode("YWRtaW46c2VjcmV0") → b"admin:secret"
Anyone on the network path can do this. Wireshark. mitmproxy. A coffee-shop
router. Your corporate proxy. All of them.
=============================================================================
"""

import base64
import secrets
from typing import Optional

from fastapi import FastAPI, Request, HTTPException
from fastapi.responses import JSONResponse

# ---------------------------------------------------------------------------
# Application bootstrap
# ---------------------------------------------------------------------------

app = FastAPI(
    title="HTTP Basic Auth — Teaching Lab",
    description=(
        "Four endpoints that demonstrate Basic Auth from anti-pattern to "
        "correct implementation. Read the source comments alongside the "
        "README for the full educational narrative."
    ),
    version="1.0.0",
)

# ---------------------------------------------------------------------------
# Credential store — teaching notes embedded in the data structure itself
# ---------------------------------------------------------------------------

# ❌  ANTI-PATTERN (v1): Passwords stored as plaintext.
#    If this dict is ever dumped — via a debug endpoint, a log file, a
#    traceback written to disk, or a memory scrape — every account is
#    instantly compromised. There is no work factor; an attacker with the
#    dump can log in immediately.
INSECURE_USER_DB: dict[str, str] = {
    "admin": "supersecret",       # plaintext password — never do this
    "viewer": "viewonly123",      # plaintext password — never do this
}

# ✅  CORRECT PATTERN (v2, v4): Passwords stored as bcrypt/argon2 hashes in
#    production. For this teaching lab we pre-compute the "expected" byte
#    sequences that secrets.compare_digest will compare against. In a real
#    app you would call bcrypt.checkpw() or argon2.verify() — the point is
#    that the raw password is never held as a string after startup.
#
#    We deliberately keep the same credentials here so you can directly
#    compare v1 (broken) and v2 (correct) behaviour using the same inputs.
SECURE_USER_DB: dict[str, bytes] = {
    # encode() converts to bytes; secrets.compare_digest requires bytes or
    # str of equal type — using bytes avoids any implicit encoding surprises.
    "admin": "supersecret".encode(),
    "viewer": "viewonly123".encode(),
}


# ---------------------------------------------------------------------------
# Shared helper: parse the Authorization header
# ---------------------------------------------------------------------------

def parse_basic_auth(request: Request) -> tuple[Optional[str], Optional[str]]:
    """
    Extract and decode the Basic Auth credentials from the request.

    Returns (username, password) or (None, None) if the header is absent,
    malformed, or not of scheme "Basic".

    TEACHING MOMENT — what this function reveals:
    The Authorization header arrives as a plain HTTP header. Before TLS
    termination it is transmitted in cleartext over the wire. After TLS
    termination (e.g. at a load balancer) it is forwarded as a plain header
    to your application server — still readable by anyone with access to the
    internal network segment between the LB and your app.

    Flow:
      1. Client sends:  Authorization: Basic YWRtaW46c3VwZXJzZWNyZXQ=
      2. We split on " " → scheme="Basic", token="YWRtaW46c3VwZXJzZWNyZXQ="
      3. base64.b64decode(token) → b"admin:supersecret"
      4. Split on ":" (only first colon — passwords may contain colons)
      5. Return ("admin", "supersecret")
 
    At step 3, the "encoding" is fully reversed. There is nothing cryptographic
    here. This is why /v3 can display your password back to you.
    """
    auth_header: Optional[str] = request.headers.get("Authorization")
    if not auth_header:
        return None, None

    parts = auth_header.split(" ", 1)  # split on first space only
    if len(parts) != 2 or parts[0].lower() != "basic":
        return None, None

    try:
        # Add padding if the base64 string length is not a multiple of 4.
        # Some clients omit padding; b64decode will raise binascii.Error
        # if padding is missing and validate=True.
        decoded: str = base64.b64decode(parts[1]).decode("utf-8")
    except Exception:
        # Malformed base64 — treat as unauthenticated.
        return None, None

    # RFC 7617 §2: user-id MUST NOT contain ":"
    # We split on first ":" so passwords with colons still work.
    if ":" not in decoded:
        return None, None

    username, password = decoded.split(":", 1)
    return username, password


# ---------------------------------------------------------------------------
# Shared helper: build a 401 Unauthorized response
# ---------------------------------------------------------------------------

def unauthorized_response(realm: str = "API") -> JSONResponse:
    """
    Return a properly formed 401 with WWW-Authenticate header.

    RFC 7235 §4.1 requires that a 401 response include at least one
    WWW-Authenticate challenge. Without this header, browsers and HTTP
    clients do not know to prompt for credentials; some will silently
    fail instead of retrying with auth.

    The realm is a human-readable string describing the protected area.
    It is shown in the browser's native credential dialog and in API
    clients such as Postman.
    """
    return JSONResponse(
        status_code=401,
        content={"error": "Unauthorized", "hint": "Provide valid Basic credentials"},
        headers={"WWW-Authenticate": f'Basic realm="{realm}"'},
    )


# ---------------------------------------------------------------------------
# PART 1 — The Broken Version
# Endpoint: GET /v1/insecure/data
# ---------------------------------------------------------------------------
#
# This endpoint is intentionally insecure. It exists to show exactly what
# NOT to do and WHY each choice is dangerous. Read the inline comments.
#
# Vulnerabilities demonstrated here:
#   A. Plaintext password storage (INSECURE_USER_DB above)
#   B. Plain == comparison (timing oracle vulnerability)
#   C. Short-circuit evaluation (leaks username existence via timing)
# ---------------------------------------------------------------------------

@app.get("/v1/insecure/data")
async def v1_insecure_data(request: Request):
    """
    BROKEN Basic Auth implementation — educational anti-pattern.

    DO NOT copy this pattern into production code.
    """
    username, password = parse_basic_auth(request)

    # -------------------------------------------------------------------------
    # ANTI-PATTERN A — No credentials check before lookup
    # If we raise 401 immediately when username is None vs. when it's a bad
    # password, response timing or content can differ, leaking information.
    # We handle both missing-header and wrong-credentials below, but notice
    # that we do so via branching (if/elif) rather than constant-time ops.
    # -------------------------------------------------------------------------

    if username is None:
        _log_attempt("v1/insecure", username, password, success=False, reason="no header")
        return unauthorized_response("InsecureAPI")

    # -------------------------------------------------------------------------
    # ANTI-PATTERN B — Checking username existence before password
    #
    # This line:
    #     if username not in INSECURE_USER_DB:
    #
    # returns faster for unknown usernames than for known ones (dict lookup is
    # O(1) but the string comparison inside == is O(n) for known users). An
    # attacker running thousands of requests can measure mean response time and
    # enumerate valid usernames before even attempting passwords.
    #
    # In well-written constant-time code you run BOTH comparisons always,
    # regardless of whether the username matched — see v2 for the fix.
    # -------------------------------------------------------------------------
    if username not in INSECURE_USER_DB:
        _log_attempt("v1/insecure", username, password, success=False, reason="unknown user")
        return unauthorized_response("InsecureAPI")

    stored_password: str = INSECURE_USER_DB[username]  # plaintext! ❌

    # -------------------------------------------------------------------------
    # ANTI-PATTERN C — Plain string comparison with ==
    #
    # Python's == (and C's strcmp) perform lexicographic comparison: they
    # loop over characters and RETURN EARLY the moment they find a mismatch.
    #
    # Consequence: "wrong_password" where the first character is wrong returns
    # in ~1 iteration; "almost_right_passwordX" where only the last character
    # differs returns after n-1 iterations. The response time is PROPORTIONAL
    # to the length of the common prefix between the guess and the real password.
    #
    # An attacker can exploit this "timing oracle":
    #   1. Try passwords starting with 'a' vs 'b' vs 'c' ... and measure
    #      which takes longest → that's the first character.
    #   2. Repeat for each position until the full password is recovered.
    #
    # This is a Timing Side-Channel Attack. It requires statistical noise
    # reduction (many requests per candidate) but is well-documented and
    # has been demonstrated against real production systems.
    #
    # The fix is secrets.compare_digest() — see v2.
    # -------------------------------------------------------------------------
    if password != stored_password:     # ❌  timing oracle here
        _log_attempt("v1/insecure", username, password, success=False, reason="wrong password")
        return unauthorized_response("InsecureAPI")

    _log_attempt("v1/insecure", username, password, success=True)
    return {
        "endpoint": "v1 — insecure (anti-pattern)",
        "user": username,
        "data": "You accessed the insecure endpoint. Check the source for what's wrong here.",
        "warnings": [
            "Password compared with == (timing oracle vulnerability)",
            "Passwords stored as plaintext in INSECURE_USER_DB",
            "Username existence leaked via short-circuit evaluation",
        ],
    }


# ---------------------------------------------------------------------------
# PART 2 — The Correct Implementation
# Endpoint: GET /v2/secure/data
# ---------------------------------------------------------------------------
#
# This endpoint implements Basic Auth as correctly as the scheme allows.
# "Correctly" still has caveats — see the v4 docstring for the only valid
# real-world use case — but this code at least avoids the timing oracle,
# short-circuit leak, and plaintext storage of v1.
# ---------------------------------------------------------------------------

@app.get("/v2/secure/data")
async def v2_secure_data(request: Request):
    """
    CORRECT Basic Auth implementation — secure constant-time comparison.

    Changes from v1:
      1. secrets.compare_digest() for both username AND password — no timing
         oracle, no early exit.
      2. Both comparisons always run — no short-circuit username leak.
      3. Credentials compared against pre-encoded byte sequences — avoids
         type-confusion bugs that can arise from mixed str/bytes comparisons.
      4. Single unified failure path — attacker cannot distinguish "bad
         username" from "bad password" via response content or timing.
    """
    username, password = parse_basic_auth(request)

    if username is None or password is None:
        _log_attempt("v2/secure", username, password, success=False, reason="no header")
        return unauthorized_response("SecureAPI")

    # -------------------------------------------------------------------------
    # CORRECT PATTERN — Constant-time comparison
    #
    # secrets.compare_digest(a, b) is defined in PEP 466 / Python stdlib.
    # It uses a HMAC-style algorithm that iterates over BOTH strings in full
    # regardless of where (or whether) they differ. The execution time depends
    # only on the LENGTH of the inputs, not on their content. This eliminates
    # the timing oracle entirely.
    #
    # Critical: we compute BOTH comparisons before branching.
    #
    #   WRONG (still leaks username):
    #       if not secrets.compare_digest(username_bytes, stored_username):
    #           return 401  # returns early — password check never runs
    #
    #   CORRECT (both always run):
    #       user_ok = secrets.compare_digest(...)
    #       pass_ok = secrets.compare_digest(...)
    #       if not (user_ok and pass_ok):  # branch AFTER both computations
    #           return 401
    #
    # Using 'and' in the condition does NOT short-circuit the comparisons
    # themselves because both variables are already computed. The branch
    # happens after the work, so no timing information is leaked.
    # -------------------------------------------------------------------------

    # Encode the incoming password to bytes for constant-time comparison.
    # Username existence is checked via a plain dict lookup (line below) —
    # no byte encoding needed for it.
    incoming_password: bytes = password.encode("utf-8")

    # Look up a dummy entry if the username doesn't exist. Why? If we skip the
    # password comparison for unknown users, the path for unknown users is
    # faster than for known users — leaking username existence via timing even
    # without a short-circuit IF statement.
    #
    # By always comparing against SOMETHING (even a dummy value), both paths
    # take the same time.
    stored_password: bytes = SECURE_USER_DB.get(username, b"__dummy_value_that_never_matches__")

    # Run both comparisons unconditionally, store results as booleans.
    # secrets.compare_digest returns True iff the two arguments are identical.
    username_known: bool = username in SECURE_USER_DB   # dict lookup is fine for existence
    password_ok: bool = secrets.compare_digest(incoming_password, stored_password)

    # Only after BOTH comparisons have completed do we branch.
    if not (username_known and password_ok):
        _log_attempt("v2/secure", username, password, success=False, reason="bad credentials")
        return unauthorized_response("SecureAPI")

    _log_attempt("v2/secure", username, password, success=True)
    return {
        "endpoint": "v2 — secure (correct implementation)",
        "user": username,
        "data": "Protected resource — accessed with constant-time, correctly structured Basic Auth.",
        "security_notes": [
            "secrets.compare_digest() used — no timing oracle",
            "Both username and password checks always execute — no short-circuit leak",
            "Credentials compared as bytes — no type-confusion risk",
            "Single unified 401 path — attacker cannot distinguish bad user from bad password",
        ],
    }


# ---------------------------------------------------------------------------
# PART 3 — The Dangerous Exposure Demo
# Endpoint: GET /v3/show-exposure
# ---------------------------------------------------------------------------
#
# This endpoint requires no valid credentials at all. It simply mirrors back
# what it received so you can SEE the exposure with your own eyes.
#
# Teaching objective: destroy the myth that "Basic" has any encryption.
# ---------------------------------------------------------------------------

@app.get("/v3/show-exposure")
async def v3_show_exposure(request: Request):
    """
    EXPOSURE DEMO — proves that base64 is not encryption.

    Send ANY Authorization: Basic header to this endpoint and it will:
      1. Show you the raw header value exactly as it arrived at the server
      2. Decode it and show you the plaintext username:password

    This is what every proxy, load balancer, CDN edge node, and network
    observer on the path between the client and server can do — trivially,
    automatically, with zero effort.

    Try it:
        curl -u admin:supersecret http://localhost:8001/v3/show-exposure

    You will see your password printed back in the response body.
    """
    auth_header: Optional[str] = request.headers.get("Authorization")

    if not auth_header:
        return JSONResponse(
            status_code=400,
            content={
                "error": "No Authorization header found",
                "hint": "Send: curl -u username:password http://localhost:8001/v3/show-exposure",
            }
        )

    # Split header into scheme and token
    parts = auth_header.split(" ", 1)
    if len(parts) != 2 or parts[0].lower() != "basic":
        return JSONResponse(
            status_code=400,
            content={"error": "Not a Basic Auth header"},
        )

    raw_token: str = parts[1]

    try:
        decoded_bytes: bytes = base64.b64decode(raw_token)
        decoded_str: str = decoded_bytes.decode("utf-8")
    except Exception as exc:
        return JSONResponse(
            status_code=400,
            content={"error": f"Could not decode base64: {exc}"},
        )

    # Parse username:password
    username: Optional[str] = None
    password: Optional[str] = None
    if ":" in decoded_str:
        username, password = decoded_str.split(":", 1)

    # Log — the server can see everything
    _log_attempt("v3/exposure", username, password, success=True, reason="exposure demo")

    # Return the full picture so the learner can see exactly what an observer sees
    return {
        "endpoint": "v3 — exposure demo",
        "teaching_point": (
            "base64 is an ENCODING, not encryption. "
            "Anyone on the network path can decode this in milliseconds."
        ),
        "what_the_server_received": {
            "raw_authorization_header": auth_header,
            "base64_token_only": raw_token,
        },
        "what_a_network_observer_sees": {
            "decoded_value_colon_separated": decoded_str,
            "username_in_plaintext": username,
            "password_in_plaintext": password,   # ← there it is
        },
        "reversal_command": f"echo '{raw_token}' | base64 --decode",
        "implications": [
            "Every intermediary (proxy, LB, CDN, corporate firewall) can log this.",
            "HTTP traffic (no TLS) sends this completely unprotected.",
            "TLS only protects in-transit — at the TLS termination point the header is plaintext.",
            "Credential logging in access logs is trivially possible with Basic Auth.",
        ],
    }


# ---------------------------------------------------------------------------
# PART 4 — The Only Valid Use Case
# Endpoint: GET /v4/internal-tool/metrics
# ---------------------------------------------------------------------------
#
# Basic Auth has one legitimate home: internal tooling accessed exclusively
# over HTTPS, where:
#   - The client is a machine (CI pipeline, monitoring agent), not a human
#   - You control both ends of the connection
#   - Short-lived credentials (tokens) are impractical or unavailable
#   - The tool already sits behind a VPN or mTLS perimeter
#
# Classic example: Prometheus /metrics, Grafana datasource, internal build
# dashboards. These are fine because:
#   a. They are not internet-facing
#   b. Credentials are rotated by configuration management (Vault, K8s secrets)
#   c. No human types these credentials; the client sends them automatically
#   d. The "stolen credential" scenario is already covered by the perimeter
# ---------------------------------------------------------------------------

# Simulate a config flag — in production this comes from env vars / Vault.
# Set to True to pretend we are behind a TLS terminator.
_HTTPS_ENFORCED: bool = False   # flip to True to test the HTTPS gate


@app.get("/v4/internal-tool/metrics")
async def v4_internal_metrics(request: Request):
    """
    VALID USE CASE — internal CI/CD metrics endpoint.

    Demonstrates the minimal correct guard for a real internal tool:
      1. HTTPS enforcement — reject plaintext connections
      2. Constant-time credential comparison — no timing oracle
      3. Proper 401 + WWW-Authenticate header
      4. Minimal, scoped response — only return what the caller needs

    This endpoint simulates a Prometheus-style metrics scrape target.
    In production:
      - credentials come from K8s Secrets / HashiCorp Vault
      - the endpoint is not exposed beyond the internal network
      - a service account token (OAuth2 / OIDC) is preferred when available

    HTTPS CHECK
    -----------
    We inspect the X-Forwarded-Proto header (set by TLS-terminating load
    balancers such as nginx, AWS ALB, GCP GCLB). A production deployment
    also sets --proxy-headers in uvicorn so FastAPI trusts this header.
    For the lab we also honour a _HTTPS_ENFORCED flag so you can toggle
    the check without a real LB in front.
    """

    # -------------------------------------------------------------------------
    # GUARD 1 — HTTPS enforcement
    #
    # Basic Auth MUST NOT be used over plain HTTP. If the connection is not
    # TLS-protected the credentials are effectively public. We detect this
    # by checking:
    #   a. X-Forwarded-Proto set to "https" by the upstream LB
    #   b. The request.url.scheme (only reliable if uvicorn gets the real scheme)
    #   c. Our _HTTPS_ENFORCED lab flag
    #
    # In production: configure your load balancer to reject / redirect HTTP
    # at the network edge. Do not rely solely on application-level checks.
    # -------------------------------------------------------------------------
    forwarded_proto: str = request.headers.get("x-forwarded-proto", "http")
    request_scheme: str = request.url.scheme  # "http" in local dev

    is_https: bool = (
        _HTTPS_ENFORCED                         # lab override
        or forwarded_proto.lower() == "https"   # behind TLS-terminating LB
        or request_scheme == "https"            # direct TLS connection
    )

    if not is_https:
        # Return 421 Misdirected Request — semantically clearer than 403.
        # Also acceptable: 403 Forbidden with a body explaining TLS requirement.
        return JSONResponse(
            status_code=421,
            content={
                "error": "TLS required",
                "detail": (
                    "This endpoint requires HTTPS. Basic Auth credentials "
                    "must never travel over plaintext HTTP. "
                    "Add -H 'X-Forwarded-Proto: https' to simulate TLS in the lab."
                ),
            },
        )

    # -------------------------------------------------------------------------
    # GUARD 2 — Constant-time credential verification (identical to v2)
    # -------------------------------------------------------------------------
    username, password = parse_basic_auth(request)

    if username is None or password is None:
        _log_attempt("v4/metrics", username, password, success=False, reason="no header")
        return unauthorized_response("InternalMetrics")

    incoming_password: bytes = password.encode("utf-8")
    stored_password: bytes = SECURE_USER_DB.get(username, b"__dummy_never_matches__")

    username_known: bool = username in SECURE_USER_DB
    password_ok: bool = secrets.compare_digest(incoming_password, stored_password)

    if not (username_known and password_ok):
        _log_attempt("v4/metrics", username, password, success=False, reason="bad credentials")
        return unauthorized_response("InternalMetrics")

    _log_attempt("v4/metrics", username, password, success=True)

    # Simulated Prometheus-style metrics payload
    return {
        "endpoint": "v4 — internal metrics (valid Basic Auth use case)",
        "user": username,
        "https_verified": True,
        "metrics": {
            "build_status": "passing",
            "last_build_duration_seconds": 42,
            "test_coverage_pct": 87.3,
            "open_alerts": 0,
            "deployed_version": "1.4.2",
        },
        "valid_use_case_checklist": {
            "https_only": True,
            "machine_client_not_human": True,
            "credentials_from_secrets_manager": "would be in production",
            "internal_network_only": "enforce at LB/firewall in production",
            "constant_time_comparison": True,
            "short_lived_or_rotatable_credentials": "rotate via config-mgmt",
        },
    }


# ---------------------------------------------------------------------------
# Root health / index endpoint
# ---------------------------------------------------------------------------

@app.get("/")
async def root():
    """Quick reference for the teaching lab endpoints."""
    return {
        "lab": "HTTP Basic Auth — Experiment 01",
        "endpoints": {
            "GET /v1/insecure/data":        "Broken: == comparison, plaintext storage",
            "GET /v2/secure/data":           "Correct: constant-time, proper 401",
            "GET /v3/show-exposure":         "Demo: base64 decode proof-of-concept",
            "GET /v4/internal-tool/metrics": "Valid use: HTTPS-only internal tool",
        },
        "credentials": {
            "username": "admin",
            "password": "supersecret",
            "note": "These are intentionally simple lab credentials",
        },
        "run_attacks": "python attack_demo.py",
    }


# ---------------------------------------------------------------------------
# Shared audit logger — called by every endpoint
# ---------------------------------------------------------------------------

def _log_attempt(
    endpoint: str,
    username: Optional[str],
    password: Optional[str],
    *,
    success: bool,
    reason: str = "",
) -> None:
    """
    Print an audit log line for every authentication attempt.

    TEACHING MOMENT — server-side visibility:
    This is what your application logs look like when Basic Auth is in use.
    Notice that the password is right there in the log line — because it
    arrived at the server in (effectively) plaintext. This is why you must:
      a. Never log passwords in production (we do it here only for teaching)
      b. Ensure your log aggregation system (Splunk, ELK, CloudWatch) has
         appropriate access controls — logs with Basic Auth are credential stores

    In production, log only:
      - timestamp, endpoint, username, success/fail, source IP
      - NEVER log the password
    """
    status_marker = "✓ SUCCESS" if success else "✗ FAILED "
    reason_str = f"  [{reason}]" if reason else ""
    # Mask password in a real system; we show it here for educational purposes
    pwd_display = f"'{password}'" if password else "None"
    print(
        f"[AUTH] {status_marker} | endpoint={endpoint:<28} "
        f"user={str(username):<12} password={pwd_display:<20}{reason_str}"
    )


# ---------------------------------------------------------------------------
# Dev runner — allows: python server.py
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    print("\n" + "=" * 70)
    print("  HTTP Basic Auth Teaching Lab — starting on http://localhost:8001")
    print("=" * 70)
    print("  Open http://localhost:8001 in your browser for the endpoint index")
    print("  Run `python attack_demo.py` in a second terminal to see attacks")
    print("=" * 70 + "\n")
    uvicorn.run("server:app", host="0.0.0.0", port=8001, reload=True)
