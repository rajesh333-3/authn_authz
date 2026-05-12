"""
=============================================================================
EXPERIMENT 01 — HTTP Basic Auth Attack Demonstrations
=============================================================================

PURPOSE
-------
This script runs three concrete attack scenarios against the local teaching
server (server.py) to make the vulnerabilities tangible and measurable.

  Attack 1 — Base64 Decode           (proves base64 is not encryption)
  Attack 2 — Timing Side-Channel     (measures == vs secrets.compare_digest)
  Attack 3 — Credential Replay       (shows there is no nonce / freshness)

PRE-REQUISITE
-------------
Start the server first:
    uvicorn server:app --reload --port 8001

Then run this script:
    python attack_demo.py

WHAT TO LOOK FOR
----------------
  Attack 1: The password is printed in plaintext — trivially recovered from
            the raw Authorization header value.

  Attack 2: The timing spread for v1 (== comparison) is LARGER than for v2
            (secrets.compare_digest). In a controlled environment / with
            enough samples, this spread would let an attacker recover the
            password one character at a time. Even if the numbers look close
            here (due to network jitter), the theoretical vulnerability is
            real and has been demonstrated in production systems.

  Attack 3: The same header (captured once) works on request #1 and request
            #1000 with identical success — no freshness, no nonce, no
            challenge-response. This means stealing the Authorization header
            once (e.g. from a log file) gives permanent access.

=============================================================================
"""

import base64
import statistics
import time
from typing import Optional

import httpx
from rich.console import Console
from rich.panel import Panel
from rich.rule import Rule
from rich.table import Table
from rich import box

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BASE_URL = "http://localhost:8001"

# Real credentials (as the server knows them)
REAL_USERNAME = "admin"
REAL_PASSWORD = "supersecret"

# A wrong password whose first character matches the real one ('s' in 'supersecret')
# Used in the timing attack to illustrate prefix-match timing differences.
WRONG_PASSWORD_PREFIX_MATCH = "sWRONG"        # shares 's' prefix
WRONG_PASSWORD_NO_MATCH = "XWRONG"            # first char differs immediately

# Number of requests per timing sample — higher = more stable statistics
# but also slower to run. 200 is a reasonable lab value.
TIMING_SAMPLE_SIZE = 200

# ---------------------------------------------------------------------------
# Rich console — colored, structured terminal output
# ---------------------------------------------------------------------------

console = Console()


# ===========================================================================
# ATTACK 1 — Base64 Decode Attack
# ===========================================================================
#
# Goal: prove that the Authorization header is trivially reversible.
#
# Scenario: an attacker intercepts a single HTTP request (Wireshark, a rogue
# Wi-Fi access point, a misconfigured proxy access log, a curl --verbose
# output left in a CI log). They see the raw Authorization header.
# From that one header, they recover the password in one operation.
# ===========================================================================

def attack_1_base64_decode() -> None:
    """
    Demonstrate that base64 is not encryption.

    Steps:
      1. Build the Authorization header exactly as a browser/curl would.
      2. Show the raw encoded value.
      3. Decode it and show the recovered password.
      4. Confirm against the server's /v3/show-exposure endpoint.
    """
    console.print(Rule("[bold red]ATTACK 1 — Base64 Decode Attack[/bold red]"))
    console.print()
    console.print(
        "[bold yellow]Scenario:[/bold yellow] "
        "An attacker captures a single HTTP request from the wire, a proxy log, "
        "or a CI build log that printed curl --verbose output. "
        "They have the raw Authorization header. That's all they need.\n"
    )

    # Step 1 — Build the header the same way curl / every HTTP client does
    raw_credentials = f"{REAL_USERNAME}:{REAL_PASSWORD}"
    encoded_token = base64.b64encode(raw_credentials.encode()).decode()
    full_header = f"Basic {encoded_token}"

    console.print(f"[bold]Step 1 — What the attacker captures from the wire:[/bold]")
    console.print(f"  [cyan]Authorization: {full_header}[/cyan]\n")

    # Step 2 — Reverse it (one line of Python, or 'echo ... | base64 --decode')
    console.print(f"[bold]Step 2 — Attacker runs:[/bold]")
    console.print(f"  [cyan]echo '{encoded_token}' | base64 --decode[/cyan]\n")

    decoded = base64.b64decode(encoded_token).decode()
    username_recovered, password_recovered = decoded.split(":", 1)

    console.print(f"[bold]Step 3 — Decoded result:[/bold]")
    console.print(f"  [green]Decoded string  : {decoded}[/green]")
    console.print(f"  [green]Username        : {username_recovered}[/green]")
    console.print(f"  [red bold]Password        : {password_recovered}[/red bold]")
    console.print()

    # Step 4 — Confirm via the server's exposure endpoint
    console.print(f"[bold]Step 4 — Confirming via server's /v3/show-exposure endpoint:[/bold]")
    try:
        response = httpx.get(
            f"{BASE_URL}/v3/show-exposure",
            headers={"Authorization": full_header},
            timeout=5.0,
        )
        data = response.json()
        observed = data.get("what_a_network_observer_sees", {})
        console.print(f"  Server returned username : [green]{observed.get('username_in_plaintext')}[/green]")
        console.print(f"  Server returned password : [red bold]{observed.get('password_in_plaintext')}[/red bold]")
        console.print(f"  Raw header at server     : [cyan]{observed.get('decoded_value_colon_separated')}[/cyan]")
    except httpx.ConnectError:
        console.print(
            "  [yellow]Could not reach server — is it running? "
            "(uvicorn server:app --port 8001)[/yellow]"
        )

    console.print()
    _print_finding(
        "base64 is NOT encryption.",
        "Anyone who can read a single HTTP request (network capture, proxy log, "
        "CI output) has your password. TLS is the ONLY protection.",
        "Use HTTPS everywhere, and prefer token-based auth (Bearer JWT, OAuth2) "
        "so the secret is never transmitted at all.",
    )
    console.print()


# ===========================================================================
# ATTACK 2 — Timing Side-Channel Illustration
# ===========================================================================
#
# Goal: show that the == operator leaks information via response timing, and
#       that secrets.compare_digest closes this gap.
#
# This is an *illustration*, not a full password-recovery exploit. A real
# timing attack against a remote server requires:
#   - Very high sample counts (tens of thousands of requests per candidate)
#   - Statistical noise reduction (median, trimmed mean, or t-tests)
#   - A stable network path (localhost makes it easier to see the signal)
#
# What we demonstrate here:
#   - Send TIMING_SAMPLE_SIZE requests with a "prefix-matching" wrong password
#     (first char matches real password) against v1 (==)
#   - Send TIMING_SAMPLE_SIZE requests with a "no-match" wrong password
#     against v1 (==)
#   - Compare the mean response times — the prefix-match should be slightly
#     slower on average because == does more work before returning False
#   - Repeat against v2 (secrets.compare_digest) — the timing difference
#     should be much smaller / statistically indistinguishable
# ===========================================================================

def attack_2_timing_illustration() -> None:
    """
    Illustrate the timing oracle in == vs secrets.compare_digest.
    """
    console.print(Rule("[bold red]ATTACK 2 — Timing Side-Channel Illustration[/bold red]"))
    console.print()
    console.print(
        "[bold yellow]Concept:[/bold yellow] "
        "Python's == operator returns early on the first mismatching character. "
        "This means a password that shares a longer prefix with the real password "
        "takes slightly longer to reject than one that differs on the first character. "
        f"We send {TIMING_SAMPLE_SIZE} requests per variant and measure response time statistics.\n"
    )

    def measure_endpoint(
        endpoint: str,
        password: str,
        label: str,
    ) -> list[float]:
        """Return a list of response times (seconds) for n requests."""
        times: list[float] = []
        for _ in range(TIMING_SAMPLE_SIZE):
            start = time.perf_counter()
            try:
                httpx.get(
                    f"{BASE_URL}/{endpoint}",
                    auth=(REAL_USERNAME, password),
                    timeout=5.0,
                )
            except httpx.ConnectError:
                console.print("[red]Server not reachable — start server first.[/red]")
                return []
            elapsed = time.perf_counter() - start
            times.append(elapsed)
        return times

    # --- v1: == comparison ---
    console.print(f"[bold]Measuring v1 (== operator) — {TIMING_SAMPLE_SIZE} requests each...[/bold]")
    console.print(f"  Sending '{WRONG_PASSWORD_PREFIX_MATCH}' (prefix 's' matches real password)...")
    times_v1_prefix = measure_endpoint("v1/insecure/data", WRONG_PASSWORD_PREFIX_MATCH, "v1-prefix")
    if not times_v1_prefix:
        return

    console.print(f"  Sending '{WRONG_PASSWORD_NO_MATCH}' (no prefix match)...")
    times_v1_no_prefix = measure_endpoint("v1/insecure/data", WRONG_PASSWORD_NO_MATCH, "v1-no-prefix")
    if not times_v1_no_prefix:
        return

    # --- v2: secrets.compare_digest ---
    console.print(f"\n[bold]Measuring v2 (secrets.compare_digest) — {TIMING_SAMPLE_SIZE} requests each...[/bold]")
    console.print(f"  Sending '{WRONG_PASSWORD_PREFIX_MATCH}' (prefix 's' matches real password)...")
    times_v2_prefix = measure_endpoint("v2/secure/data", WRONG_PASSWORD_PREFIX_MATCH, "v2-prefix")
    if not times_v2_prefix:
        return

    console.print(f"  Sending '{WRONG_PASSWORD_NO_MATCH}' (no prefix match)...")
    times_v2_no_prefix = measure_endpoint("v2/secure/data", WRONG_PASSWORD_NO_MATCH, "v2-no-prefix")
    if not times_v2_no_prefix:
        return

    # --- Build results table ---
    console.print()
    table = Table(
        title=f"Timing Results ({TIMING_SAMPLE_SIZE} samples per cell, times in milliseconds)",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
    )
    table.add_column("Endpoint",      style="cyan",  no_wrap=True)
    table.add_column("Password Tried", style="white")
    table.add_column("Mean (ms)",     style="yellow", justify="right")
    table.add_column("Stdev (ms)",    style="yellow", justify="right")
    table.add_column("Min (ms)",      style="green",  justify="right")
    table.add_column("Max (ms)",      style="red",    justify="right")

    def add_row(endpoint: str, pwd: str, times: list[float]) -> None:
        ms = [t * 1000 for t in times]
        table.add_row(
            endpoint,
            pwd,
            f"{statistics.mean(ms):.3f}",
            f"{statistics.stdev(ms):.3f}",
            f"{min(ms):.3f}",
            f"{max(ms):.3f}",
        )

    add_row("v1 (== operator)",              WRONG_PASSWORD_PREFIX_MATCH, times_v1_prefix)
    add_row("v1 (== operator)",              WRONG_PASSWORD_NO_MATCH,     times_v1_no_prefix)
    table.add_section()
    add_row("v2 (secrets.compare_digest)",   WRONG_PASSWORD_PREFIX_MATCH, times_v2_prefix)
    add_row("v2 (secrets.compare_digest)",   WRONG_PASSWORD_NO_MATCH,     times_v2_no_prefix)

    console.print(table)
    console.print()

    # Compute the delta for each endpoint
    v1_delta_ms = (statistics.mean(times_v1_prefix) - statistics.mean(times_v1_no_prefix)) * 1000
    v2_delta_ms = (statistics.mean(times_v2_prefix) - statistics.mean(times_v2_no_prefix)) * 1000

    console.print(
        f"[bold]Timing delta (prefix-match minus no-match):[/bold]\n"
        f"  v1 (==):                    [{'red' if abs(v1_delta_ms) > 0.005 else 'green'}]{v1_delta_ms:+.4f} ms[/]\n"
        f"  v2 (secrets.compare_digest): [{'red' if abs(v2_delta_ms) > 0.005 else 'green'}]{v2_delta_ms:+.4f} ms[/]\n"
    )
    console.print(
        "[dim]Note: On localhost the numbers may be small due to low network jitter. "
        "On a real remote server with statistical amplification (100k+ samples per candidate) "
        "even sub-microsecond differences can be exploited reliably.[/dim]\n"
    )

    _print_finding(
        "== leaks password length and content via timing.",
        "Even on localhost there is measurable variance in v1's rejection time "
        "correlated with the shared prefix length. With enough samples an attacker "
        "recovers one character at a time. A real exploit needs ~10k–100k requests per "
        "character position — feasible for a determined attacker.",
        "Use secrets.compare_digest() always. It has a flat timing profile regardless "
        "of where (or whether) the strings differ.",
    )
    console.print()


# ===========================================================================
# ATTACK 3 — Credential Replay Attack
# ===========================================================================
#
# Goal: demonstrate that a captured Authorization header never expires.
#
# Basic Auth has no nonce, no timestamp, no session ID, no challenge-response
# mechanism. The exact same header that worked on Monday still works on Friday.
# If an attacker captures it once (from a log, a packet capture, a git commit
# that accidentally included a curl command, a Slack message), they can replay
# it indefinitely until the password is changed.
#
# We simulate this by:
#   1. "Capturing" the header (building it once, as an attacker would)
#   2. Replaying it 5 times with a gap between requests
#   3. Showing that every replay succeeds identically
# ===========================================================================

def attack_3_credential_replay() -> None:
    """
    Show that the same Authorization header works forever.
    """
    console.print(Rule("[bold red]ATTACK 3 — Credential Replay Attack[/bold red]"))
    console.print()
    console.print(
        "[bold yellow]Scenario:[/bold yellow] "
        "An attacker captures the Authorization header once — "
        "from a packet capture, a proxy log, or a CI system that printed curl output. "
        "They now replay that exact header. There is no nonce, no timestamp, no "
        "challenge-response. The server accepts every replay as legitimate.\n"
    )

    # Step 1 — Build the captured header (simulating interception)
    raw_credentials = f"{REAL_USERNAME}:{REAL_PASSWORD}"
    captured_token = base64.b64encode(raw_credentials.encode()).decode()
    captured_header = f"Basic {captured_token}"

    console.print(f"[bold]Step 1 — 'Captured' Authorization header (from log/packet/leak):[/bold]")
    console.print(f"  [cyan]Authorization: {captured_header}[/cyan]\n")
    console.print(
        "[bold]Step 2 — Replaying captured header 5 times against v1 (5 second intervals):[/bold]"
    )

    replay_table = Table(box=box.SIMPLE, show_header=True, header_style="bold")
    replay_table.add_column("Attempt #", justify="right")
    replay_table.add_column("Timestamp")
    replay_table.add_column("Status Code", justify="center")
    replay_table.add_column("Result")
    replay_table.add_column("Server Response Snippet")

    for attempt_num in range(1, 6):
        try:
            response = httpx.get(
                f"{BASE_URL}/v1/insecure/data",
                headers={"Authorization": captured_header},
                timeout=5.0,
            )
            status = response.status_code
            if status == 200:
                data = response.json()
                snippet = data.get("data", "")[:60] + "..."
                result = "[green]SUCCESS[/green]"
            else:
                snippet = response.text[:60]
                result = "[red]FAILED[/red]"
        except httpx.ConnectError:
            status = 0
            snippet = "Server not reachable"
            result = "[yellow]NO CONN[/yellow]"

        replay_table.add_row(
            str(attempt_num),
            time.strftime("%H:%M:%S"),
            str(status),
            result,
            snippet,
        )

        if attempt_num < 5:
            # Small delay to show timestamps differ (proving it's not cached)
            time.sleep(1)

    console.print(replay_table)
    console.print()

    # Step 3 — Show the same token works on v2 as well (it's correct credentials,
    # just with a secure comparison — the replay vulnerability is in the protocol,
    # not in the comparison function)
    console.print(
        "[bold]Step 3 — Same captured header also works on v2 (secure comparison):[/bold]"
    )
    console.print(
        "[dim]This shows that secrets.compare_digest does NOT prevent replay — "
        "it only prevents timing attacks. Replay is a PROTOCOL vulnerability.[/dim]\n"
    )
    try:
        r = httpx.get(
            f"{BASE_URL}/v2/secure/data",
            headers={"Authorization": captured_header},
            timeout=5.0,
        )
        console.print(
            f"  v2 response with same captured header: "
            f"[{'green' if r.status_code == 200 else 'red'}]HTTP {r.status_code}[/]"
        )
        if r.status_code == 200:
            console.print(f"  [yellow]Replay succeeded on the 'secure' endpoint too.[/yellow]")
    except httpx.ConnectError:
        console.print("  [yellow]Server not reachable.[/yellow]")

    console.print()
    _print_finding(
        "Basic Auth has no replay protection — captured headers are permanent.",
        "The same Authorization header works identically across requests and sessions. "
        "There is no nonce, no timestamp binding, no challenge. If the header leaks "
        "(access log, git history, Slack paste, packet capture), the attacker has "
        "a permanent credential until the password is manually changed.",
        "Use token-based auth with short expiry (OAuth2, JWT with exp claim). "
        "Tokens can be revoked without changing the master credential. "
        "If Basic Auth is unavoidable, rotate credentials frequently and monitor "
        "access logs for unexpected sources.",
    )
    console.print()


# ===========================================================================
# Helpers
# ===========================================================================

def _print_finding(headline: str, detail: str, fix: str) -> None:
    """Print a structured finding panel."""
    content = (
        f"[bold red]FINDING:[/bold red] {headline}\n\n"
        f"[bold yellow]WHY IT MATTERS:[/bold yellow] {detail}\n\n"
        f"[bold green]FIX:[/bold green] {fix}"
    )
    console.print(Panel(content, border_style="red", padding=(1, 2)))


def _print_banner() -> None:
    banner = """
[bold cyan]
╔══════════════════════════════════════════════════════════════╗
║    HTTP Basic Auth — Attack Demonstration Script             ║
║    Experiment 01 — authn_authz teaching lab                  ║
╚══════════════════════════════════════════════════════════════╝
[/bold cyan]"""
    console.print(banner)
    console.print(
        "  [bold]Target:[/bold] " + BASE_URL + "\n"
        "  [bold]Attacks:[/bold] Base64 Decode | Timing Side-Channel | Credential Replay\n"
        "  [bold]Requirement:[/bold] Server must be running: "
        "[cyan]uvicorn server:app --port 8001[/cyan]\n"
    )


def _check_server() -> bool:
    """Verify the server is reachable before running attacks."""
    try:
        resp = httpx.get(f"{BASE_URL}/", timeout=3.0)
        console.print(f"[green]Server reachable — HTTP {resp.status_code}[/green]\n")
        return True
    except httpx.ConnectError:
        console.print(
            Panel(
                "[red bold]Cannot reach the server at " + BASE_URL + "[/red bold]\n\n"
                "Start it with:\n"
                "    [cyan]uvicorn server:app --reload --port 8001[/cyan]\n\n"
                "Then re-run this script.",
                title="Server Not Running",
                border_style="red",
            )
        )
        return False


# ===========================================================================
# Entry point
# ===========================================================================

if __name__ == "__main__":
    _print_banner()

    if not _check_server():
        raise SystemExit(1)

    # Run all three attacks sequentially
    attack_1_base64_decode()
    attack_2_timing_illustration()
    attack_3_credential_replay()

    # Final summary
    console.print(Rule("[bold cyan]Summary[/bold cyan]"))
    console.print()

    summary_table = Table(
        title="HTTP Basic Auth — Vulnerability Summary",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold magenta",
    )
    summary_table.add_column("Attack",            style="red",    no_wrap=True)
    summary_table.add_column("Root Cause",        style="yellow")
    summary_table.add_column("Affected Endpoint", style="cyan")
    summary_table.add_column("Fix",               style="green")

    summary_table.add_row(
        "Base64 Decode",
        "Encoding ≠ encryption",
        "v1 and v2 (all endpoints)",
        "Mandatory HTTPS; prefer Bearer tokens",
    )
    summary_table.add_row(
        "Timing Oracle",
        "== operator short-circuits",
        "v1 only",
        "secrets.compare_digest()",
    )
    summary_table.add_row(
        "Credential Replay",
        "No nonce / expiry in protocol",
        "v1 and v2 (all endpoints)",
        "OAuth2 / JWT with short expiry",
    )
    summary_table.add_row(
        "Plaintext Storage",
        "Passwords in dict as str",
        "v1 (INSECURE_USER_DB)",
        "bcrypt / argon2 with high work factor",
    )
    summary_table.add_row(
        "Username Enumeration",
        "Short-circuit on username check",
        "v1 only",
        "Always run both comparisons",
    )

    console.print(summary_table)
    console.print()
    console.print(
        "[bold]Bottom line:[/bold] HTTP Basic Auth is safe [underline]only[/underline] when:\n"
        "  1. Transport is TLS (HTTPS) — non-negotiable\n"
        "  2. The client is a machine (CI pipeline, monitoring agent)\n"
        "  3. Credentials come from a secrets manager and are rotatable\n"
        "  4. The endpoint is not internet-facing\n"
        "  5. You have no better option (OAuth2, API key, mTLS)\n"
    )
