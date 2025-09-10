# server/app.py
from fastapi import FastAPI, Request
from fastapi.responses import (
    HTMLResponse,
    RedirectResponse,
    PlainTextResponse,
    JSONResponse,
)
from pathlib import Path
from urllib.parse import quote_plus
import json, time, ipaddress, html, secrets
import uuid

APP_ROOT = Path(__file__).parent
SITE = APP_ROOT / "site"
ARTIFACTS = Path("/app/artifacts")
ARTIFACTS.mkdir(parents=True, exist_ok=True)
EVENTS = ARTIFACTS / "events.ndjson"

app = FastAPI(title="Phish Demo (Local)")

# Runtime state
CLICK_COUNT = 0

# In-memory capture store (TTL-limited) for demo secrets.
# Maps token k -> {"ts": ..., "session": ..., "acct": ..., "password": ..., "otp": ...}
CAPTURE = {}
CAPTURE_TTL_SECONDS = 15 * 60  # 15 minutes


def coarse_ip(ip: str) -> str:
    """Mask IP for privacy (demo): private/loopback labeled, public v4 -> /24, v6 -> /48."""
    try:
        obj = ipaddress.ip_address(ip)
        if obj.is_private or obj.is_loopback:
            return f"{ip} (private)"
        if obj.version == 4:
            parts = ip.split(".")
            return ".".join(parts[:3]) + ".0/24"
        hextets = ip.split(":")
        return ":".join(hextets[:3]) + "::/48"
    except Exception:
        return "N/A"


def prune_capture():
    now = time.time()
    dead = [
        k
        for k, v in CAPTURE.items()
        if now - v.get("ts_epoch", now) > CAPTURE_TTL_SECONDS
    ]
    for k in dead:
        CAPTURE.pop(k, None)


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse(url="/verify")


@app.get("/verify", response_class=HTMLResponse)
async def verify(session: str = ""):
    html_path = SITE / "login.verify-demo.html"
    if not html_path.exists():
        return HTMLResponse("<h1>Missing login.verify-demo.html</h1>", status_code=500)

    # If no session provided, create one and redirect with it in the URL
    if not session or session == "N/A":
        # sid = secrets.token_urlsafe(6).replace("-", "").replace("_", "")[:6]
        sid = uuid.uuid4().hex
        return RedirectResponse(url=f"/verify?session={sid}", status_code=302)

    html_doc = html_path.read_text(encoding="utf-8").replace("{{SESSION}}", session)
    return HTMLResponse(html_doc)


@app.post("/submit")
async def submit(request: Request):
    """
    Handle form POST from /verify.
    - Log a synthetic event WITHOUT secrets
    - Store secrets in memory only (TTL)
    - Redirect to /submitted carrying session + a short-lived token k
    """
    prune_capture()

    global CLICK_COUNT
    form = await request.form()

    session = (form.get("session") or "N/A").strip()
    acct = (form.get("acct") or "").strip()
    pwd = (form.get("password") or "").strip()
    otp = (form.get("otp") or "").strip()

    ua = request.headers.get("user-agent", "N/A")
    raw_ip = request.headers.get("x-forwarded-for") or (
        request.client.host if request.client else "N/A"
    )

    CLICK_COUNT += 1
    # Write a secret-free event to disk
    event = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "event": "verify_submit",
        "session": session,
        "ua": ua,
        "ip": raw_ip,
        "count": CLICK_COUNT,
    }
    with EVENTS.open("a", encoding="utf-8") as f:
        f.write(json.dumps(event) + "\n")

    # Store demo secrets in memory (NOT on disk) keyed by a random token
    k = secrets.token_urlsafe(10)
    CAPTURE[k] = {
        "ts": event["ts"],
        "ts_epoch": time.time(),
        "session": session,
        "acct": acct,
        "password": pwd,
        "otp": otp,
        "ua": ua,
        "ip_masked": coarse_ip(raw_ip),
        "count": CLICK_COUNT,
    }

    # 303 so browser follows with GET
    return RedirectResponse(
        url=f"/submitted?session={quote_plus(session)}&k={quote_plus(k)}",
        status_code=303,
    )


@app.get("/submitted", response_class=HTMLResponse)
async def submitted(session: str = "", k: str = ""):
    """
    Show what a real kit could take vs what we captured (demo),
    including the demo password/OTP the presenter typed.
    """
    prune_capture()
    rec = CAPTURE.get(k, None)

    # Safe values for HTML
    email = rec.get("acct") if rec else ""
    # replace existing 'sess' line with:
    sess = rec.get("session") if rec and rec.get("session") else (session or "N/A")
    ua = rec.get("ua") if rec else "N/A"
    ipm = rec.get("ip_masked") if rec else "N/A"
    ts = rec.get("ts") if rec else "N/A"
    count = rec.get("count") if rec else 0
    pwd = rec.get("password") if rec else "(none)"
    otp = rec.get("otp") if rec else "(none)"

    sess_safe = html.escape(sess or "N/A")
    ua_safe = html.escape(ua or "N/A")
    ip_safe = html.escape(ipm or "N/A")
    ts_safe = html.escape(ts or "N/A")
    email_safe = html.escape(email or "N/A")
    pwd_safe = html.escape(pwd)
    otp_safe = html.escape(otp)

    page = f"""
<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>Verification — Submitted (DEMO)</title>
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="robots" content="noindex,nofollow" />
  <style>
    body{{margin:0;background:#0f1115;color:#e9eefc;font-family:system-ui,-apple-system,Segoe UI,Roboto,Ubuntu,Arial}}
    header{{padding:10px 16px;text-align:center;background:rgba(66,211,146,.15);color:#9fe6c7;border-bottom:1px solid #1f2636;font-weight:700}}
    .wrap{{max-width:980px;margin:30px auto;padding:0 16px}}
    .card{{background:#141a26;border:1px solid #232a3a;border-radius:14px;padding:20px;box-shadow:0 10px 30px rgba(0,0,0,.35)}}
    h1{{margin:0 0 12px;font-size:22px}}
    .muted{{color:#8a93a6}}
    table{{width:100%;border-collapse:collapse;margin-top:12px}}
    th,td{{text-align:left;border-bottom:1px solid #232a3a;padding:8px 6px;font-size:14px}}
    .mono{{font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, "Liberation Mono", monospace}}
    .badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#1a2030;border:1px solid #232a3a;color:#b6c1d8;font-size:12px;margin-left:6px}}
    .cols{{display:grid;grid-template-columns:1fr 1fr;gap:16px}}
    @media (max-width: 880px){{ .cols{{grid-template-columns:1fr}} }}
  </style>
</head>
<body>
  <header>TRAINING DEMO — DO NOT ENTER REAL CREDENTIALS</header>
  <div class="wrap">
    <div class="card">
      <h1>Verification submitted<span class="badge">DEMO</span></h1>
      <p class="muted">Left: what a real phishing kit <em>could</em> exfiltrate. Right: what this demo actually captured (temporary, in-memory only).</p>

      <div class="cols">
        <div>
          <h3>What a real kit could take</h3>
          <table>
            <tr><th>Field</th><th>Example</th></tr>
            <tr><td>Account (email/UPN)</td><td class="mono">{email_safe or "user@org.com"}</td></tr>
            <tr><td>Password</td><td class="mono">••••••••</td></tr>
            <tr><td>One-time code (MFA)</td><td class="mono">123456</td></tr>
            <tr><td>Tracking param</td><td class="mono">session={sess_safe}</td></tr>
            <tr><td>Browser & device</td><td class="mono">User-Agent</td></tr>
            <tr><td>Client IP</td><td class="mono">Public IP (coarse)</td></tr>
            <tr><td>Post-login session</td><td class="mono">Auth cookie / refresh token (AiTM)</td></tr>
          </table>
        </div>
        <div>
          <h3>What this demo stored</h3>
          <table>
            <tr><th>Field</th><th>Value</th></tr>
            <tr><td>Session</td><td class="mono">{sess_safe}</td></tr>
            <tr><td>Account (submitted)</td><td class="mono">{email_safe or "(none)"}</td></tr>
            <tr><td>Password (submitted)</td><td class="mono">{pwd_safe}</td></tr>
            <tr><td>One-time code (submitted)</td><td class="mono">{otp_safe}</td></tr>
            <tr><td>User-Agent</td><td class="mono">{ua_safe}</td></tr>
            <tr><td>Client IP (coarse)</td><td class="mono">{ip_safe}</td></tr>
            <tr><td>Timestamp (UTC)</td><td class="mono">{ts_safe}</td></tr>
            <tr><td>Click count (runtime)</td><td class="mono">{count}</td></tr>
          </table>
          <p class="muted">Note: secrets are held <strong>in memory only</strong>, never written to disk. Event log (<code>/events.txt</code>) excludes secrets.</p>
        </div>
      </div>
    </div>
  </div>
</body>
</html>
"""
    return HTMLResponse(page)


@app.get("/metrics")
async def metrics():
    return {"click_count": CLICK_COUNT}


@app.get("/events.txt", response_class=PlainTextResponse)
async def events_dump():
    """Quick readout of events for the audience (plain text)."""
    if not EVENTS.exists():
        return PlainTextResponse("No events yet.", status_code=200)
    return PlainTextResponse(EVENTS.read_text(encoding="utf-8"))


@app.get("/healthz", include_in_schema=False)
async def health():
    return {"status": "ok"}
