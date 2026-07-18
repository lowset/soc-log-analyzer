from pathlib import Path

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.responses import HTMLResponse

from log_analyzer import analyze_text


app = FastAPI(
    title="SOC Log Analyzer",
    description="Upload a log file and receive basic SOC statistics.",
    version="1.0.0",
)

MAX_FILE_SIZE = 5 * 1024 * 1024
ALLOWED_EXTENSIONS = {".log", ".txt"}


@app.get("/", response_class=HTMLResponse)
def dashboard() -> str:
    return DASHBOARD_HTML


@app.get("/health")
def health() -> dict:
    return {"status": "ok"}


@app.post("/api/analyze")
async def analyze_uploaded_log(file: UploadFile = File(...)) -> dict:
    extension = Path(file.filename or "").suffix.lower()

    if extension not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=400,
            detail="Only .log and .txt files are supported.",
        )

    content = await file.read(MAX_FILE_SIZE + 1)
    await file.close()

    if len(content) > MAX_FILE_SIZE:
        raise HTTPException(
            status_code=413,
            detail="The file is larger than 5 MB.",
        )

    if not content:
        raise HTTPException(status_code=400, detail="The uploaded file is empty.")

    log_text = content.decode("utf-8-sig", errors="replace")

    return {
        "filename": file.filename,
        "analysis": analyze_text(log_text),
    }


DASHBOARD_HTML = r"""
<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>SOC Log Analyzer</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #071018;
      --panel: #101c27;
      --border: #203546;
      --text: #edf6ff;
      --muted: #91a7b9;
      --cyan: #33d2ff;
      --green: #50e3a4;
      --yellow: #ffd166;
      --red: #ff5d73;
    }

    * { box-sizing: border-box; }

    body {
      margin: 0;
      min-height: 100vh;
      font-family: Inter, ui-sans-serif, system-ui, -apple-system, sans-serif;
      color: var(--text);
      background:
        radial-gradient(circle at 10% 0%, #0e3142 0, transparent 34%),
        var(--bg);
    }

    main { width: min(1080px, 92vw); margin: 0 auto; padding: 54px 0; }
    h1 { margin: 0 0 8px; font-size: clamp(2rem, 5vw, 3.5rem); }
    .lead { margin: 0 0 32px; color: var(--muted); }

    .panel {
      padding: 24px;
      border: 1px solid var(--border);
      border-radius: 18px;
      background: rgba(16, 28, 39, .88);
      box-shadow: 0 20px 60px rgba(0, 0, 0, .22);
    }

    .upload-row { display: flex; gap: 12px; align-items: center; flex-wrap: wrap; }
    input[type="file"] { flex: 1; min-width: 240px; color: var(--muted); }

    button {
      border: 0;
      border-radius: 11px;
      padding: 12px 18px;
      font-weight: 750;
      color: #021119;
      background: var(--cyan);
      cursor: pointer;
    }

    button:disabled { opacity: .55; cursor: wait; }
    #message { min-height: 24px; margin: 16px 0 0; color: var(--muted); }
    #message.error { color: var(--red); }

    #results { display: none; margin-top: 22px; }
    .cards { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
    .card { padding: 18px; border: 1px solid var(--border); border-radius: 15px; background: var(--panel); }
    .label { color: var(--muted); font-size: .82rem; text-transform: uppercase; letter-spacing: .08em; }
    .value { margin-top: 8px; font-size: 2rem; font-weight: 800; }
    .info .value { color: var(--green); }
    .warning .value { color: var(--yellow); }
    .error .value, .danger { color: var(--red); }

    .details { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; margin-top: 14px; }
    .threats { margin-top: 14px; }
    h2 { margin: 0 0 14px; font-size: 1rem; }
    ul { margin: 0; padding-left: 20px; color: var(--muted); }
    li + li { margin-top: 7px; }
    .safe { color: var(--green); }
    .threat-item {
      display: grid;
      gap: 8px;
      padding: 14px 0;
      border-top: 1px solid var(--border);
    }
    .threat-item:first-child { border-top: 0; padding-top: 0; }
    .threat-item:last-child { padding-bottom: 0; }
    .threat-heading { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    .badge {
      padding: 4px 8px;
      border: 1px solid rgba(255, 93, 115, .5);
      border-radius: 999px;
      color: var(--red);
      background: rgba(255, 93, 115, .08);
      font-size: .76rem;
      font-weight: 800;
      text-transform: uppercase;
      letter-spacing: .05em;
    }
    .threat-meta { color: var(--muted); font-size: .86rem; }
    .evidence {
      margin: 0;
      padding: 10px 12px;
      overflow-wrap: anywhere;
      border-radius: 9px;
      color: #c7d7e4;
      background: #09141d;
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: .8rem;
    }

    @media (max-width: 760px) {
      main { padding: 30px 0; }
      .cards { grid-template-columns: 1fr 1fr; }
      .details { grid-template-columns: 1fr; }
    }
  </style>
</head>
<body>
  <main>
    <h1>SOC Log Analyzer</h1>
    <p class="lead">Upload a log file to identify event levels, IP activity, brute force, SQL injection, XSS, and path traversal.</p>

    <section class="panel">
      <form id="upload-form">
        <div class="upload-row">
          <input id="log-file" name="file" type="file" accept=".log,.txt" required>
          <button id="submit-button" type="submit">Analyze log</button>
        </div>
      </form>
      <p id="message">Supported formats: .log and .txt, up to 5 MB.</p>
    </section>

    <section id="results">
      <div class="cards">
        <article class="card"><div class="label">Total events</div><div class="value" id="total">0</div></article>
        <article class="card info"><div class="label">Info</div><div class="value" id="info">0</div></article>
        <article class="card warning"><div class="label">Warnings</div><div class="value" id="warning">0</div></article>
        <article class="card error"><div class="label">Errors</div><div class="value" id="error">0</div></article>
      </div>

      <div class="details">
        <article class="card">
          <h2>IP activity</h2>
          <ul id="ip-list"></ul>
        </article>
        <article class="card">
          <h2>Brute-force detection</h2>
          <div id="brute-force"></div>
        </article>
      </div>

      <article class="card threats">
        <h2 id="threat-title">Web attack detections</h2>
        <div id="threat-list"></div>
      </article>
    </section>
  </main>

  <script>
    const form = document.querySelector("#upload-form");
    const fileInput = document.querySelector("#log-file");
    const button = document.querySelector("#submit-button");
    const message = document.querySelector("#message");
    const results = document.querySelector("#results");

    function setText(id, value) {
      document.querySelector(`#${id}`).textContent = value;
    }

    function showAnalysis(payload) {
      const data = payload.analysis;
      setText("total", data.total_events);
      setText("info", data.info);
      setText("warning", data.warning);
      setText("error", data.error);

      const ipList = document.querySelector("#ip-list");
      ipList.replaceChildren();
      const ipEntries = Object.entries(data.ip_activity);

      if (ipEntries.length === 0) {
        const item = document.createElement("li");
        item.textContent = "No IP addresses found";
        ipList.append(item);
      } else {
        for (const [ip, events] of ipEntries) {
          const item = document.createElement("li");
          item.textContent = `${ip} — ${events} event(s)`;
          ipList.append(item);
        }
      }

      const bruteForce = document.querySelector("#brute-force");
      bruteForce.replaceChildren();
      const detections = Object.entries(data.brute_force);

      if (detections.length === 0) {
        bruteForce.textContent = "No brute-force activity detected.";
        bruteForce.className = "safe";
      } else {
        bruteForce.className = "danger";
        for (const [ip, attempts] of detections) {
          const alert = document.createElement("p");
          alert.textContent = `ALERT: ${ip} — ${attempts} failed login attempts`;
          bruteForce.append(alert);
        }
      }

      const threatList = document.querySelector("#threat-list");
      const threatTitle = document.querySelector("#threat-title");
      threatList.replaceChildren();
      threatTitle.textContent = `Web attack detections (${data.threat_count})`;

      if (data.threats.length === 0) {
        threatList.textContent = "No SQL injection, XSS, or path traversal signatures found.";
        threatList.className = "safe";
      } else {
        threatList.className = "";
        for (const threat of data.threats) {
          const item = document.createElement("div");
          item.className = "threat-item";

          const heading = document.createElement("div");
          heading.className = "threat-heading";

          const badge = document.createElement("span");
          badge.className = "badge";
          badge.textContent = threat.type;

          const meta = document.createElement("span");
          meta.className = "threat-meta";
          meta.textContent = `Line ${threat.line_number} · Source: ${threat.source_ip || "unknown"}`;

          const evidence = document.createElement("p");
          evidence.className = "evidence";
          evidence.textContent = threat.evidence;

          heading.append(badge, meta);
          item.append(heading, evidence);
          threatList.append(item);
        }
      }

      message.textContent = `Analysis complete: ${payload.filename}`;
      message.className = "";
      results.style.display = "block";
    }

    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      if (!fileInput.files.length) return;

      button.disabled = true;
      message.textContent = "Analyzing log...";
      message.className = "";

      try {
        const formData = new FormData();
        formData.append("file", fileInput.files[0]);

        const response = await fetch("/api/analyze", {
          method: "POST",
          body: formData,
        });
        const payload = await response.json();

        if (!response.ok) {
          throw new Error(payload.detail || "The log could not be analyzed.");
        }

        showAnalysis(payload);
      } catch (error) {
        message.textContent = error.message;
        message.className = "error";
      } finally {
        button.disabled = false;
      }
    });
  </script>
</body>
</html>
"""
