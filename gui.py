"""
gui.py
Demo dashboard for the ML Network Anomaly Detector.

Usage:
    python gui.py
    Then open http://localhost:5000 in a browser.

Tab 1 — Dashboard: model metrics, figures, robustness table.
         "Train model" button runs train.py and refreshes results.
Tab 2 — Live Demo: run siem_alert.py for any attack type, watch alerts
         appear in real time. "Run attack analysis" streams attack.py output.
"""

import base64
import importlib.util
import json
import os
import queue
import subprocess
import sys
import threading
import time
import webbrowser
from pathlib import Path

from flask import Flask, Response, jsonify, request

BASE_DIR = Path(__file__).parent

# Prefer the venv Python sitting next to this file so subprocesses always have
# joblib/sklearn even when gui.py is launched from a system Python.
_venv_py = BASE_DIR / "venv" / "Scripts" / "python.exe"  # Windows
if not _venv_py.exists():
    _venv_py = BASE_DIR / "venv" / "bin" / "python"  # Linux/macOS
VENV_PYTHON = str(_venv_py) if _venv_py.exists() else sys.executable

RESULTS_DIR = BASE_DIR / "docs" / "results"
MODEL_PATH = BASE_DIR / "model.joblib"

app = Flask(__name__)

# ── background job state ──────────────────────────────────────────────────────

_job_lock = threading.Lock()
_job_queue: "queue.Queue[str | None]" = queue.Queue()
_job_running = False


def _run_script(script: str, *args: str) -> None:
    global _job_running
    cmd = [VENV_PYTHON, "-u", str(BASE_DIR / script), *args]
    try:
        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            cwd=str(BASE_DIR),
            env=env,
        )
        _job_queue.put(f"$ {' '.join(cmd)}")
        for line in proc.stdout:
            _job_queue.put(line.rstrip())
        proc.wait()
        _job_queue.put(f"__EXIT__{proc.returncode}")
    except Exception as exc:
        _job_queue.put(f"ERROR: {exc}")
        _job_queue.put("__EXIT__1")
    finally:
        with _job_lock:
            _job_running = False


# ── routes ────────────────────────────────────────────────────────────────────


@app.get("/")
def index():
    return _HTML


@app.get("/api/status")
def api_status():
    model_exists = MODEL_PATH.exists()
    metrics = None
    robustness = None
    if (RESULTS_DIR / "model_metrics.json").exists():
        metrics = json.loads((RESULTS_DIR / "model_metrics.json").read_text("utf-8"))
    if (RESULTS_DIR / "robustness_metrics.json").exists():
        robustness = json.loads((RESULTS_DIR / "robustness_metrics.json").read_text("utf-8"))
    return jsonify({"model_exists": model_exists, "metrics": metrics, "robustness": robustness})


@app.get("/api/image/<name>")
def api_image(name: str):
    allowed = {"confusion_matrix.png", "model_comparison.png"}
    if name not in allowed:
        return jsonify({"error": "not found"}), 404
    path = RESULTS_DIR / name
    if not path.exists():
        return jsonify({"error": "not generated yet"}), 404
    data = base64.b64encode(path.read_bytes()).decode()
    return jsonify({"data": f"data:image/png;base64,{data}"})


@app.post("/api/run/<script>")
def api_run(script: str):
    allowed = {"train", "attack"}
    if script not in allowed:
        return jsonify({"error": "unknown script"}), 400
    global _job_running
    with _job_lock:
        if _job_running:
            return jsonify({"error": "a job is already running"}), 409
        _job_running = True
    while not _job_queue.empty():
        try:
            _job_queue.get_nowait()
        except queue.Empty:
            break
    t = threading.Thread(target=_run_script, args=(f"{script}.py",), daemon=True)
    t.start()
    return jsonify({"started": True})


@app.get("/api/poll")
def api_poll():
    """Return all queued output lines + running state. Client polls this every 2s."""
    lines = []
    done = False
    exit_code = None
    while True:
        try:
            line = _job_queue.get_nowait()
            if line is not None and line.startswith("__EXIT__"):
                exit_code = int(line.replace("__EXIT__", ""))
                done = True
            else:
                if line is not None:
                    lines.append(line)
        except queue.Empty:
            break
    return jsonify({"lines": lines, "running": _job_running, "done": done, "exit_code": exit_code})


@app.get("/api/job_running")
def api_job_running():
    return jsonify({"running": _job_running})


@app.post("/api/alert")
def api_alert():
    body = request.get_json(silent=True) or {}
    attack_type = body.get("attack_type", "port_scan")
    allowed = {"port_scan", "ddos", "lateral_movement", "normal"}
    if attack_type not in allowed:
        return jsonify({"error": "unknown attack type"}), 400
    result = subprocess.run(
        [VENV_PYTHON, str(BASE_DIR / "siem_alert.py"),
         "--predict-sample", attack_type, "--format", "json"],
        capture_output=True, text=True, cwd=str(BASE_DIR),
    )
    if result.returncode != 0:
        return jsonify({"error": result.stderr or "siem_alert failed"}), 500
    try:
        payload = json.loads(result.stdout)
    except json.JSONDecodeError:
        return jsonify({"error": "invalid JSON from siem_alert"}), 500
    return jsonify(payload)


@app.get("/api/template_compare")
def api_template_compare():
    """Train template model via venv subprocess and return metrics vs our model."""
    try:
        result = subprocess.run(
            [VENV_PYTHON, str(BASE_DIR / "compare_template.py")],
            capture_output=True, text=True, cwd=str(BASE_DIR),
        )
        if result.returncode != 0:
            return jsonify({"error": result.stderr.strip() or "compare_template.py failed"}), 500
        return jsonify(json.loads(result.stdout))
    except Exception as exc:
        return jsonify({"error": str(exc)}), 500


# ── embedded HTML ─────────────────────────────────────────────────────────────

_HTML = """<!DOCTYPE html>
<html lang="sv">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>ML Network Anomaly Detector</title>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link href="https://fonts.googleapis.com/css2?family=JetBrains+Mono:wght@400;500;700&family=Inter:wght@400;500;600;700&display=swap" rel="stylesheet">
<style>
  :root {
    --bg:        #080c18;
    --bg2:       #0d1424;
    --bg3:       #111827;
    --border:    #1e2d44;
    --border2:   #243450;
    --text:      #c8d6e8;
    --text-dim:  #5a7090;
    --green:     #00ff88;
    --green-dim: #00cc6a;
    --green-bg:  rgba(0,255,136,.07);
    --red:       #ff3366;
    --red-dim:   #cc1144;
    --red-bg:    rgba(255,51,102,.07);
    --orange:    #ff8800;
    --orange-bg: rgba(255,136,0,.07);
    --blue:      #4da6ff;
    --blue-bg:   rgba(77,166,255,.07);
    --radius:    10px;
  }
  *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
  html, body { height: 100%; }
  body {
    font-family: 'Inter', sans-serif;
    background: var(--bg);
    color: var(--text);
    min-height: 100vh;
    display: flex;
    flex-direction: column;
  }

  /* ── header ── */
  header {
    display: flex;
    align-items: center;
    gap: 14px;
    padding: 18px 32px;
    border-bottom: 1px solid var(--border);
    background: var(--bg2);
    position: sticky; top: 0; z-index: 100;
  }
  .logo-icon {
    width: 36px; height: 36px;
    background: linear-gradient(135deg, var(--green), #00aaff);
    border-radius: 8px;
    display: flex; align-items: center; justify-content: center;
    font-size: 18px; flex-shrink: 0;
  }
  .logo-text { font-size: 15px; font-weight: 700; color: #fff; letter-spacing: .3px; }
  .logo-sub  { font-size: 11px; color: var(--text-dim); margin-top: 1px; font-family: 'JetBrains Mono', monospace; }
  .header-right { margin-left: auto; display: flex; align-items: center; gap: 10px; }
  .status-pill {
    display: flex; align-items: center; gap: 7px;
    padding: 5px 12px; border-radius: 20px;
    border: 1px solid var(--border);
    font-size: 12px; font-family: 'JetBrains Mono', monospace;
  }
  .status-pill .dot {
    width: 7px; height: 7px; border-radius: 50%;
    background: var(--text-dim);
    transition: background .4s;
  }
  .status-pill.ready .dot  { background: var(--green); box-shadow: 0 0 6px var(--green); }
  .status-pill.missing .dot { background: var(--orange); box-shadow: 0 0 6px var(--orange); }

  /* ── tabs ── */
  .tabs {
    display: flex; gap: 0;
    padding: 0 32px;
    background: var(--bg2);
    border-bottom: 1px solid var(--border);
  }
  .tab-btn {
    padding: 14px 22px;
    background: none; border: none; cursor: pointer;
    font-size: 13px; font-weight: 600;
    color: var(--text-dim);
    border-bottom: 2px solid transparent;
    transition: color .2s, border-color .2s;
    display: flex; align-items: center; gap: 8px;
  }
  .tab-btn:hover { color: var(--text); }
  .tab-btn.active { color: var(--green); border-bottom-color: var(--green); }
  .tab-icon { font-size: 15px; }

  /* ── main ── */
  main { flex: 1; padding: 28px 32px; max-width: 1400px; width: 100%; margin: 0 auto; }
  .tab-panel { display: none; }
  .tab-panel.active { display: block; }

  /* ── section title ── */
  .section-title {
    font-size: 11px; font-weight: 700; letter-spacing: 1.2px;
    text-transform: uppercase; color: var(--text-dim);
    margin-bottom: 14px; margin-top: 28px;
  }
  .section-title:first-child { margin-top: 0; }

  /* ── cards ── */
  .card {
    background: var(--bg2);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 20px 22px;
    transition: border-color .2s;
  }
  .card:hover { border-color: var(--border2); }
  .card-title { font-size: 12px; color: var(--text-dim); margin-bottom: 8px; font-family: 'JetBrains Mono', monospace; }
  .card-value { font-size: 28px; font-weight: 700; font-family: 'JetBrains Mono', monospace; color: #fff; }
  .card-value.green { color: var(--green); }
  .card-value.orange { color: var(--orange); }
  .card-sub { font-size: 11px; color: var(--text-dim); margin-top: 4px; font-family: 'JetBrains Mono', monospace; }

  /* ── grid helpers ── */
  .grid-4 { display: grid; grid-template-columns: repeat(4, 1fr); gap: 14px; }
  .grid-3 { display: grid; grid-template-columns: repeat(3, 1fr); gap: 14px; }
  .grid-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }

  /* ── run button ── */
  .run-btn {
    display: inline-flex; align-items: center; gap: 9px;
    padding: 11px 22px; border-radius: 8px;
    border: 1px solid var(--green);
    background: var(--green-bg);
    color: var(--green);
    font-size: 13px; font-weight: 600; cursor: pointer;
    transition: background .2s, box-shadow .2s;
    font-family: 'Inter', sans-serif;
  }
  .run-btn:hover { background: rgba(0,255,136,.14); box-shadow: 0 0 14px rgba(0,255,136,.15); }
  .run-btn:disabled { opacity: .4; cursor: not-allowed; }
  .run-btn.danger { border-color: var(--red); background: var(--red-bg); color: var(--red); }
  .run-btn.danger:hover { background: rgba(255,51,102,.14); box-shadow: 0 0 14px rgba(255,51,102,.15); }

  /* ── terminal ── */
  .terminal-wrap {
    margin-top: 16px;
    background: #050810;
    border: 1px solid var(--border);
    border-radius: var(--radius);
    overflow: hidden;
  }
  .terminal-bar {
    display: flex; align-items: center; justify-content: space-between;
    padding: 9px 14px;
    background: var(--bg3);
    border-bottom: 1px solid var(--border);
    font-size: 11px; color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
  }
  .terminal-bar .dots { display: flex; gap: 6px; }
  .terminal-bar .dot { width: 10px; height: 10px; border-radius: 50%; }
  .terminal-bar .dot.r { background: #ff5f57; }
  .terminal-bar .dot.y { background: #febc2e; }
  .terminal-bar .dot.g { background: #28c840; }
  .terminal-body {
    padding: 14px 16px;
    font-family: 'JetBrains Mono', monospace;
    font-size: 12px;
    line-height: 1.7;
    color: #a8c0b8;
    height: 320px;
    overflow-y: auto;
    white-space: pre-wrap;
    word-break: break-all;
  }
  .terminal-body .t-green   { color: var(--green); }
  .terminal-body .t-orange  { color: var(--orange); }
  .terminal-body .t-red     { color: var(--red); }
  .terminal-body .t-blue    { color: var(--blue); }
  .terminal-body .t-dim     { color: var(--text-dim); }
  .terminal-body .t-white   { color: #fff; font-weight: 700; }
  .terminal-spinner { display: inline-block; animation: spin 1s linear infinite; }
  @keyframes spin { to { transform: rotate(360deg); } }

  /* ── progress bar ── */
  .progress-wrap { margin-top: 12px; }
  .progress-label { font-size: 11px; color: var(--text-dim); font-family: 'JetBrains Mono', monospace; margin-bottom: 6px; }
  .progress-bar {
    height: 4px; background: var(--border);
    border-radius: 2px; overflow: hidden;
  }
  .progress-fill {
    height: 100%;
    background: linear-gradient(90deg, var(--green), #00aaff);
    border-radius: 2px;
    width: 0%;
    transition: width .3s ease;
  }
  .progress-fill.indeterminate {
    width: 40%;
    animation: slide 1.4s ease-in-out infinite;
  }
  @keyframes slide {
    0%   { transform: translateX(-100%); }
    100% { transform: translateX(350%); }
  }

  /* ── model comparison table ── */
  .model-table { width: 100%; border-collapse: collapse; font-size: 13px; }
  .model-table th {
    text-align: left; padding: 10px 14px;
    font-size: 11px; letter-spacing: .8px; text-transform: uppercase;
    color: var(--text-dim); font-weight: 600;
    border-bottom: 1px solid var(--border);
    font-family: 'JetBrains Mono', monospace;
  }
  .model-table td { padding: 12px 14px; border-bottom: 1px solid var(--border); }
  .model-table tr:last-child td { border-bottom: none; }
  .model-table tr.best td { background: rgba(0,255,136,.04); }
  .badge {
    display: inline-flex; align-items: center; gap: 5px;
    padding: 3px 9px; border-radius: 20px; font-size: 11px; font-weight: 600;
    font-family: 'JetBrains Mono', monospace;
  }
  .badge.green { background: var(--green-bg); color: var(--green); border: 1px solid rgba(0,255,136,.25); }
  .badge.blue  { background: var(--blue-bg);  color: var(--blue);  border: 1px solid rgba(77,166,255,.25); }
  .badge.dim   { background: var(--bg3);      color: var(--text-dim); border: 1px solid var(--border); }

  /* ── robustness bar ── */
  .rob-bar-wrap { display: flex; align-items: center; gap: 10px; }
  .rob-bar-bg { flex: 1; height: 6px; background: var(--border); border-radius: 3px; overflow: hidden; }
  .rob-bar-fill { height: 100%; border-radius: 3px; transition: width .8s ease; }
  .rob-pct { font-family: 'JetBrains Mono', monospace; font-size: 12px; min-width: 40px; text-align: right; }

  /* ── figures ── */
  .figure-card {
    background: var(--bg2); border: 1px solid var(--border);
    border-radius: var(--radius); overflow: hidden;
    display: flex; flex-direction: column; height: 600px;
  }
  .figure-title {
    padding: 12px 16px; font-size: 12px; color: var(--text-dim);
    border-bottom: 1px solid var(--border); font-family: 'JetBrains Mono', monospace;
    flex-shrink: 0;
  }
  .figure-body {
    flex: 1; display: flex; align-items: center; justify-content: center;
    background: #fff; overflow: hidden;
  }
  .figure-img { width: 100%; height: 100%; display: block; object-fit: contain; }
  .figure-placeholder {
    width: 100%; height: 100%; display: flex; align-items: center; justify-content: center;
    color: var(--text-dim); font-size: 13px; font-family: 'JetBrains Mono', monospace;
    background: var(--bg2);
  }

  /* ── alert feed ── */
  .alert-controls {
    display: flex; flex-wrap: wrap; gap: 10px; align-items: center; margin-bottom: 20px;
  }
  .alert-type-btn {
    display: inline-flex; align-items: center; gap: 8px;
    padding: 10px 18px; border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--bg2);
    color: var(--text);
    font-size: 13px; font-weight: 500; cursor: pointer;
    transition: all .2s;
    font-family: 'Inter', sans-serif;
  }
  .alert-type-btn:hover { border-color: var(--border2); background: var(--bg3); }
  .alert-type-btn:disabled { opacity: .4; cursor: not-allowed; }
  .alert-type-btn .btn-icon { font-size: 16px; }
  .alert-type-btn.scan:hover  { border-color: var(--orange); color: var(--orange); }
  .alert-type-btn.ddos:hover  { border-color: var(--red);    color: var(--red); }
  .alert-type-btn.lateral:hover { border-color: #cc44ff; color: #cc44ff; }
  .alert-type-btn.normal-btn:hover { border-color: var(--green); color: var(--green); }
  .step-hint {
    font-size: 11px; color: var(--text-dim);
    font-family: 'JetBrains Mono', monospace;
    padding: 8px 14px; background: var(--bg3);
    border: 1px solid var(--border); border-radius: 6px;
  }

  .alert-feed-wrap {
    display: grid; grid-template-columns: 1fr 1fr; gap: 14px; align-items: start;
  }
  .alert-feed {
    display: flex; flex-direction: column; gap: 10px;
    max-height: 480px; overflow-y: auto;
  }
  .alert-card {
    background: var(--bg3);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 14px 16px;
    animation: slideIn .3s ease;
    position: relative;
    overflow: hidden;
  }
  @keyframes slideIn {
    from { opacity: 0; transform: translateY(-10px); }
    to   { opacity: 1; transform: translateY(0); }
  }
  .alert-card::before {
    content: ''; position: absolute; left: 0; top: 0; bottom: 0;
    width: 3px;
  }
  .alert-card.critical::before { background: var(--red); }
  .alert-card.high::before     { background: var(--orange); }
  .alert-card.normal-card::before { background: var(--green); }
  .alert-card.critical { border-color: rgba(255,51,102,.3); }
  .alert-card.high     { border-color: rgba(255,136,0,.3); }
  .alert-card.normal-card { border-color: rgba(0,255,136,.2); }
  .alert-header { display: flex; align-items: center; gap: 8px; margin-bottom: 8px; }
  .alert-sev {
    font-size: 10px; font-weight: 700; letter-spacing: .8px;
    padding: 2px 8px; border-radius: 4px; text-transform: uppercase;
    font-family: 'JetBrains Mono', monospace;
  }
  .alert-sev.critical { background: var(--red-bg); color: var(--red); }
  .alert-sev.high     { background: var(--orange-bg); color: var(--orange); }
  .alert-sev.suppressed { background: var(--green-bg); color: var(--green); }
  .alert-pred { font-size: 13px; font-weight: 700; margin-left: auto;
                font-family: 'JetBrains Mono', monospace; }
  .alert-pred.attack { color: var(--red); }
  .alert-pred.normal { color: var(--green); }
  .alert-msg  { font-size: 12px; color: var(--text); margin-bottom: 8px; }
  .alert-conf { font-size: 11px; font-family: 'JetBrains Mono', monospace; }
  .conf-bar-wrap { display: flex; align-items: center; gap: 8px; }
  .conf-bar-bg { flex: 1; height: 4px; background: var(--border); border-radius: 2px; overflow: hidden; }
  .conf-bar-fill { height: 100%; border-radius: 2px; transition: width .6s ease .1s; }
  .conf-bar-fill.attack-fill { background: linear-gradient(90deg, var(--orange), var(--red)); }
  .conf-bar-fill.normal-fill { background: var(--green); }
  .conf-val { min-width: 36px; text-align: right; color: var(--text-dim); }
  .alert-features {
    margin-top: 10px;
    display: grid; grid-template-columns: 1fr 1fr;
    gap: 3px 12px;
    font-size: 11px; font-family: 'JetBrains Mono', monospace;
  }
  .feat-row { display: flex; justify-content: space-between; color: var(--text-dim); }
  .feat-row span:last-child { color: var(--text); }
  .alert-time { font-size: 10px; color: var(--text-dim); margin-top: 8px;
                font-family: 'JetBrains Mono', monospace; }
  .feed-empty {
    text-align: center; padding: 40px; color: var(--text-dim);
    font-size: 13px; font-family: 'JetBrains Mono', monospace;
    border: 1px dashed var(--border); border-radius: var(--radius);
  }
  .feed-empty .arrow { font-size: 24px; display: block; margin-bottom: 10px; opacity: .4; }

  /* ── attack panel (right side of tab 2) ── */
  .attack-panel { display: flex; flex-direction: column; gap: 14px; }
  .attack-panel .card-title { margin-bottom: 12px; }
  .attack-step-info {
    font-size: 12px; font-family: 'JetBrains Mono', monospace;
    line-height: 1.8; color: var(--text);
  }
  .attack-step-info .key { color: var(--green); }

  /* ── empty state card ── */
  .empty-card {
    background: var(--bg2); border: 1px dashed var(--border);
    border-radius: var(--radius); padding: 32px;
    text-align: center; color: var(--text-dim); font-size: 13px;
  }

  /* ── divider ── */
  .divider { border: none; border-top: 1px solid var(--border); margin: 24px 0; }

  /* scrollbar */
  ::-webkit-scrollbar { width: 6px; height: 6px; }
  ::-webkit-scrollbar-track { background: var(--bg); }
  ::-webkit-scrollbar-thumb { background: var(--border2); border-radius: 3px; }
</style>
</head>
<body>

<header>
  <div class="logo-icon">🛡</div>
  <div>
    <div class="logo-text">ML Network Anomaly Detector</div>
    <div class="logo-sub">M4K Gang · Chas Academy 2026</div>
  </div>
  <div class="header-right">
    <div class="status-pill" id="modelPill">
      <div class="dot"></div>
      <span id="modelPillText">Laddar…</span>
    </div>
  </div>
</header>

<nav class="tabs">
  <button class="tab-btn active" onclick="switchTab('dashboard', this)">
    <span class="tab-icon">📊</span> Dashboard
  </button>
  <button class="tab-btn" onclick="switchTab('demo', this)">
    <span class="tab-icon">⚡</span> Live Demo
  </button>
</nav>

<main>

  <!-- ════════ TAB 1: DASHBOARD ════════ -->
  <div class="tab-panel active" id="tab-dashboard">

    <div class="section-title">Modellstatus</div>
    <div class="grid-4" id="metricCards">
      <div class="card"><div class="card-title">Vald modell</div><div class="card-value" id="mc-name" style="font-size:18px">—</div></div>
      <div class="card"><div class="card-title">Accuracy</div><div class="card-value green" id="mc-acc">—</div><div class="card-sub">På testdata</div></div>
      <div class="card"><div class="card-title">F1 (attack)</div><div class="card-value green" id="mc-f1">—</div><div class="card-sub">Precision/recall-balans</div></div>
      <div class="card"><div class="card-title">Recall (attack)</div><div class="card-value" id="mc-recall">—</div><div class="card-sub">Andel attacker hittade</div></div>
    </div>

    <div style="margin-top:20px; display:flex; align-items:center; gap:14px; flex-wrap:wrap;">
      <button class="run-btn" id="trainBtn" onclick="runScript('train')">
        <span>▶</span> Träna modell
      </button>
      <span style="font-size:12px; color:var(--text-dim); font-family:'JetBrains Mono',monospace;" id="trainHint">
        Kör train.py — jämför 3 modeller och sparar bästa
      </span>
    </div>

    <div class="terminal-wrap" id="terminalWrap" style="display:none">
      <div class="terminal-bar">
        <div class="dots"><div class="dot r"></div><div class="dot y"></div><div class="dot g"></div></div>
        <span id="termLabel">train.py</span>
        <span id="termStatus"></span>
      </div>
      <div class="terminal-body" id="termBody"></div>
    </div>
    <div class="progress-wrap" id="progressWrap" style="display:none">
      <div class="progress-label" id="progressLabel">Tränar modeller…</div>
      <div class="progress-bar"><div class="progress-fill indeterminate" id="progressFill"></div></div>
    </div>

    <hr class="divider">

    <div class="section-title">Modelljämförelse</div>
    <div class="card" style="padding:0; overflow:hidden;">
      <table class="model-table" id="modelTable">
        <thead>
          <tr>
            <th>Modell</th>
            <th>Accuracy</th>
            <th>Precision</th>
            <th>Recall</th>
            <th>F1</th>
            <th>CV F1</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody id="modelTableBody">
          <tr><td colspan="7" style="text-align:center;padding:24px;color:var(--text-dim);font-family:'JetBrains Mono',monospace;">Kör train.py för att se resultat</td></tr>
        </tbody>
      </table>
    </div>

    <div class="section-title" style="margin-top:24px">Adversarial robusthet</div>
    <div class="card" id="robCard">
      <div style="color:var(--text-dim);font-size:13px;font-family:'JetBrains Mono',monospace;">Kör train.py + attack.py för att se robusthetssiffror</div>
    </div>

    <div class="section-title" style="margin-top:24px">Figurer</div>
    <div class="grid-2">
      <div class="figure-card">
        <div class="figure-title">confusion_matrix.png</div>
        <div class="figure-body" id="figCM"><div class="figure-placeholder">Ej genererad ännu</div></div>
      </div>
      <div class="figure-card">
        <div class="figure-title">model_comparison.png</div>
        <div class="figure-body" id="figMC"><div class="figure-placeholder">Ej genererad ännu</div></div>
      </div>
    </div>

    <div class="section-title" style="margin-top:24px">Template vs Vår modell</div>
    <div class="card" id="tplCompareCard">
      <div style="display:flex;align-items:center;gap:10px">
        <button class="run-btn" id="tplCompareBtn" onclick="loadTemplateCompare()" style="padding:8px 18px;font-size:13px">
          Jämför mot lärarens template
        </button>
        <span id="tplCompareStatus" style="font-size:12px;color:var(--text-dim);font-family:'JetBrains Mono',monospace"></span>
      </div>
      <div id="tplCompareResult" style="margin-top:16px;display:none">
        <table style="width:100%;border-collapse:collapse" id="tplTable">
          <thead>
            <tr>
              <th style="text-align:left;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Metric</th>
              <th style="text-align:center;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Template (lärarens)</th>
              <th style="text-align:center;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Vår modell</th>
              <th style="text-align:center;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Förbättring</th>
            </tr>
          </thead>
          <tbody id="tplTableBody"></tbody>
        </table>
        <div id="tplMeta" style="margin-top:14px;display:flex;gap:20px"></div>
      </div>
    </div>

  </div>

  <!-- ════════ TAB 2: LIVE DEMO ════════ -->
  <div class="tab-panel" id="tab-demo">

    <div class="alert-feed-wrap">

      <!-- LEFT: alert feed + controls -->
      <div>
        <div class="section-title" style="margin-top:0">Steg 1 — Klassificera ett flöde</div>
        <div class="alert-controls">
          <button class="alert-type-btn scan"    onclick="sendAlert('port_scan')"        id="btn-port_scan">        <span class="btn-icon">🔍</span> Port Scan</button>
          <button class="alert-type-btn ddos"    onclick="sendAlert('ddos')"             id="btn-ddos">             <span class="btn-icon">💥</span> DDoS</button>
          <button class="alert-type-btn lateral" onclick="sendAlert('lateral_movement')" id="btn-lateral_movement"> <span class="btn-icon">🕵</span> Lateral</button>
          <button class="alert-type-btn normal-btn" onclick="sendAlert('normal')"        id="btn-normal">           <span class="btn-icon">✅</span> Normal</button>
        </div>
        <div class="step-hint">
          Tryck på en knapp → modellen klassificerar flödet → alert visas nedan
        </div>

        <div style="margin-top:16px;" id="alertFeedContainer">
          <div class="feed-empty" id="feedEmpty">
            <span class="arrow">↑</span>
            Tryck på ett flöde ovan för att se en alert
          </div>
          <div class="alert-feed" id="alertFeed" style="display:none"></div>
        </div>
      </div>

      <!-- RIGHT: attack analysis -->
      <div class="attack-panel">
        <div class="section-title" style="margin-top:0">Steg 2 — Adversarial robusthetsanalys</div>

        <div class="card">
          <div class="card-title">attack.py — Robusthetstest</div>
          <div class="attack-step-info">
            Kör fyra steg mot den tränade modellen:<br>
            <span class="key">1.</span> Enkel evasion-demo (flippar efter 5 steg)<br>
            <span class="key">2.</span> Per-feature test (ingen enskild feature räcker)<br>
            <span class="key">3.</span> Kombinerad perturbation (flippar vid 47,5 %)<br>
            <span class="key">4.</span> Modelljämförelse (LR 40 % · RF 47,5 % · GB 49 %)
          </div>
          <div style="margin-top:14px;">
            <button class="run-btn danger" id="attackBtn" onclick="runScript('attack')">
              <span>⚔</span> Kör attack.py (~2 min)
            </button>
          </div>
          <div class="progress-wrap" id="attackProgressWrap" style="display:none; margin-top:12px;">
            <div class="progress-label" id="attackProgressLabel">Analyserar robusthet…</div>
            <div class="progress-bar"><div class="progress-fill indeterminate" id="attackProgressFill"></div></div>
          </div>
        </div>

        <div class="terminal-wrap" id="attackTerminalWrap" style="display:none">
          <div class="terminal-bar">
            <div class="dots"><div class="dot r"></div><div class="dot y"></div><div class="dot g"></div></div>
            <span>attack.py</span>
            <span id="attackTermStatus"></span>
          </div>
          <div class="terminal-body" id="attackTermBody"></div>
        </div>

        <div class="card" id="robSummaryCard" style="display:none">
          <div class="card-title">Robusthetsresultat</div>
          <div id="robSummaryContent"></div>
        </div>
      </div>

    </div>
  </div>

</main>

<script>
// ── tab switching ─────────────────────────────────────────────────────────────
function switchTab(name, el) {
  document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.remove('active'));
  document.getElementById('tab-' + name).classList.add('active');
  if (el) el.classList.add('active');
}

// ── utils ─────────────────────────────────────────────────────────────────────
const fmt = v => (v * 100).toFixed(1) + '%';
const fmtN = (v, d=4) => typeof v === 'number' ? v.toFixed(d) : v;

function colorClass(v) {
  if (v >= 0.93) return 'green';
  if (v >= 0.85) return 'orange';
  return 'red';
}

function termColor(line) {
  if (line.startsWith('===') || line.startsWith('---'))
    return `<span class="t-white">${esc(line)}</span>`;
  if (line.includes('ERROR') || line.includes('error'))
    return `<span class="t-red">${esc(line)}</span>`;
  if (line.includes('ATTACK') || line.includes('Evasion') || line.includes('NECESSARY'))
    return `<span class="t-orange">${esc(line)}</span>`;
  if (line.includes('NORMAL') || line.includes('Model saved') || line.includes('Metrics saved') || line.includes('Figures saved'))
    return `<span class="t-green">${esc(line)}</span>`;
  if (line.includes('Best') || line.includes('accuracy') || line.includes('F1') || line.includes('precision'))
    return `<span class="t-blue">${esc(line)}</span>`;
  if (line.includes('Takeaway') || line.includes('Interpretation') || line.includes('Robustness'))
    return `<span class="t-green">${esc(line)}</span>`;
  return `<span>${esc(line)}</span>`;
}

function esc(s) {
  return s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
}

// ── load status ───────────────────────────────────────────────────────────────
async function loadStatus() {
  try {
    const r = await fetch('/api/status');
    const d = await r.json();
    updateModelPill(d.model_exists);
    if (d.metrics) updateDashboard(d.metrics);
    if (d.robustness) updateRobustness(d.robustness);
    loadImages();
  } catch(e) { console.error(e); }
}

function updateModelPill(exists) {
  const pill = document.getElementById('modelPill');
  const txt  = document.getElementById('modelPillText');
  pill.className = 'status-pill ' + (exists ? 'ready' : 'missing');
  txt.textContent = exists ? 'model.joblib klar' : 'model.joblib saknas';
}

function updateDashboard(m) {
  const best = m.models[0];
  document.getElementById('mc-name').textContent   = best.name;
  document.getElementById('mc-acc').textContent    = fmt(best.test_accuracy);
  document.getElementById('mc-acc').className      = 'card-value ' + colorClass(best.test_accuracy);
  document.getElementById('mc-f1').textContent     = fmt(best.test_f1);
  document.getElementById('mc-f1').className       = 'card-value ' + colorClass(best.test_f1);
  document.getElementById('mc-recall').textContent = fmt(best.recall);
  document.getElementById('mc-recall').className   = 'card-value ' + colorClass(best.recall);

  const tbody = document.getElementById('modelTableBody');
  tbody.innerHTML = m.models.map((mod, i) => `
    <tr class="${i===0?'best':''}">
      <td style="font-weight:600">${esc(mod.name)}</td>
      <td><span class="badge ${colorClass(mod.test_accuracy)==='green'?'green':colorClass(mod.test_accuracy)==='orange'?'':''}"
               style="${colorClass(mod.test_accuracy)==='orange'?'background:var(--orange-bg);color:var(--orange);border:1px solid rgba(255,136,0,.25)':''}">
        ${fmt(mod.test_accuracy)}</span></td>
      <td style="font-family:'JetBrains Mono',monospace">${fmt(mod.precision)}</td>
      <td style="font-family:'JetBrains Mono',monospace">${fmt(mod.recall)}</td>
      <td style="font-family:'JetBrains Mono',monospace">${fmt(mod.test_f1)}</td>
      <td style="font-family:'JetBrains Mono',monospace">${fmt(mod.cv_f1)}</td>
      <td>${i===0
        ? '<span class="badge green">✓ Vald</span>'
        : '<span class="badge dim">Jämförd</span>'}</td>
    </tr>`).join('');
}

function updateRobustness(r) {
  const rob = document.getElementById('robCard');
  if (!r.models || r.models.length === 0) return;
  const flipVals = r.models.map(m => m.flip_percent_toward_normal).filter(v => v != null);
  const minFlip = flipVals.length ? Math.min(...flipVals) : null;
  const maxFlip = flipVals.length ? Math.max(...flipVals) : null;
  const rows = r.models.map(m => {
    const pct = m.flip_percent_toward_normal;
    const hue = pct == null ? 0 : Math.round((pct / 100) * 120);
    const color = pct == null ? 'var(--text-dim)' : `hsl(${hue},90%,55%)`;
    const barW = pct == null ? 0 : (pct / 100 * 100);
    let tag = '';
    if (pct != null && minFlip != null) {
      if (pct === minFlip) tag = '⚠ Lättast att lura';
      else if (pct === maxFlip) tag = '✓ Svårast att lura';
    }
    return `
      <tr>
        <td style="padding:10px 14px;font-weight:600">${esc(m.name)}</td>
        <td style="padding:10px 14px;font-family:'JetBrains Mono',monospace">${fmt(m.test_accuracy)}</td>
        <td style="padding:10px 14px;width:240px">
          <div class="rob-bar-wrap">
            <div class="rob-bar-bg">
              <div class="rob-bar-fill" style="width:${barW}%;background:${color}"></div>
            </div>
            <span class="rob-pct" style="color:${color}">${pct != null ? pct.toFixed(1)+'%' : '—'}</span>
          </div>
        </td>
        <td style="padding:10px 14px;font-size:11px;color:var(--text-dim);font-family:'JetBrains Mono',monospace">
          ${pct != null ? tag : '—'}
        </td>
      </tr>`;
  }).join('');

  const necessary = r.combined && r.combined.necessary ? r.combined.necessary.join(', ') : '—';
  const flip = r.combined && r.combined.flip_pct ? r.combined.flip_pct + ' %' : '—';

  rob.innerHTML = `
    <div style="display:grid;grid-template-columns:1fr 1fr;gap:20px;align-items:start">
      <div>
        <div class="card-title">Flip-punkt per modell (% draget mot normalt)</div>
        <table style="width:100%;border-collapse:collapse">
          <thead>
            <tr>
              <th style="text-align:left;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Modell</th>
              <th style="text-align:left;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Accuracy</th>
              <th style="text-align:left;padding:8px 14px;font-size:11px;color:var(--text-dim);border-bottom:1px solid var(--border)">Flippar vid</th>
              <th style="padding:8px 14px;border-bottom:1px solid var(--border)"></th>
            </tr>
          </thead>
          <tbody>${rows}</tbody>
        </table>
      </div>
      <div style="display:flex;flex-direction:column;gap:12px">
        <div class="card" style="padding:16px 18px">
          <div class="card-title">Kombinerad flip-punkt (Random Forest)</div>
          <div class="card-value orange" style="font-size:32px">${flip}</div>
          <div class="card-sub">0 % = ren attack · 100 % = helt normalt flöde</div>
        </div>
        <div class="card" style="padding:16px 18px">
          <div class="card-title">Nödvändiga features vid flip</div>
          <div style="font-family:'JetBrains Mono',monospace;font-size:13px;color:var(--green);margin-top:6px">${esc(necessary)}</div>
          <div class="card-sub" style="margin-top:6px">Dessa features bär attacken — ångra dem och modellen flippar tillbaka</div>
        </div>
      </div>
    </div>`;
}

async function loadImages() {
  for (const [key, elId] of [['confusion_matrix.png','figCM'],['model_comparison.png','figMC']]) {
    try {
      const r = await fetch('/api/image/' + key);
      const d = await r.json();
      if (d.data) {
        document.getElementById(elId).innerHTML =
          `<img class="figure-img" src="${d.data}" alt="${key}">`;
      }
    } catch(e) {}
  }
}

// ── run script (train / attack) — polling approach ────────────────────────────
let _pollTimer = null;
let _currentScript = null;

async function runScript(script) {
  const chk = await fetch('/api/job_running');
  const { running } = await chk.json();
  if (running) return;

  const isDash   = script === 'train';
  const termWrap = document.getElementById(isDash ? 'terminalWrap'      : 'attackTerminalWrap');
  const termBody = document.getElementById(isDash ? 'termBody'           : 'attackTermBody');
  const progWrap = document.getElementById(isDash ? 'progressWrap'      : 'attackProgressWrap');
  const btn      = document.getElementById(isDash ? 'trainBtn'           : 'attackBtn');

  termWrap.style.display = 'block';
  progWrap.style.display = 'block';
  termBody.innerHTML     = '';
  termBody.innerHTML     = `<div class="t-dim">Startar ${script}.py…</div>`;
  btn.disabled           = true;
  _currentScript         = script;

  const resp = await fetch('/api/run/' + script, { method: 'POST' });
  if (!resp.ok) {
    const err = await resp.json().catch(() => ({error: 'HTTP ' + resp.status}));
    const div = document.createElement('div');
    div.innerHTML = termColor('ERROR: ' + (err.error || 'Kunde inte starta jobbet'));
    termBody.appendChild(div);
    btn.disabled = false;
    progWrap.style.display = 'none';
    return;
  }

  // poll every 2 s — no SSE, no timeout issues
  if (_pollTimer) clearInterval(_pollTimer);
  _pollTimer = setInterval(async () => {
    try {
      const r = await fetch('/api/poll');
      const d = await r.json();
      d.lines.forEach(line => {
        const div = document.createElement('div');
        div.innerHTML = termColor(line);
        termBody.appendChild(div);
      });
      if (d.lines.length) termBody.scrollTop = termBody.scrollHeight;
      if (d.done) {
        clearInterval(_pollTimer);
        finishRun(script, d.exit_code ?? 0);
      }
    } catch(e) { /* server busy, retry next tick */ }
  }, 2000);
}

function finishRun(script, code) {
  const isDash = script === 'train';
  const progWrap = document.getElementById(isDash ? 'progressWrap' : 'attackProgressWrap');
  const btn      = document.getElementById(isDash ? 'trainBtn'     : 'attackBtn');
  const label    = document.getElementById(isDash ? 'progressLabel': 'attackProgressLabel');
  const fill     = document.getElementById(isDash ? 'progressFill' : 'attackProgressFill');

  fill.classList.remove('indeterminate');
  fill.style.width = code === 0 ? '100%' : '100%';
  fill.style.background = code === 0 ? 'var(--green)' : 'var(--red)';
  label.textContent = code === 0
    ? (isDash ? '✓ Träning klar' : '✓ Analys klar')
    : '✗ Något gick fel';
  btn.disabled = false;

  if (code === 0) {
    setTimeout(() => { progWrap.style.display = 'none'; }, 2500);
    if (isDash) {
      setTimeout(() => loadStatus(), 500);
    } else {
      showRobSummary();
    }
  }
}

function showRobSummary() {
  fetch('/api/status').then(r => r.json()).then(d => {
    if (!d.robustness) return;
    updateRobustness(d.robustness);
    const card = document.getElementById('robSummaryCard');
    const r = d.robustness;
    if (!r.models) return;
    const rows = r.models.map(m => {
      const pct = m.flip_percent_toward_normal;
      const color = pct == null ? 'var(--text-dim)' : pct < 45 ? 'var(--red)' : pct > 47 ? 'var(--green)' : 'var(--orange)';
      return `<div style="display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid var(--border);font-family:'JetBrains Mono',monospace;font-size:12px">
        <span>${esc(m.name)}</span>
        <span style="color:${color}">${pct != null ? pct.toFixed(1)+' %' : '—'}</span>
      </div>`;
    }).join('');
    card.querySelector('#robSummaryContent').innerHTML = rows +
      `<div style="margin-top:12px;font-size:11px;color:var(--text-dim);font-family:'JetBrains Mono',monospace">
        Lägre % = lättare att lura. Accuracy ≠ robusthet.
      </div>`;
    card.style.display = 'block';
  });
}

// ── alerts ────────────────────────────────────────────────────────────────────
const ALERT_BTNS = ['port_scan','ddos','lateral_movement','normal'];

function setAlertBtns(disabled) {
  ALERT_BTNS.forEach(t => {
    const id = t === 'lateral_movement' ? 'btn-lateral_movement' : `btn-${t}`;
    document.getElementById(id).disabled = disabled;
  });
}

async function sendAlert(attackType) {
  setAlertBtns(true);
  try {
    const r = await fetch('/api/alert', {
      method: 'POST',
      headers: {'Content-Type':'application/json'},
      body: JSON.stringify({attack_type: attackType})
    });
    if (!r.ok) {
      const err = await r.json().catch(() => ({error: 'HTTP ' + r.status}));
      renderError(err.error || 'Okänt fel från servern');
      return;
    }
    const data = await r.json();
    renderAlert(data, attackType);
  } catch(e) {
    renderError('Kan inte nå servern — kör python gui.py och ladda om sidan');
    console.error(e);
  } finally {
    setAlertBtns(false);
  }
}

function renderError(msg) {
  const feed  = document.getElementById('alertFeed');
  const empty = document.getElementById('feedEmpty');
  empty.style.display = 'none';
  feed.style.display  = 'flex';
  const card = document.createElement('div');
  card.className = 'alert-card critical';
  card.innerHTML = `<div class="alert-header"><span class="alert-sev critical">FEL</span></div>
    <div class="alert-msg" style="color:var(--red)">${esc(msg)}</div>`;
  feed.insertBefore(card, feed.firstChild);
}

function renderAlert(data, attackType) {
  const feed  = document.getElementById('alertFeed');
  const empty = document.getElementById('feedEmpty');
  empty.style.display = 'none';
  feed.style.display  = 'flex';

  const isNormal    = !data.prediction || data.prediction === 'NORMAL';
  const isSuppr     = isNormal;
  const sev         = isNormal ? 'suppressed' : (data.severity || 'high');
  const cardClass   = isNormal ? 'normal-card' : sev;
  const predClass   = isNormal ? 'normal' : 'attack';
  const predText    = isNormal ? 'NORMAL' : 'ATTACK';
  const conf        = isNormal
    ? (1 - (data.attack_probability || 0))
    : (data.confidence || 0);
  const barClass    = isNormal ? 'normal-fill' : 'attack-fill';
  const msg         = isNormal
    ? 'Flödet klassificerades som normal trafik — ingen alert skickad'
    : (data.message || 'ML model flagged suspicious network flow');
  const sevLabel    = isNormal ? 'SUPPRIMERAT' : sev.toUpperCase();

  const featEntries = data.features
    ? Object.entries(data.features)
        .filter(([k]) => k !== 'attack_type')
        .slice(0, 6)
        .map(([k, v]) => `<div class="feat-row"><span>${esc(k)}</span><span>${typeof v==='number'?v.toFixed(2):v}</span></div>`)
        .join('')
    : '';

  const now = new Date().toLocaleTimeString('sv-SE');

  const card = document.createElement('div');
  card.className = `alert-card ${cardClass}`;
  card.innerHTML = `
    <div class="alert-header">
      <span class="alert-sev ${sev}">${sevLabel}</span>
      <span class="alert-pred ${predClass}">${predText}</span>
    </div>
    <div class="alert-msg">${esc(msg)}</div>
    <div class="alert-conf">
      <div class="conf-bar-wrap">
        <span style="color:var(--text-dim);min-width:70px">Confidence</span>
        <div class="conf-bar-bg">
          <div class="conf-bar-fill ${barClass}" style="width:0%" data-target="${conf*100}"></div>
        </div>
        <span class="conf-val">${(conf*100).toFixed(0)}%</span>
      </div>
    </div>
    ${featEntries ? `<div class="alert-features">${featEntries}</div>` : ''}
    <div class="alert-time">${now} · ${attackType.replace('_',' ')}</div>`;

  feed.insertBefore(card, feed.firstChild);

  // animate confidence bar
  requestAnimationFrame(() => {
    requestAnimationFrame(() => {
      const bar = card.querySelector('.conf-bar-fill');
      if (bar) bar.style.width = bar.dataset.target + '%';
    });
  });

  // keep max 10 alerts
  while (feed.children.length > 10) feed.removeChild(feed.lastChild);
}

// ── template comparison ───────────────────────────────────────────────────────
async function loadTemplateCompare() {
  const btn    = document.getElementById('tplCompareBtn');
  const status = document.getElementById('tplCompareStatus');
  const result = document.getElementById('tplCompareResult');
  btn.disabled = true;
  status.textContent = 'Tränar template-modell…';
  try {
    const r = await fetch('/api/template_compare');
    const d = await r.json();
    if (!d.template) { status.textContent = 'Fel: kunde inte hämta data'; btn.disabled = false; return; }

    const tpl = d.template;
    const our = d.ours;

    const metrics = [
      { label: 'Accuracy',  tKey: 'accuracy',  oKey: 'accuracy'  },
      { label: 'Precision', tKey: 'precision', oKey: 'precision' },
      { label: 'Recall',    tKey: 'recall',    oKey: 'recall'    },
      { label: 'F1-score',  tKey: 'f1',        oKey: 'f1'        },
    ];

    const templatePerfect = tpl.accuracy >= 1.0 && tpl.f1 >= 1.0;
    document.getElementById('tplTableBody').innerHTML = metrics.map(m => {
      const tVal = tpl[m.tKey];
      const oVal = our ? our[m.oKey] : null;
      let diffStr;
      if (templatePerfect) {
        diffStr = `<span style="color:var(--orange);font-family:'JetBrains Mono',monospace;font-size:11px">trivial data</span>`;
      } else {
        const diff = oVal != null ? oVal - tVal : null;
        diffStr = diff != null
          ? `<span style="color:${diff >= 0 ? 'var(--green)' : 'var(--red)'};font-family:'JetBrains Mono',monospace">
               ${diff >= 0 ? '+' : ''}${(diff * 100).toFixed(1)} pp
             </span>`
          : '<span style="color:var(--text-dim)">—</span>';
      }
      return `<tr>
        <td style="padding:10px 14px;font-weight:600">${esc(m.label)}</td>
        <td style="text-align:center;padding:10px 14px;font-family:'JetBrains Mono',monospace;color:var(--text-dim)">${(tVal*100).toFixed(1)}%</td>
        <td style="text-align:center;padding:10px 14px;font-family:'JetBrains Mono',monospace;color:var(--green)">${oVal != null ? (oVal*100).toFixed(1)+'%' : '—'}</td>
        <td style="text-align:center;padding:10px 14px">${diffStr}</td>
      </tr>`;
    }).join('');

    document.getElementById('tplMeta').innerHTML = `
      <div class="card" style="padding:12px 16px;flex:1">
        <div class="card-title" style="font-size:11px">Template (lärarens startpunkt)</div>
        <div style="font-family:'JetBrains Mono',monospace;font-size:12px;margin-top:6px;color:var(--text-dim)">
          ${tpl.n_features} features · ${tpl.n_models_compared} modell · ingen hyperparameter-tuning
        </div>
      </div>
      <div class="card" style="padding:12px 16px;flex:1">
        <div class="card-title" style="font-size:11px">Vår modell</div>
        <div style="font-family:'JetBrains Mono',monospace;font-size:12px;margin-top:6px;color:var(--green)">
          ${our ? our.n_features : '10'} features · ${our ? our.n_models_compared : '3'} modeller · GridSearchCV 5-fold
        </div>
      </div>
      <div class="card" style="padding:12px 16px;flex:2;border-color:rgba(255,136,0,.3);background:var(--orange-bg)">
        <div class="card-title" style="font-size:11px;color:var(--orange)">Varför visar template 100%?</div>
        <div style="font-size:12px;margin-top:6px;color:var(--text-dim);line-height:1.6">
          Template-datan saknar brus och överlappning — modellen memorerar den trivialt.
          Vår data är avsiktligt svårare med Gaussiskt brus och överlappande klasser,
          vilket ger realistisk prestanda. <strong style="color:var(--text)">96% på hård data &gt; 100% på leksaksdata.</strong>
        </div>
      </div>`;

    result.style.display = 'block';
    status.textContent = 'Klar';
  } catch(e) {
    status.textContent = 'Fel: ' + e.message;
    console.error(e);
  } finally {
    btn.disabled = false;
  }
}

// ── init ─────────────────────────────────────────────────────────────────────
loadStatus();
setInterval(loadStatus, 15000);
</script>
</body>
</html>"""

if __name__ == "__main__":
    print("=== ML Network Anomaly Detector — GUI ===")
    print(f"Python:  {sys.executable}")
    print(f"Workdir: {BASE_DIR}")
    print()
    print("Öppnar http://localhost:5000 ...")
    threading.Timer(1.2, lambda: webbrowser.open("http://localhost:5000")).start()
    app.run(host="0.0.0.0", port=5000, debug=False, threaded=True)
