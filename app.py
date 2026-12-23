"""Small, dependency-free API failure diagnosis prototype."""
from __future__ import annotations

import json
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any


SECRET_KEYS = re.compile(r"(authorization|token|password|secret|api[_-]?key|cookie)", re.I)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")


def redact(value: Any) -> Any:
    if isinstance(value, dict):
        return {k: "[REDACTED]" if SECRET_KEYS.search(str(k)) else redact(v) for k, v in value.items()}
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, str):
        return BEARER.sub("Bearer [REDACTED]", value)
    return value


def diagnose(case: dict[str, Any]) -> dict[str, Any]:
    req = case.get("request", {})
    resp = case.get("response", {})
    metrics = case.get("metrics", {})
    status = resp.get("status")
    msg = str(resp.get("error", ""))
    latency = resp.get("latency_ms")
    docs = case.get("documentation", [])
    if isinstance(docs, str):
        docs = [docs]

    if status == 401:
        category, cause = "authentication", "Missing, expired, or invalid credentials"
        checks = ["Check whether the request includes the required authentication header.", "Confirm credential validity and required authentication scheme using your normal authorized process."]
    elif status == 403:
        category, cause = "authorization", "The identity may lack permission for this operation"
        checks = ["Check the documented permissions required by this endpoint.", "Ask an authorized service owner to verify the caller's access."]
    elif status in (400, 422):
        category, cause = "validation", "A request field, format, or required parameter may be invalid"
        checks = ["Compare the request fields and types with the endpoint documentation.", "Inspect the response validation details and identify the first rejected field."]
    elif status == 429:
        category, cause = "rate_limit", "The request may have exceeded an endpoint or account limit"
        checks = ["Check documented rate limits and any Retry-After response header.", "Compare request volume with the limit window; retry only according to documented guidance."]
    elif "timeout" in msg.lower() or (isinstance(latency, (int, float)) and latency >= 5000):
        category, cause = "timeout", "The request exceeded its time budget; a slow endpoint or dependency may be involved"
        checks = ["Compare this request's latency with the endpoint baseline and nearby requests.", "Check dependency and server metrics for the same endpoint and time window."]
    elif isinstance(status, int) and status >= 500:
        category, cause = "server_error", "The API server or a downstream dependency may have failed"
        checks = ["Check server and dependency error rates for the endpoint and timestamp.", "Share the correlation ID and timestamp with the service owner if escalation is needed."]
    else:
        category, cause = "unknown", "Available evidence does not identify a failure category"
        checks = ["Collect the status code, timestamp, endpoint, error message, and correlation ID.", "Compare the case with endpoint documentation and metrics before drawing a conclusion."]

    evidence = []
    if status is not None:
        evidence.append({"source": "response.status", "detail": f"HTTP status {status} supports category {category}."})
    if msg:
        evidence.append({"source": "response.error", "detail": msg})
    if latency is not None:
        evidence.append({"source": "response.latency_ms", "detail": f"Observed latency: {latency} ms."})
    metric_detail = []
    for key in ("error_rate", "p95_latency_ms", "request_count", "dependency_status"):
        if key in metrics:
            metric_detail.append(f"{key}={metrics[key]}")
    if metric_detail:
        evidence.append({"source": "metrics", "detail": "; ".join(metric_detail)})
    matching_docs = [d for d in docs if any(term in str(d).lower() for term in (str(status), category.replace("_", " "), cause.split()[0].lower()))]
    for i, d in enumerate(matching_docs[:3], 1):
        evidence.append({"source": f"documentation[{i}]", "detail": str(d)[:500]})

    labels = {
        "authentication": ("Authentication failure", "The API could not verify the identity making the request. A credential may be missing, invalid, expired, or sent in an unsupported format."),
        "authorization": ("Authorization failure", "The caller may be identified but may not have permission for this endpoint or operation."),
        "validation": ("Request validation failure", "The API rejected part of the request because a required value may be missing or a field, type, or format may not match the endpoint contract."),
        "rate_limit": ("Rate limit exceeded", "The caller may have sent more requests than allowed within the API limit window."),
        "timeout": ("Timeout / slow response", "The request did not complete within its time budget. The endpoint or a downstream dependency may be slow."),
        "server_error": ("Server-side failure", "The server returned a 5xx response. The server itself or a downstream dependency may have failed."),
        "unknown": ("Unclassified failure", "The supplied fields do not match a reliable classification rule. More request or response details are needed."),
    }
    if category == "unknown":
        rule = "No recognized status, timeout message, or latency threshold was present."
    elif status == 401:
        rule = "HTTP 401 usually means the request was not authenticated."
    elif status == 403:
        rule = "HTTP 403 usually means the request was understood but access was denied."
    elif status in (400, 422):
        rule = f"HTTP {status} commonly indicates a request that failed validation."
    elif status == 429:
        rule = "HTTP 429 is the standard signal that a request rate limit may have been exceeded."
    elif category == "timeout" and "timeout" in msg.lower():
        rule = "The supplied error message explicitly mentions a timeout."
    elif category == "timeout":
        rule = "Observed latency is at least 5,000 ms, the prototype's configured timeout signal."
    else:
        rule = f"HTTP {status} is in the 5xx range, which indicates a server-side response."
    confidence = "low" if category == "unknown" else ("medium-high" if metric_detail and matching_docs else "medium")
    confidence_reason = ("The available fields did not trigger a supported classification rule." if category == "unknown"
                         else "A category-specific response signal is supported by endpoint metrics and matching documentation." if metric_detail and matching_docs
                         else "The category-specific response signal is present, but independent corroboration from metrics or matching documentation is incomplete.")
    signals = []
    if status is not None:
        status_meaning = ("authentication response" if status == 401 else "authorization/access-denied response" if status == 403
                          else "rate-limit response" if status == 429 else "request-validation response" if status in (400, 422)
                          else "server-side error range" if isinstance(status, int) and status >= 500
                          else "client/request error range" if isinstance(status, int) and status >= 400 else "response status supplied")
        signals.append({"source": "HTTP status", "detail": f"{status}: {status_meaning}."})
    if msg:
        signals.append({"source": "Error message", "detail": msg})
    if latency is not None:
        signals.append({"source": "Request latency", "detail": f"{latency} ms"})
    for key in ("error_rate", "p95_latency_ms", "request_count", "dependency_status"):
        if key in metrics:
            signals.append({"source": "Endpoint metric", "detail": f"{key}: {metrics[key]}"})
    missing = []
    if not case.get("timestamp"):
        missing.append("Timestamp: needed to align the failure with nearby metrics.")
    if not req.get("endpoint"):
        missing.append("Endpoint: needed to match endpoint-specific logs, metrics, and documentation.")
    if not metric_detail:
        missing.append("Time-aligned endpoint metrics: needed to see whether traffic, latency, or errors changed around the failure.")
    if not matching_docs:
        missing.append("Matching documentation excerpt: needed to verify endpoint rules, limits, or error meaning.")
    return redact({
        "classification": category,
        "classification_details": {"label": labels[category][0], "meaning": labels[category][1], "rule_applied": rule,
                                    "signals_used": signals, "confidence": confidence, "confidence_reason": confidence_reason,
                                    "interpretation_limit": "This identifies a likely failure class. It does not prove the underlying root cause."},
        "ranked_diagnoses": [{"rank": 1, "cause": cause, "confidence": confidence, "confidence_reason": confidence_reason, "supporting_evidence": evidence,
                              "contradictory_evidence": [], "note": "This is a probable cause, not a confirmed root cause."}],
        "verification_steps": checks,
        "information_needed": missing,
        "case_summary": {"method": req.get("method"), "endpoint": req.get("endpoint"), "status": status,
                         "timestamp": case.get("timestamp"), "correlation_id": case.get("correlation_id")}
    })


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path == "/health":
            return self.send_json(200, {"status": "ok", "service": "api-failure-diagnosis"})
        if self.path in ("/", "/index.html"):
            page = '''<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>API Failure Diagnosis Assistant</title><style>
body{font:16px system-ui,sans-serif;max-width:900px;margin:40px auto;padding:0 20px;color:#17212b;background:#f5f7fa}h1{margin-bottom:6px}p{color:#465565}.card{background:white;padding:22px;border:1px solid #d9e0e7;border-radius:10px;margin:18px 0}input,button{font:inherit}button{background:#1769aa;color:white;border:0;border-radius:6px;padding:10px 16px;cursor:pointer}button:disabled{opacity:.55}pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#101820;color:#e6edf3;padding:18px;border-radius:8px;min-height:100px}#status{min-height:1.5em}.error{color:#b42318}.hint{font-size:.9em}</style></head><body>
<h1>API Failure Diagnosis Assistant</h1><p>Choose a failure-case JSON file to get a probable diagnosis and verification steps.</p>
<section class="card"><label for="file"><b>Failure case JSON</b></label><p class="hint">Use one of the supplied examples in the examples folder, or choose your own JSON file.</p><input id="file" type="file" accept=".json,application/json"><p><button id="run">Diagnose case</button></p><div id="status" role="status"></div></section>
<section class="card"><h2>Diagnosis result</h2><pre id="result">Your result will appear here.</pre></section>
<script>const file=document.querySelector('#file'),button=document.querySelector('#run'),status=document.querySelector('#status'),result=document.querySelector('#result');button.onclick=async()=>{status.className='';if(!file.files.length){status.textContent='Choose a JSON file first.';status.className='error';return}button.disabled=true;status.textContent='Reading and diagnosing…';try{const data=JSON.parse(await file.files[0].text());const res=await fetch('/diagnose',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(data)});const body=await res.json();if(!res.ok)throw new Error(body.error||'Diagnosis request failed');result.textContent=JSON.stringify(body,null,2);status.textContent='Diagnosis complete. Review the evidence and uncertainty below.'}catch(e){status.textContent='Could not diagnose: '+e.message;status.className='error';result.textContent=''}finally{button.disabled=false}};</script></body></html>'''.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)
            return
        self.send_json(404, {"error": "Not found"})

    def do_POST(self):
        if self.path != "/diagnose":
            return self.send_json(404, {"error": "Use POST /diagnose"})
        try:
            data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))))
            if not isinstance(data, dict):
                raise ValueError("JSON body must be an object")
            self.send_json(200, diagnose(data))
        except (json.JSONDecodeError, ValueError) as exc:
            self.send_json(400, {"error": str(exc)})

    def send_json(self, code, body):
        raw = json.dumps(body, indent=2).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


if __name__ == "__main__":
    print("Diagnosis API listening on http://127.0.0.1:8000")
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
