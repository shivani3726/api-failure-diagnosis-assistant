# API Failure Diagnosis Assistant

A dependency-free prototype that accepts a failure case and returns a classified, evidence-backed probable diagnosis plus safe verification steps. It listens only on localhost and does not change APIs or attempt recovery.

## Use the web page

Open `index.html` in a browser. Choose a JSON file from `examples/` and click **Diagnose case**. The page processes the selected file locally in the browser; it does not upload the file to a remote server.

## Optional API

Requires Python 3. Run from this folder:

```bash
python app.py
```

Then POST a JSON file to `http://127.0.0.1:8000/diagnose`. For example:

```bash
curl -X POST http://127.0.0.1:8000/diagnose -H "Content-Type: application/json" --data-binary @examples/rate_limit.json
```

`GET /health` checks that the API is running.

## Deployment outline

The browser page gives a detailed classification view: category meaning, rule used, signals, likely cause, evidence, confidence rationale, evidence gaps, and verification steps. It is static and can be deployed by uploading `index.html` to a static host such as GitHub Pages, Netlify, or an internal web server. Include the `examples/` folder if you want to keep the sample JSON files alongside it. The selected JSON is processed in the browser and is not sent to the host. For a backend API deployment, configure the host to run `python app.py` and change the server bind address to the host-provided interface and port. Before exposing the API publicly, add authentication, HTTPS at the hosting layer, request size limits, logging controls, process management, and review data retention and redaction. The prototype has not been hardened for public API traffic.

## Input format

The request body may include `timestamp`, `correlation_id`, `request` (method, endpoint, headers, payload metadata), `response` (status, error, latency_ms), `metrics` (error_rate, p95_latency_ms, request_count, dependency_status), and `documentation` (text or a list of excerpts).

## How diagnosis works

The current version uses transparent rules for 401, 403, 400/422, 429, timeouts/high latency, and 5xx errors. It records supplied response and metric evidence and includes documentation excerpts whose text matches the status/category/cause. Missing timestamp, endpoint, metrics, or matching documentation is called out. Causes remain probable; this prototype does not claim a confirmed root cause. Rules and matching are intentionally simple and should be evaluated before wider use.

## Redaction and limitations

Known secret-like keys (authorization, token, password, secret, API key, cookie) and Bearer tokens are masked in the returned report. Do not send real credentials or sensitive payloads to this prototype. It has no persistent storage, authentication, advanced time-series correlation, document retrieval index, or production hardening. Contradictory-evidence analysis and reviewer feedback are not yet implemented.

## Examples

Five sample inputs are in `examples/`: authentication, validation 4xx, server 5xx, timeout, and rate limiting. They are synthetic and intended for demonstration, not proof of real-world accuracy.
