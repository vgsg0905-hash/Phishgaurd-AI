# PhishGuard AI
Detect. Investigate. Neutralize. Local, explainable phishing email analyzer.

## Run (Python 3.10+)
    python -m venv .venv
    source .venv/bin/activate      # Windows: .venv\Scripts\activate
    pip install -r requirements.txt
    python app.py                  # open http://127.0.0.1:5000
    python -m pytest               # tests

Charts load Chart.js from a CDN, so they need internet. Analysis works offline.

## API
POST /api/analyze, /api/analyze-url; GET /api/dashboard, /api/intel, /api/history, /api/history/<id>, /api/report/<id>?format=pdf|json|csv, /api/health; PATCH and DELETE /api/history/<id>.

## Scoring
Category caps are in risk_engine.WEIGHTS. 0-19 Low, 20-39 Guarded, 40-59 Medium, 60-79 High, 80-100 Critical.

## Limits
Rule-based only: no ML model or LLM. No external reputation, domain age or malware scanning. SPF/DKIM/DMARC are read from headers, which can be forged, not re-verified. No login: keep it on localhost.
