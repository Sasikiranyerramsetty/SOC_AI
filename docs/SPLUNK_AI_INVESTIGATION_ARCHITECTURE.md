# Splunk + AI Investigation Engine Architecture

This document explains the architecture of the Autonomous SOC AI backend, with emphasis on how Splunk alerts are received, enriched with raw Splunk logs, investigated by the AI engine, stored in MongoDB, and exposed through API/dashboard endpoints.

It is written as a technical architecture note that can be shared with another engineer or SOC analyst.

---

## 1. Executive summary

The system is a FastAPI-based SOC investigation backend.

At a high level:

1. Splunk detects suspicious activity using saved searches / alerts.
2. Splunk sends an alert webhook to the FastAPI backend.
3. The backend normalizes the Splunk payload and stores the alert in MongoDB Atlas.
4. The backend stores any alert/result payload as alert log evidence.
5. A background AI investigation starts automatically.
6. The AI investigation engine pulls:
   - the stored alert,
   - stored alert logs,
   - rule-specific knowledge-base data,
   - extra raw context logs from the Splunk Management API.
7. The prompt builder creates a structured investigation prompt.
8. Gemini returns a JSON investigation candidate.
9. A deterministic SOC verdict validator reconciles the candidate with raw evidence and authorization policy.
10. The final result is validated, saved to MongoDB, and copied back onto the alert.
11. The dashboard and APIs display verdict, confidence, evidence, recommendations, mitigations, validation audit data, and analytics.

The design separates HTTP routing, business logic, repository/database access, Splunk enrichment, prompt construction, and LLM execution into separate modules.

---

## 2. Runtime components

| Component | Role |
|---|---|
| Splunk Enterprise | Runs detections/saved searches and sends webhook alerts. Also stores raw logs. |
| Splunk Web | Human UI for Splunk, currently separate from the management API. |
| Splunk Management API | REST API used by the backend to search for raw context logs. Usually port `8089`. |
| FastAPI backend | Main SOC AI service. Receives webhooks, manages investigations, serves APIs/dashboard. |
| MongoDB Atlas | Persistent storage for alerts, alert logs, investigations, and knowledge base documents. |
| Gemini | LLM used to generate structured SOC investigation results. |
| SOC verdict validator | Deterministic policy layer that decides the final stored verdict and preserves the AI verdict for audit. |
| Dashboard frontend | Static HTML/CSS/JS served by FastAPI at `/dashboard`. |
| ngrok | Public tunnel used so Splunk can reach the local FastAPI webhook during testing. |

---

## 3. High-level architecture

```mermaid
flowchart LR
    A[Splunk Saved Search / Alert] -->|Webhook POST| B[FastAPI Webhook API]
    B --> C[SplunkWebhookService]
    C --> D[(MongoDB Atlas: alerts)]
    C --> E[(MongoDB Atlas: alert_logs)]
    C -->|Background task| F[AIInvestigationService]

    F --> D
    F --> E
    F --> G[(MongoDB Atlas: knowledgebase)]
    F --> H[SplunkSearchService]
    H -->|REST login/search/jobs/results| I[Splunk Management API]
    I -->|Raw context events| H
    H --> F

    F --> J[PromptBuilderService]
    J --> K[GeminiClient]
    K -->|JSON investigation candidate| F
    F --> O[SOCVerdictValidator]
    O -->|Final verdict + audit fields| F
    F --> L[(MongoDB Atlas: investigations)]
    F -->|verdict/confidence/status| D

    M[Dashboard / API Consumers] --> N[FastAPI REST APIs]
    N --> D
    N --> E
    N --> L
    N --> G
```

---

## 4. Deployment/network view

Typical local testing setup:

```mermaid
flowchart TB
    subgraph SplunkLaptop[Splunk laptop]
        S1[Splunk Web UI<br/>port 8002]
        S2[Splunk Management API<br/>port 8089]
        S3[Saved searches / alerts]
        S4[Indexed raw logs]
    end

    subgraph AppLaptop[SOC_AI laptop]
        U[Uvicorn / FastAPI<br/>0.0.0.0:8000]
        F[Dashboard<br/>/dashboard]
        V[Python .venv]
    end

    subgraph Cloud[External services]
        M[(MongoDB Atlas)]
        G[Gemini API]
        N[ngrok public URL]
    end

    S3 -->|Webhook POST via ngrok| N
    N --> U
    U -->|MongoDB driver| M
    U -->|Gemini SDK/API| G
    U -->|HTTPS REST search| S2
    S2 --> S4
    F --> U
```

Important network notes:

- Splunk Web UI and Splunk Management API are different services.
- Splunk Web may run on `8002`.
- Splunk Management API usually runs on `8089`.
- The backend must use the Management API URL in `SPLUNK_HOST`, for example:

```text
SPLUNK_HOST=https://DESKTOP-CF4MRJ9:8089
```

The hostname is preferable to a changing laptop IP when static IP is not available.

---

## 5. Main code map

| File/module | Responsibility |
|---|---|
| `app/main.py` | Creates FastAPI app, CORS, logging, routers, health endpoint, dashboard static hosting, root webhook alias. |
| `app/api/webhook.py` | Receives Splunk webhooks, parses JSON/form payloads, normalizes Splunk alert formats. |
| `app/api/alerts.py` | Alert CRUD/listing and alert-log save/read endpoints. |
| `app/api/investigation.py` | Manual investigation trigger and investigation retrieval endpoints. |
| `app/api/analytics.py` | True-positive / false-positive / needs-more-data analytics. |
| `app/api/knowledge_base.py` | Rule-specific mitigation and knowledge-base endpoints. |
| `app/schemas/splunk_alert.py` | Pydantic schema for normalized Splunk alert requests. |
| `app/services/splunk_webhook_service.py` | Main webhook business workflow: validate rule, save alert/logs, dedupe, queue investigation. |
| `app/services/ai_investigation_service.py` | Orchestrates the AI investigation workflow. |
| `app/services/soc_verdict_validator.py` | Applies deterministic SOC policy so the LLM cannot silently save the final verdict alone. |
| `app/services/splunk_search_service.py` | Authenticates to Splunk and retrieves raw context logs through the Management API. |
| `app/services/prompt_builder_service.py` | Builds the structured prompt sent to Gemini. |
| `app/services/llm/gemini_client.py` | Sends prompt to Gemini and parses JSON response. |
| `app/repositories/*.py` | MongoDB collection access layers. |
| `app/config/database.py` | Thread-safe MongoDB Atlas singleton connection manager. |
| `app/frontend/*` | Static cyberpunk SOC dashboard. |

---

## 6. Splunk webhook ingestion flow

Canonical webhook endpoint:

```http
POST /api/v1/webhook/splunk
```

Compatibility endpoint:

```http
POST /
```

The root POST alias exists because during testing Splunk/ngrok was posting to `/`. Internally, it delegates to the same webhook handler.

### 6.1 Payload parsing

`app/api/webhook.py` supports:

- JSON webhooks.
- Form-encoded webhooks.
- Form payloads where a single field named `payload` contains JSON.
- Native app payloads:

```json
{
  "rule_id": "WEB-SQLI-001",
  "severity": "high",
  "splunk_sid": "optional",
  "source": "Splunk",
  "raw_alert": {
    "src_ip": "115.246.193.101",
    "attack_type": "SQL Injection Attempt"
  }
}
```

- Common Splunk webhook payloads:

```json
{
  "sid": "scheduler__...",
  "search_name": "WEB-SQLI-001 | SQL Injection Attempt",
  "result": {
    "src_ip": "115.246.193.101",
    "severity": "high"
  }
}
```

### 6.2 Rule ID extraction

The webhook API attempts to find a detection rule ID from:

- `rule_id`
- `detection_rule_id`
- `rule`
- `result.rule_id`
- `result.detection_rule_id`
- `result.rule`
- `search_name`
- `savedsearch_name`
- `alert_name`

It uses a pattern like:

```text
WEB-SQLI-001
WEB-DIR-001
```

If no rule ID can be found, the API returns `422` with a helpful error.

### 6.3 Normalized request schema

After parsing, the system creates a `SplunkAlertRequest`:

```python
rule_id: str
severity: str
splunk_sid: Optional[str]
source: str = "Splunk"
raw_alert: Dict[str, Any]
```

Extra fields are forbidden at this normalized layer, keeping the internal ingestion contract stable.

---

## 7. Webhook business workflow

Implemented in:

```text
app/services/splunk_webhook_service.py
```

Workflow:

```mermaid
sequenceDiagram
    participant Splunk
    participant API as Webhook API
    participant Service as SplunkWebhookService
    participant KB as KnowledgeBaseRepository
    participant Alerts as AlertRepository
    participant Logs as AlertLogsRepository
    participant AI as AIInvestigationService

    Splunk->>API: POST alert webhook
    API->>API: Parse + normalize payload
    API->>Service: process_alert(SplunkAlertRequest)
    Service->>KB: Validate rule_id exists
    Service->>Service: Build dedupe key
    Service->>Alerts: Check existing dedupe key
    Service->>Alerts: Create alert document
    Service->>Service: Extract events from raw_alert/events
    Service->>Logs: Save alert logs
    Service->>Alerts: Update log_count
    Service->>AI: Queue background investigation
    Service-->>API: AlertResponse
    API-->>Splunk: 200 OK
```

### 7.1 Dedupe logic

Splunk can send duplicate webhook events, especially when:

- alert action retries occur,
- saved search is configured per-result,
- ngrok/proxy retries occur,
- Splunk shows one triggered alert but sends multiple POSTs.

The backend builds a stable `dedupe_key` using:

- Splunk SID,
- rule ID,
- detection ID / rule ID,
- source IP,
- destination IP,
- URI or unique path count,
- `_time` or timestamp.

If an alert with the same `dedupe_key` already exists, the backend returns the existing `alert_id` instead of creating a duplicate.

---

## 8. MongoDB storage model

MongoDB access is centralized through:

```text
app/config/database.py
```

The app uses a thread-safe `DatabaseManager` singleton. Repositories obtain collections through this manager rather than creating their own Mongo clients.

### 8.1 Collections

#### `alerts`

Stores one normalized alert.

Important fields:

```json
{
  "alert_id": "uuid",
  "rule_id": "WEB-SQLI-001",
  "severity": "high",
  "source": "Splunk",
  "status": "Open",
  "analysis_status": "Completed",
  "splunk_sid": "scheduler__...",
  "raw_alert": {},
  "dedupe_key": "sha256...",
  "log_count": 1,
  "investigation_id": "uuid",
  "verdict": "True Positive",
  "confidence_score": 95,
  "confidence_level": "High",
  "created_at": "datetime",
  "updated_at": "datetime"
}
```

Indexes include:

- `alert_id` unique index,
- `rule_id`,
- `dedupe_key`,
- `status`,
- `analysis_status`,
- `created_at`.

#### `alert_logs`

Stores log evidence associated with alerts.

Webhook-provided events are saved here. If Splunk webhook only sends an aggregated alert row, this collection may contain summary fields but not the original `_raw` event.

Important fields:

```json
{
  "alert_id": "uuid",
  "event_id": "uuid",
  "_time": "1786024800",
  "src_ip": "115.246.193.101",
  "attack_type": "SQL Injection Attempt",
  "raw_log": {},
  "created_at": "datetime"
}
```

#### `investigations`

Stores completed AI investigation results.

Important fields:

```json
{
  "investigation_id": "uuid",
  "alert_id": "uuid",
  "rule_id": "WEB-SQLI-001",
  "summary": "Investigation summary...",
  "verdict": "True Positive",
  "confidence_score": 95,
  "confidence_level": "High",
  "mitre_attack": [],
  "attack_chain": [],
  "evidence": [],
  "business_impact": "...",
  "recommended_actions": [],
  "next_steps": [],
  "raw_llm_response": {},
  "status": "Completed",
  "created_at": "datetime"
}
```

Indexes include:

- `investigation_id` unique index,
- `alert_id`,
- `rule_id`,
- `created_at`,
- `status`,
- `confidence_score`.

#### Knowledge base collection

The collection name is supplied by:

```text
KNOWLEDGE_BASE_COLLECTION
```

It stores detection-rule intelligence for each `rule_id`.

The prompt builder includes selected sections such as:

- `rule_metadata`
- `dashboard`
- `ai_context`
- `llm_context`
- `mitre_attack`
- `attack_description`
- `attack_objective`
- `attacker_behavior`
- `attack_timeline`
- `indicators_of_compromise`
- `true_positive_indicators`
- `false_positive_indicators`
- `confidence_rules`
- `investigation_steps`
- `business_impact`
- `recommended_mitigations`
- `response_actions`
- `incident_response_playbook`

---

## 9. AI investigation workflow

Implemented in:

```text
app/services/ai_investigation_service.py
```

The investigation engine is used in two ways:

1. Automatically, after webhook alert ingestion.
2. Manually, through:

```http
POST /api/v1/investigations/{alert_id}
```

### 9.1 Investigation sequence

```mermaid
sequenceDiagram
    participant AI as AIInvestigationService
    participant Alerts as AlertRepository
    participant Logs as AlertLogsRepository
    participant KB as KnowledgeBaseRepository
    participant Splunk as SplunkSearchService
    participant Prompt as PromptBuilderService
    participant Gemini as GeminiClient
    participant Validator as SOCVerdictValidator
    participant Inv as InvestigationRepository

    AI->>Alerts: Load alert by alert_id
    AI->>KB: Load knowledge base by rule_id
    AI->>Logs: Load stored alert logs
    AI->>Splunk: Retrieve raw context logs
    Splunk-->>AI: List of raw Splunk events
    AI->>Prompt: Build structured prompt
    Prompt-->>AI: Prompt text
    AI->>Gemini: generate_json(prompt)
    Gemini-->>AI: JSON investigation candidate
    AI->>Validator: Reconcile AI verdict with raw evidence
    Validator-->>AI: Final verdict + validation audit
    AI->>AI: Validate required fields
    AI->>Inv: Store investigation
    AI->>Alerts: Update alert with verdict/confidence/investigation_id
```

### 9.2 Required LLM response fields

The AI response must include:

```text
summary
confidence_score
confidence_level
verdict
mitre_attack
attack_chain
evidence
business_impact
recommended_actions
next_steps
```

If any required field is missing, the investigation fails validation.

---

## 10. Splunk raw-log enrichment

Implemented in:

```text
app/services/splunk_search_service.py
```

This service retrieves supplementary raw context logs from Splunk through the Splunk Management API.

It is intentionally best-effort:

- If Splunk is unavailable, investigation still proceeds.
- If authentication fails, investigation still proceeds.
- If the search returns zero events, investigation still proceeds.
- Failures are logged, but they do not crash the webhook request.

This design keeps alert ingestion reliable even if Splunk context enrichment is temporarily degraded.

### 10.1 Splunk configuration

Expected `.env` variables:

```text
SPLUNK_HOST=https://<splunk-hostname>:8089
SPLUNK_USERNAME=<username>
SPLUNK_PASSWORD=<password>
SPLUNK_VERIFY_SSL=false
# Optional: path to the CA certificate/bundle used to verify a self-signed Splunk certificate.
# SPLUNK_CA_BUNDLE=C:\\path\\to\\splunk-ca.pem

# Pin a model that supports structured JSON; fail over on capacity/retirement errors.
GEMINI_MODEL=gemini-3.1-flash-lite
GEMINI_FALLBACK_MODELS=gemini-flash-lite-latest
SPLUNK_SEARCH_TIMEOUT=60
SPLUNK_DEFAULT_LIMIT=200
```

Do not use the Splunk Web UI port here. The backend must talk to the Management API.

### 10.2 Authentication/search flow

The service performs:

1. `POST /services/auth/login`
2. `POST /services/search/jobs`
3. Poll `GET /services/search/jobs/{sid}`
4. Fetch `GET /services/search/jobs/{sid}/results`

### 10.3 Search query construction

The search is scoped to the alert's timestamp plus a buffer:

- 10 minutes before alert time,
- 5 minutes after alert time.

If the alert has `_time`, that is preferred. Epoch timestamps are supported.

The query uses useful pivot fields from the alert, such as:

- source IP,
- destination IP,
- host,
- user,
- URI,
- request,
- URL.

### 10.4 Raw-text fallback

Some logs, especially basic Nginx access logs, may not have extracted fields like `src_ip`.

Example raw Nginx event:

```text
115.246.193.101 - - [06/Aug/2026:14:00:48 +0000] "GET /product.php?id=1'/**/OR/**/'1'='1 HTTP/1.1" 404 10438 "-" "curl/8.20.0"
```

In this case, Splunk may not have a parsed field named `src_ip`; the IP exists only in `_raw`.

The search service now handles this by searching common aliases and the raw literal:

```spl
search index=*
(
  src_ip="115.246.193.101"
  OR src="115.246.193.101"
  OR clientip="115.246.193.101"
  OR c_ip="115.246.193.101"
  OR ip="115.246.193.101"
  OR remote_addr="115.246.193.101"
  OR "115.246.193.101"
)
earliest=<epoch>
latest=<epoch>
| sort -_time
| head 200
```

This was important for SQL injection analysis because the original SQLi evidence existed in raw Nginx logs, not in parsed Splunk fields.

---

## 11. Prompt construction

Implemented in:

```text
app/services/prompt_builder_service.py
```

The prompt contains these major sections:

1. System role
2. Investigation objective
3. Alert information
4. Context logs retrieved from Splunk
5. Raw log events saved from webhook payload
6. Knowledge base rule information
7. Required JSON response schema

Context log formatting includes fields such as:

- `_time`
- `host`
- `source`
- `sourcetype`
- source IP aliases
- destination IP
- URI / URL / request
- method
- status
- user-agent
- `_raw` as `Raw Event`

The `_raw` inclusion is critical because raw HTTP payloads often contain the actual attack evidence:

- SQL injection payloads,
- directory brute-force paths,
- user-agent strings,
- HTTP method and response code,
- raw request line.

---

## 12. Gemini investigation engine

The Gemini client is responsible for sending the prompt and receiving a JSON object. In the production safety model, this JSON is treated as an investigation candidate, not as unquestioned final truth.

The orchestration service then:

1. runs deterministic SOC verdict validation,
2. validates the required response fields,
3. stores the result in `investigations`,
4. updates the parent alert with:
   - `analysis_status`,
   - `investigation_id`,
   - `verdict`,
   - `confidence_score`,
   - `confidence_level`,
   - AI/policy audit fields when present.

Possible verdict examples:

```text
True Positive
False Positive
Needs More Data
Needs Analyst Review
```

`Needs More Data` means the AI did not receive enough evidence to confidently classify the alert. It should not happen if raw evidence is available and successfully passed into the prompt.

### 12.1 Permanent verdict safety layer

Implemented in:

```text
app/services/soc_verdict_validator.py
```

This layer prevents real-time investigations from blindly trusting the LLM's verdict.

The validator:

- preserves the model's original verdict and confidence under `ai_verdict`, `ai_confidence_score`, and `ai_confidence_level`;
- computes a deterministic policy verdict under `policy_verdict`, `policy_confidence_score`, and `policy_confidence_level`;
- saves `soc_validation.reasons` and `soc_validation.features` so the decision is auditable;
- sets `guardrail_adjusted=true` when the final verdict differs from the model verdict;
- treats observed attack behavior as `True Positive` even when it is blocked, unsuccessful, or generated by an authorized simulation;
- stores authorization/simulation context separately as the activity disposition, because authorization changes response handling rather than detection accuracy;
- allows `False Positive` only when no attack behavior is established and strong benign evidence explains why the detection condition was not actually met;
- returns `Needs More Data` when no raw evidence is available;
- returns `Needs Analyst Review` when there is suspicious or incomplete evidence but not enough certainty for a final TP/FP decision.

This means the LLM can still write useful summaries and recommended actions, but the final stored classification is controlled by SOC policy. If the AI makes a wrong high-confidence prediction, the validator either corrects it or prevents a conclusive verdict.

---

## 13. Analytics semantics

Implemented in:

```text
app/api/analytics.py
```

Analytics are calculated from stored investigations and alerts.

The endpoint:

```http
GET /api/v1/analytics/verdict-stats
```

returns:

```json
{
  "total_investigations": 2,
  "raw_investigation_count": 4,
  "unique_alert_count": 2,
  "classified_count": 1,
  "true_positive_count": 1,
  "false_positive_count": 0,
  "needs_more_data_count": 1,
  "needs_review_count": 0,
  "unknown_count": 0,
  "true_positive_rate": 50.0,
  "classified_true_positive_rate": 100.0,
  "false_positive_rate": 0.0,
  "needs_more_data_rate": 50.0,
  "needs_review_rate": 0.0
}
```

### 13.1 True positive rate

The main `true_positive_rate` means:

```text
true_positive_count / unique_alert_count
```

This means `Needs More Data` and `Needs Analyst Review` lower the TP coverage rate instead of being hidden.

### 13.2 Classified true positive rate

`classified_true_positive_rate` means:

```text
true_positive_count / (true_positive_count + false_positive_count)
```

This is useful when measuring only conclusive TP/FP decisions.

### 13.3 Deduplicated analytics

During testing, one logical Splunk alert can produce multiple investigation records.

To avoid inflated stats, analytics groups investigations by logical alert outcome using:

- rule ID,
- source IP,
- destination IP,
- attack type/name,
- dedupe key,
- Splunk SID,
- alert ID fallback.

The newest investigation in each group is used.

---

## 14. REST API surface

### Health/status

```http
GET /
GET /health
GET /dashboard
GET /static/styles.css
GET /static/app.js
```

### Webhook

```http
POST /api/v1/webhook/splunk
GET  /api/v1/webhook/health
POST /
```

### Alerts

```http
POST /api/v1/alerts
GET  /api/v1/alerts
GET  /api/v1/alerts/{alert_id}
POST /api/v1/alerts/{alert_id}/logs
GET  /api/v1/alerts/{alert_id}/logs
```

### Investigations

```http
POST /api/v1/investigations/{alert_id}
GET  /api/v1/investigations/
GET  /api/v1/investigations/{alert_id}
GET  /api/v1/investigations/id/{investigation_id}
```

### Analytics

```http
GET /api/v1/analytics/true-positive-rate
GET /api/v1/analytics/verdict-stats
```

### Knowledge base / mitigations

```http
GET /api/v1/knowledge-base/{rule_id}/mitigations
```

---

## 15. Dashboard architecture

The dashboard is a static frontend served by FastAPI:

```text
app/frontend/index.html
app/frontend/styles.css
app/frontend/app.js
```

It calls the backend APIs directly from the browser.

Key dashboard data sources:

| Dashboard element | API |
|---|---|
| Backend status | `GET /health` |
| Triggered alerts table | `GET /api/v1/alerts?limit=15` |
| Investigation detail | `GET /api/v1/investigations/{alert_id}` |
| True positive coverage | `GET /api/v1/analytics/verdict-stats` |
| Mitigation guidance | `GET /api/v1/knowledge-base/{rule_id}/mitigations` |

Performance mode is enabled by default:

- heavy FX disabled,
- animation disabled unless FX toggle is enabled,
- auto-refresh off by default,
- limited alert rows by default.

---

## 16. Error handling and resilience

### Webhook failures

| Failure | Behavior |
|---|---|
| Invalid body | `422` JSON error |
| Missing rule ID | `422` JSON error with hint |
| Unknown detection rule | `404` |
| Mongo write failure | `500` |
| Duplicate webhook | `200`, existing `alert_id` returned |

### Investigation failures

| Failure | Behavior |
|---|---|
| Alert not found | `404` on manual API |
| Knowledge base rule not found | `404` on manual API |
| Gemini invalid response | `422` on manual API |
| Gemini/API failure | `500` on manual API |
| Splunk context unavailable | Investigation continues with available data |

### Splunk context enrichment failure

Splunk context retrieval is intentionally non-fatal.

If raw context logs cannot be retrieved, Gemini still receives:

- alert document,
- stored webhook log evidence,
- knowledge-base context.

However, if the original payload is too aggregated and raw Splunk logs are not retrieved, the AI may correctly return:

```text
Needs More Data
```

---

## 17. Security considerations

1. Do not hard-code Splunk or Mongo credentials in code.
2. Keep secrets in `.env`.
3. Do not print `.env` contents in logs or screenshots.
4. `SPLUNK_VERIFY_SSL=false` is acceptable for local lab/self-signed Splunk testing, but production should use valid TLS and set verification to true.
5. ngrok URLs are public; keep webhook validation strict.
6. Dedupe prevents accidental duplicate processing, but it is not authentication.
7. For production, add a shared webhook secret or HMAC signature verification.
8. Limit Splunk search scope to avoid broad, expensive searches.
9. Keep prompt context capped to avoid sending excessive log volume to the LLM.
10. Treat LLM verdicts as analyst assistance, not final autonomous enforcement.

---

## 18. Operational flow for a new alert

When a new Splunk alert fires:

1. Splunk sends a webhook to FastAPI.
2. FastAPI logs the incoming request and parses the payload.
3. The rule ID is extracted and validated against the knowledge base.
4. Alert is saved in MongoDB.
5. Alert log/event payload is saved in MongoDB.
6. Background investigation starts.
7. The investigation engine loads alert, stored logs, and KB rule.
8. The engine asks Splunk for raw events around the alert time.
9. Raw events are added to the prompt as context.
10. Gemini returns a structured investigation result.
11. The result is saved in `investigations`.
12. The alert is updated with final status/verdict/confidence.
13. Dashboard/API reflect the new result.

---

## 19. Example: why SQLi originally returned “Needs More Data”

The SQL injection alert originally contained only summarized fields:

```json
{
  "src_ip": "115.246.193.101",
  "attempts": "1",
  "detection_id": "WEB-SQLI-001",
  "severity": "high",
  "attack_type": "SQL Injection Attempt",
  "raw_log": {}
}
```

The raw Nginx event existed in Splunk, but not as parsed `src_ip`.

It existed as `_raw`:

```text
115.246.193.101 - - [06/Aug/2026:14:00:48 +0000] "GET /product.php?id=1'/**/OR/**/'1'='1 HTTP/1.1" 404 10438 "-" "curl/8.20.0"
```

The old context search used:

```spl
src_ip="115.246.193.101"
```

That returned zero events.

The fixed search includes raw text fallback:

```spl
(src_ip="115.246.193.101" OR src="115.246.193.101" OR clientip="115.246.193.101" OR c_ip="115.246.193.101" OR ip="115.246.193.101" OR remote_addr="115.246.193.101" OR "115.246.193.101")
```

After this fix, the AI receives the actual SQLi payload and can confidently classify the alert.

---

## 20. Current architecture strengths

- Clear separation between API, service, repository, Splunk, prompt, and LLM layers.
- Webhook response is fast because AI investigation runs in the background.
- MongoDB persistence gives an auditable trail of alerts and investigations.
- Rule-specific knowledge base improves investigation consistency.
- Splunk raw-log enrichment makes the AI analysis evidence-backed.
- Dedupe prevents duplicate webhook deliveries from creating duplicate alerts.
- Analytics distinguish true positives, false positives, and needs-more-data outcomes.
- Dashboard gives a single operator view of alerts, verdicts, evidence, and mitigations.

---

## 21. Recommended next improvements

1. Add webhook authentication, such as shared secret or HMAC signature.
2. Move background investigations to a durable queue for production, such as Celery/RQ/Arq.
3. Add retry policy for Splunk searches.
4. Store retrieved Splunk context logs back into Mongo for auditability.
5. Add a “re-investigate” endpoint that marks old investigation results superseded.
6. Add search/query observability to show exactly what SPL was used for each investigation.
7. Add source-type-specific field mappings for Nginx, Apache, Windows, firewall, and EDR logs.
8. Add analyst feedback labels to improve future confidence calibration.
9. Add RBAC/auth for dashboard and APIs.
10. Add structured deployment docs for local lab vs production.
