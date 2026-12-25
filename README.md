<div align="center">

<img src="assets/threatiq_logo.png" alt="ThreatIQ logo" width="120"/>

# ThreatIQ

AI-assisted threat intelligence platform: paste an IOC or a raw log, get MITRE ATT&CK mapping, enrichment from 10 intel feeds, Sigma rules and a PDF report.

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=flat-square&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=flat-square&logo=flask&logoColor=white)
![LLM API](https://img.shields.io/badge/Analysis-LLM_API-555555?style=flat-square)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-E20000?style=flat-square)
![Sigma](https://img.shields.io/badge/Detections-Sigma-1f6feb?style=flat-square)
![SQLite](https://img.shields.io/badge/DB-SQLite-003B57?style=flat-square&logo=sqlite&logoColor=white)
![JWT](https://img.shields.io/badge/Auth-JWT_+_bcrypt-black?style=flat-square&logo=jsonwebtokens)

</div>

---

## Why I built it

In a SOC, a single suspicious IP or PowerShell line means opening five browser tabs (VirusTotal, AbuseIPDB, OTX, ATT&CK, a Sigma repo) before you can even write the ticket. ThreatIQ puts that whole triage loop behind one input box: extract → enrich → map → detect → report.

## Features

| Area | What it does |
|---|---|
| IOC extraction | Regex-based extraction of IPv4 (public and RFC 1918), domains, URLs and MD5/SHA1/SHA256 hashes from any pasted text, with de-duplication and noise filtering |
| Threat intel enrichment | Queries 10 sources in parallel (thread pool): VirusTotal, AbuseIPDB, AlienVault OTX, GreyNoise, ThreatFox, MalwareBazaar, URLhaus, urlscan.io, Hybrid Analysis, ip-api |
| ATT&CK mapping | 56 built-in detection patterns covering 51 technique IDs (e.g. encoded PowerShell → T1059.001) plus a 4-stage LLM pipeline that reconstructs the attack, maps TTPs with per-technique confidence and kill-chain phase |
| Attribution hints | Profiles of 40+ APT groups (`data/actor_profiles.json`) with a TTP-to-actor map used to suggest, never assert, a likely actor |
| Sigma rule generation | Builds Sigma rules per detected technique from Windows, Linux and network templates; exports as YAML |
| PDF reports | Analyst-style report (ReportLab) with threat level, timeline, TTP table, IOCs and recommendations |
| Security of the app itself | JWT access/refresh tokens, bcrypt password hashing, account lockout after failed logins, rate limiting (Flask-Limiter), audit log table, all secrets from environment variables |
| History | Every analysis stored per user in SQLite and searchable by IOC |

## Architecture

```
 Browser (login.html / index.html)
        │  JWT
        ▼
 Flask API  (backend/app.py)
   ├── auth.py            register · login · refresh · lockout
   ├── ioc_extractor.py   IOCs from free text
   ├── validator.py       10 intel APIs in parallel  ──► VT, AbuseIPDB, OTX, GreyNoise, ...
   ├── pattern_db.py      56 regex TTP patterns + APT profiles
   ├── analyzer.py        4-call LLM pipeline (fast model ×3 → stronger model for final report)
   ├── sigma_generator.py Sigma YAML from TTPs + templates
   ├── pdf_generator.py   ReportLab PDF
   └── database.py        SQLite: users, analyses, audit_log
```

How an analysis runs

1. Input is classified (IP / hash / URL / domain / log / free text) and IOCs are extracted.
2. Public IOCs are enriched in parallel; private IPs are kept as internal context.
3. Local regex patterns give a fast, deterministic first pass of ATT&CK techniques.
4. The LLM pipeline runs four focused prompts (triage → TTP mapping → attribution → final report), with JSON repair and a fallback result if a call fails.
5. Results are saved, then Sigma rules and a PDF can be generated on demand.

## API

All endpoints except `/api/health`, `/api/register` and `/api/login` need `Authorization: Bearer <token>`.

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/register` · `/api/login` · `/api/refresh` · `/api/logout` | Authentication |
| `GET` | `/api/me` · `POST /api/change-password` | Account |
| `POST` | `/api/analyze` | Run a full analysis on `{"input": "..."}` |
| `GET` | `/api/validate-ioc?value=...` | Enrich a single IOC |
| `POST` | `/api/generate-sigma` | Sigma rules for a set of TTPs |
| `POST` | `/api/generate-pdf` | Download the PDF report |
| `GET` | `/api/history` · `/api/history/<id>` | Past analyses |
| `GET` | `/api/health` | Health check |

## Getting started

```bash
git clone https://github.com/rajul97/ThreatIQ.git
cd ThreatIQ/backend
python -m venv venv && source venv/bin/activate   # Windows: venv\Scripts\activate
pip install -r requirements.txt
cp ../.env.example .env                           # then add your keys
python app.py
```

Open `http://localhost:5000`, register an account and paste an IOC or a log line.

### Environment variables

| Variable | Required | Notes |
|---|---|---|
| `ANTHROPIC_API_KEY` | Yes | Used by the analysis pipeline |
| `JWT_SECRET_KEY` | Yes | Long random string; never use the default |
| `VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `OTX_API_KEY`, `GREYNOISE_API_KEY`, `URLSCAN_API_KEY`, `HYBRID_ANALYSIS_API_KEY` | Optional | Each source is skipped if its key is missing |
| `DB_PATH`, `PORT`, `LOG_LEVEL`, `FLASK_ENV` | Optional | Defaults: `backend/threatiq.db`, `5000`, `INFO`, `production` |

## Example input

```text
powershell.exe -nop -w hidden -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQA...
outbound connection to 203.0.113.45:443 from WIN-FIN-07
```

What you get back: T1059.001 (PowerShell) and T1027 (Obfuscated Files or Information) mapped with evidence, reputation data for the IP from the configured feeds, an overall threat level, matching Sigma rules and a downloadable PDF.

## Project structure

```
ThreatIQ/
├── backend/          Flask API and analysis engine
├── frontend/         login.html, index.html (dashboard), assets/
├── data/
│   ├── actor_profiles.json
│   └── sigma_templates/   windows.yaml · linux.yaml · network.yaml
└── assets/           logos
```

## Limitations and roadmap

- LLM output is treated as an analyst's *suggestion*: every TTP carries a confidence score and evidence field, and attribution is labelled "suspected".
- Free-tier intel APIs are rate-limited; heavy use needs paid keys or caching.
- Planned: Docker Compose deployment, STIX 2.1 export, unit tests for the extractor and Sigma generator, a Wazuh/Splunk alert webhook as input.

## Ethical use

Built for defensive security, education and SOC triage. Only submit data you are authorised to share with third-party intel services.

---

<div align="center">

Built by [Rajul Gupta](https://github.com/rajul97) · MSc Cybersecurity, UWTSD London · [LinkedIn](https://linkedin.com/in/rajulgupta-cybersecurity/)

</div>
