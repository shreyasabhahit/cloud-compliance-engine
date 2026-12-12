# Cloud Compliance Engine & AI Security Advisor

A full-stack multi-cloud security compliance, automated remediation, and Agentic RAG Security Advisor platform built with **FastAPI, PostgreSQL, Redis, Celery, Qdrant, and React**.

---

## Key Features

* **Multi-Cloud Integrations & Encrypted Vault:** Role-based (`superadmin`, `admin`, `viewer`) onboarding and live connectivity verification across **VMware vSphere (`pyVmomi`)**, **OpenStack (`openstacksdk`)**, and **AWS (`boto3`)** with Fernet AES credential encryption.
* **Automated Compliance Auditing & Drift Tracking:** Live posture assessments against **156 VMware SCG 8.0 controls** and **19 seeded frameworks** (CIS Controls 8.1, NIST SP 800-53, PCI-DSS 4.0, ISO 27001, HIPAA, etc.), compressed report storage, mute rules, CSV/JSON exports, and scan-to-scan drift comparison.
* **Scheduled Scans & Distributed Workers (`Celery` + `Celery Beat` + `Redis DB 0`):** Isolated workload queues (`scans.fast`, `scans.heavy`, `scans.scheduler`) with row-locked periodic scheduling (`hourly`, `daily`, `weekly`, `monthly`), active-scan overlap guards, and stale-job recovery.
* **Human-in-the-Loop (HITL) Remediation & Rollback History:** Grounded remediation plans with operational impact checks, explicit admin approval before execution, closed-loop verification, and a full audit log with rollback support.
* **Agentic Hybrid RAG Security Advisor & Persistent Memory:**
  * Tool-calling assistant routing between **PostgreSQL analytics** and **Qdrant Hybrid Search** (dense embeddings + sparse keyword matching via Reciprocal Rank Fusion), streamed via **SSE**.
  * Post-scan incremental vector synchronization (`SHA-256` delta skip) and **Redis `DB 1`** embedding caching.
  * 2-tier conversational memory (`16`-message Redis sliding window + PostgreSQL session store + async Celery summarization) with a Chat History sidebar and RAG Trace Inspector.

---

## Tech Stack

* **Backend:** Python, FastAPI, SQLAlchemy, PostgreSQL, Celery, Celery Beat, Redis
* **AI & Retrieval:** Qdrant, Ollama / OpenAI-compatible LLM & Embedding APIs
* **Cloud SDKs:** `pyVmomi` (VMware vSphere), `openstacksdk` (OpenStack), `boto3` (AWS)
* **Frontend:** React, Vite, Tailwind CSS

---

## Project Structure

```text
├── app/
│   ├── auth/           # JWT, API-key dependencies, password & Fernet crypto helpers
│   ├── db/             # SQLAlchemy models, schemas, session & DB initialization
│   ├── routers/        # FastAPI REST & SSE endpoints (integrations, compliance, remediations, AI)
│   ├── services/       # Cloud managers, compliance scanners, RAG ingest/retriever/agent, chat memory
│   ├── tasks/          # Celery scan, RAG sync, scheduler, and chat summarization tasks
│   ├── celery_app.py   # Celery queues, routing & Beat schedule
│   ├── config.py       # Pydantic environment configuration
│   └── main.py         # FastAPI application entrypoint
├── config/             # Compliance framework JSON definitions
├── knowledge_base/     # Verified YAML remediation runbooks
├── frontend/           # React + Vite + Tailwind web interface
├── scripts/            # RAG benchmark & startup scripts
├── .env.example        # Environment configuration template
├── main.py             # Uvicorn launcher
└── requirements.txt    # Python dependencies
```

---

## Quick Start

### 1. Environment Setup
Copy `.env.example` to `.env` and configure your local PostgreSQL, Redis, Qdrant, and LLM settings:
```powershell
Copy-Item .env.example .env
```

### 2. Backend & Workers
```powershell
pip install -r requirements.txt

# Start FastAPI
python -m uvicorn main:app --host 0.0.0.0 --port 9995 --reload

# Start Celery Worker & Beat (in separate terminals)
python -m celery -A app.celery_app worker -Q scans.fast,scans.heavy,scans.scheduler --pool=threads --concurrency=4 --loglevel=info
python -m celery -A app.celery_app beat --loglevel=info
```

### 3. Frontend
```powershell
cd frontend
npm install
npm run dev
```

Once running, API docs are available at `http://localhost:9995/docs` and the web UI at `http://localhost:5173`.
