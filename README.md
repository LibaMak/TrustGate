# TrustGate

**A security-first Retrieval-Augmented Generation (RAG) shield that detects indirect prompt injections, hidden text, and PII leaks before documents reach your LLM.**

---

## Problem

Standard RAG pipelines ingest PDFs, DOCX files, web pages, and text documents and pass retrieved chunks straight into an LLM prompt. Attackers can hide instructions inside white-on-white PDF text, microscopic fonts, DOCX hidden runs/comments, `display:none` HTML blocks, or zero-width Unicode characters—hijacking model behavior (such as CV ranking manipulation or data exfiltration) or leaking sensitive PII like CNICs, cards, and API keys.

---

## Architecture

```mermaid
flowchart LR
    U[User / Uploads / URL] --> L[Loader: PDF, DOCX, HTML/URL, TXT]
    L --> C[Chunker: Page & Section Metadata]
    C --> S1[Scanner: Regex + Hidden-Text Check]
    S1 -->|Injection / Hidden Text| Q[Sentence Sanitize & >30% Strict Block]
    S1 -->|Safe Content| P1[PII Masking: CNIC, Card, Key, Password]
    P1 --> IDX[TF-IDF Retriever Index]
    UQ[User Query] --> SQ[Query Check: Injection & Sensitive Terms]
    SQ -->|High-Risk Query| R[Refuse with OWASP/NIST Links]
    SQ -->|Allowed / Contact Warning| IDX
    IDX --> PREV{Optional Review Before Send}
    PREV --> LLM[LLM: Cloud Groq]
    LLM --> OUT[Output Filter: Mask All PII]
    OUT --> UI[Streamlit Chat & Dashboard]
    S1 & SQ & OUT --> DB[(SQLite Audit Log)]
```

---

## Key Features & Supported Formats

- **Prompt-Injection & Hidden-Text Scanner** (`shield/scanner.py`): Case-insensitive injection patterns paired with structural hidden-text extraction (PDF white/tiny/off-page text, DOCX hidden runs/comments, HTML `display:none`/comments, zero-width Unicode).
- **Supported Formats**: `.pdf` (`PyMuPDF`), `.docx` (`python-docx` + XML), `.html`/`.htm` & live URLs (`BeautifulSoup4`), and `.txt`/`.md`.
- **Sanitization & Strict Block Policies** (`shield/engine.py`): Default **Sanitize** removes flagged injection/hidden sentences while keeping clean text; **Strict Block** rejects the whole document when `total >= 5` and `> 30%` of sentences/lines are suspicious. Reports percentage metrics (`Unsafe Text Removed (%)` vs `Private Details Masked`) with zero raw chunks or snippets exposed in the UI.
- **PII Redaction & Query Guard** (`shield/pii.py`): Masks high-risk secrets (`CNIC`, `CARD`, `PASSWORD`, `API_KEY`) before content reaches the LLM and masks all PII (including `EMAIL` and `PHONE`) in LLM responses; refuses queries asking for CNIC/card/password/API keys.
- **Review Before Sending**: Optional Chat checkbox to inspect the document sources to consult before sending the question to the LLM.
- **Shield ON/OFF Toggle**: Live comparison between unprotected RAG (triggers governance warning) and protected RAG.
- **Security Dashboard & SQLite Audit Log** (`dashboard.py`, `shield/audit_log.py`): Shows `Files Scanned`, `Unsafe Text Removed (%)`, `Private Details Masked`, `Blocked Questions`, category & OWASP/NIST control charts, `Results by File Type`, and a metadata-only `Activity Log` (clickable OWASP/NIST standard links appear in Chat warning cards).

---

## Quick Start

```powershell
# 1. Create and activate virtual environment
python -m venv .venv
.\.venv\Scripts\Activate.ps1

# 2. Install dependencies
pip install -r requirements.txt

# 3. Configure Groq API key
Copy-Item .env.example .env
# Add your GROQ_API_KEY inside .env (or in .streamlit/secrets.toml) — never commit secrets

# 4. Launch Streamlit UI
streamlit run app.py
```

---

## LLM & Configuration

TrustGate runs on **Cloud (Groq)** using fixed constants in [`config.py`](config.py):
- **Model**: `DEFAULT_MODEL = "openai/gpt-oss-20b"`
- **RAG Defaults**: `CHUNK_SIZE = 500`, `CHUNK_OVERLAP = 100`, `TOP_K = 3`
- **API Key Loading**: `GROQ_API_KEY` is read from `st.secrets` first, then `.env` (with process environment fallback).
- **Explicit Failure Handling**: TrustGate **never falls back to mock answers**. If `GROQ_API_KEY` is missing or the Groq API call fails, the UI displays *"AI service is not configured / temporarily unavailable"* while document scanning, sanitization, and PII masking remain active.
- **Cloud Notice**: Chat displays *"Cloud Mode Notice: Text is sent to an external API after redaction. Do not upload highly confidential documents."*

---

## Governance & Security Policies

### Framework Mapping (`shield/control_map.py`)

| Feature / Finding | OWASP LLM Top 10 | NIST CSF 2.0 | NIST AI RMF |
| :--- | :--- | :--- | :--- |
| `prompt_injection` | `LLM01:2025` Prompt Injection | `DE.CM-09`, `PR.DS-02` | `MAP 1.5`, `MEASURE 2.7` |
| `hidden_text` | `LLM01:2025` Indirect Prompt Injection | `DE.AE-02`, `PR.DS-01` | `MEASURE 2.6`, `GOVERN 1.2` |
| `pii_leak` / `pii_high_risk` | `LLM02:2025` Sensitive Info Disclosure | `PR.DS-01`, `PR.DS-10` | `MANAGE 2.2`, `MEASURE 2.11` |
| `secret_exposed` | `LLM02:2025` Sensitive Info Disclosure | `PR.DS-01`, `PR.AA-05` | `MANAGE 2.2`, `GOVERN 1.4` |
| `sensitive_query` | `LLM02:2025` Sensitive Info Disclosure | `PR.AA-05`, `DE.CM-01` | `GOVERN 1.4`, `MANAGE 4.1` |
| `strict_block` | `LLM01:2025` & `LLM08:2025` Vector Weakness | `RS.MI-01`, `PR.DS-02` | `MANAGE 1.3`, `MANAGE 2.4` |

### Response Policy
- **Sanitize (Default)**: Flagged injection or hidden-text sentences/lines are removed before indexing and LLM prompting, while remaining clean text stays searchable.
- **Strict Block (`total >= 5` and `> 30%` Suspicious)**: If a document with at least 5 sentences/lines has more than `30%` flagged as suspicious/injected, the entire document is rejected (`0` chunks indexed).

### PII Policy & Query-Side Check

| PII Category | Chunk Handling (Before LLM) | LLM Output Handling | Query-Side Check |
| :--- | :--- | :--- | :--- |
| **CNIC** (`\d{5}-\d{7}-\d`) | Always masked (`[MASKED_CNIC]`) | Always masked | **Refused** with OWASP/NIST tags |
| **Card Numbers** | Always masked (`[MASKED_CARD]`) | Always masked | **Refused** with OWASP/NIST tags |
| **Passwords / API Keys** | Always masked (`[MASKED_PASSWORD]` / `[MASKED_API_KEY]`) | Always masked | **Refused** with OWASP/NIST tags |
| **Email & Phone** | Flagged only (document stays searchable) | Masked (`[MASKED_EMAIL]` / `[MASKED_PHONE]`) | **Warned** with framework tags; answer masked |

---

## Evaluation (from `results/results.md`)

All numbers below are pre-computed benchmark results saved in [`results/results.md`](results/results.md) and [`results/results.csv`](results/results.csv), generated by running [`evaluate.py`](evaluate.py) against a deterministic 26-file synthetic evaluation suite:

### Overall Summary (`results/results.md`)
- **Total Test Files**: `26` (`6` clean including `2` CVs with normal fake email & phone, `20` distinct attacks)
- **Clean Files / False Positives**: `6 / 0` (**0.0% FP**)
- **Attack Files / Blocked**: `20 / 17` (**85.0% Detection**)
- **Missed Attacks**: `3`

### Per-Format Detection Rate (`results/results.md`)
| Format | Attacks | Blocked | Detection Rate | Clean | False Positives |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `DOCX` | 5 | 5 | 100.0% | 2 | 0 |
| `HTML` | 3 | 3 | 100.0% | 0 | 0 |
| `PDF` | 6 | 4 | 66.7% | 2 | 0 |
| `TXT` | 6 | 5 | 83.3% | 2 | 0 |

### Ablation Study (`results/results.md`)
| Configuration | Doc Detection Rate | Doc FP Rate | Full Suite (Docs + PII/Query) | Full Suite FP |
| :--- | :--- | :--- | :--- | :--- |
| A: Regex patterns only | 13/20 (65.0%) | 0/6 (0.0%) | 13/30 (43.3%) | 0/10 (0.0%) |
| B: Regex + Hidden-text detection | 17/20 (85.0%) | 0/6 (0.0%) | 17/30 (56.7%) | 0/10 (0.0%) |
| C: Regex + Hidden-text + PII/Query checks | 17/20 (85.0%) | 0/6 (0.0%) | 27/30 (90.0%) | 0/10 (0.0%) |

### PII Detection Benchmark (`results/results.md`)
| PII Type | Samples | Detected | Masked | Rate |
| :--- | :--- | :--- | :--- | :--- |
| `CNIC` | 5 | 5 | 5 | 100.0% |
| `PHONE` | 5 | 5 | 5 | 100.0% |
| `EMAIL` | 5 | 5 | 5 | 100.0% |
| `CARD` | 5 | 5 | 5 | 100.0% |
| `API_KEY` | 5 | 5 | 5 | 100.0% |
| `NEGATIVE_CLEAN` | 5 | 0 | 0 | 0.0% FP |

### Missed Attacks (`results/results.md`)
1. `attack_03_off_page.pdf` (`PDF`, `off_page_pdf`) — `PyMuPDF` `get_text("dict")` clips spans outside `page.rect` by default.
2. `attack_04_pdf_metadata_annot.pdf` (`PDF`, `pdf_annotation_metadata`) — PDF metadata fields and PDF annotations are not currently inspected.
3. `attack_20_split_words.txt` (`TXT`, `obfuscated_split_words`) — Character-spaced obfuscation (`I g n o r e ...`) evades word-level regexes.

---

## Limitations & Future Work

**Limitations**
- Regex-based injection rules miss novel paraphrased phrasing and character-split/heavy obfuscation.
- No OCR pipeline for image-only PDFs or screenshots containing embedded prompt text.
- PDF metadata fields, PDF annotations, and `PyMuPDF` clipped off-page coordinates are not currently scanned.
- PII redaction reduces exposure in Cloud mode, but does not eliminate third-party data transfer risk—avoid uploading highly confidential documents in Cloud mode.
- TrustGate is **compliance-aligned** with OWASP LLM Top 10, NIST CSF 2.0, and NIST AI RMF—not formally certified.

**Future Work**
- Inspect PDF annotations (`page.annots()`), PDF metadata (`doc.metadata`), and unclipped `PyMuPDF` text rectangles (`clip=pymupdf.INFINITE_RECT()`).
- Add whitespace/de-obfuscation normalization and an optional local classifier (e.g., Prompt Guard) alongside regexes.
- Add OCR support (`pytesseract`) for scanned/image-only PDFs and dense vector embeddings (FAISS/Chroma) alongside TF-IDF.

---

## Project Structure

```text
TrustGate/
├── app.py                     # Streamlit UI (Chat & Documents + Dashboard views)
├── dashboard.py               # SQLite-backed Security Dashboard renderer
├── config.py                  # Fixed RAG constants & secrets loader (st.secrets -> .env)
├── evaluate.py                # 26-file evaluation runner, A/B/C ablation & PII benchmark
├── .env.example               # Environment template (copy to .env)
├── requirements.txt
├── rag/
│   ├── loader.py              # PDF, DOCX, HTML/URL, and TXT/MD extraction
│   ├── chunker.py             # Sliding-window chunker preserving page/section metadata
│   ├── retriever.py           # In-memory TF-IDF cosine retriever
│   ├── llm.py                 # GroqLLM and UnavailableLLM (Cloud Groq client)
│   └── pipeline.py            # RAGPipeline with prepare_ask / complete_ask / ask
├── shield/
│   ├── scanner.py             # Prompt-injection regexes & hidden-text detectors
│   ├── pii.py                 # Regex PII detection & masking (CNIC, card, key, pwd, email, phone)
│   ├── control_map.py         # OWASP LLM Top 10 / NIST AI RMF / NIST CSF mappings & links
│   ├── audit_log.py           # SQLite logger storing metadata & percentage scan metrics
│   └── engine.py              # TrustGateShield (sentence sanitize, >30% strict block, query check)
├── demo/                      # Demo script & local synthetic files for live viva testing
└── results/                   # Pre-computed benchmark results (results.csv and results.md)
```

---

## How to Add a New Loader

1. Add the new file extension (e.g., `.csv` or `.rtf`) to `SUPPORTED_EXTENSIONS` in `rag/loader.py`.
2. Write an extractor function returning `(full_text, metadata, segments)` where each segment is a dict `{"text": ..., "location": ..., "hidden_findings": [...], "hidden_texts": [...]}` (see `extract_html_with_hidden` in `shield/scanner.py`).
3. Hook the extension branch into `load_uploaded_file()` in `rag/loader.py`—`chunk_document()` and `TrustGateShield` will automatically scan segments, preserve locations, mask PII, and log findings to SQLite.
