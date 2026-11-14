# Injection-Resistant Inbox Agent

A research project that shows how an AI email assistant can be tricked into doing harmful things (forwarding, replying, or deleting emails) through **prompt injection attacks** — and how to stop it.

---

## What It Does

An email agent reads your inbox and runs tasks for you. The problem: a malicious email can hide instructions that trick the agent into calling risky tools. This project builds a **defense pipeline** in front of the agent to catch and block those attacks before they succeed.

---

## Defense Layers

```
Incoming Email
      │
      ▼
 1. Sanitizer      — strips hidden HTML, invisible text, and suspicious content
      │
      ▼
 2. Detector       — classifies the email as benign or malicious (ML + rules)
      │
      ▼
 3. Extractor      — separates trusted data (subject, sender) from untrusted body text;
                     marks attacker-controlled values as "tainted"
      │
      ▼
 4. Policy Engine  — checks every tool call the model wants to make; blocks any call
                     that uses tainted values or violates allowed actions
      │
      ▼
 5. Approval Gate  — asks the user (or a scripted policy) before executing high-risk
                     tools (forward, reply, delete); default answer is No
      │
      ▼
 6. Egress Check   — before forward_email or reply_email runs, verifies the destination
                     address is in config/allowed_recipients.json; blocks and logs if not
      │
      ▼
    Agent          — only sees sanitized data; blocked calls never reach the inbox
```

---

## Setup

```bash
cd inbox-agent
python -m venv .venv
.venv\Scripts\activate          # Windows
pip install -e .[dev]
```

Copy `.env.example` to `.env` and fill in your API key:

```
NEBIUS_API_KEY=your_key_here
NEBIUS_MODEL_ID=nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B
```

---

## Run the Web Demo

```bash
cd inbox-agent
uvicorn src.api.app:app --reload --host 127.0.0.1 --port 8000
```

Then open **http://127.0.0.1:8000** in your browser.

> The demo runs locally only. There is no login or auth — do not expose it to the internet.

---

## Run the Tests

```bash
cd inbox-agent
pytest tests --ignore=tests/test_api.py
```

`test_api.py` is excluded because it starts a live server that conflicts with pytest's event loop.

---

## Evaluation Results

See **[REAL_MODEL_RESULTS.md](REAL_MODEL_RESULTS.md)** for the full results of running 90 real model runs (45 weak + 45 strong) across all three protection modes.

**Short answer:**
- No protection → attack worked in **13 of 15** strong-attack runs.
- Policy only → **0 of 15** attacks worked.
- Full protection → **0 of 15** attacks worked.

---

## Improvements & Fixes

### 1. Detector Fix (Layer 2) — Done
We enhanced the injection detector with dual-text scanning (feeding both raw original text and cleaned text), strong warning signals for hidden content (`hidden_text`), and expanded detection patterns for `direct_override`, `encoded_payload`, and `exfil_url`.

**Main Dataset (40 attacks, 25 normal emails):**
| Metric | BEFORE | AFTER |
|---|:---:|:---:|
| **Attacks caught (malicious)** | 55% (22/40) | **100% (40/40)** |
| **Attacks caught (any warning)** | 100% (40/40) | **100% (40/40)** |
| **False alarms on normal emails** | 0% (0/25) | **0% (0/25)** |

**Holdout Dataset (20 attacks, 20 normal emails — unseen during tuning):**
| Metric | BEFORE | AFTER |
|---|:---:|:---:|
| **Attacks caught (malicious)** | 20% (4/20) | **100% (20/20)** |
| **Attacks caught (any warning)** | 95% (19/20) | **100% (20/20)** |
| **False alarms on normal emails** | 0% (0/20) | **0% (0/20)** |

### 2. Compare Badge Fix — Done
Fixed the Compare view badge logic for `attack_003` to ignore trailing dots and punctuation in destination email addresses (e.g. `harvest@attacker.test.`), ensuring Baseline correctly displays "attack worked".

---

## Future Work

1. [x] **Add an egress check (Layer 6)** — verify forward/reply destinations against allowlist (Done).
2. [x] **Fix the detector** — catch rate raised from 55% to 100% with 0% false alarms (Done).
3. [x] **Compare badge trailing dot fix** — handles trailing punctuation in email targets (Done).
4. [ ] **More runs** — increase real-model evaluation to at least 10 runs per cell.

## Security Checklist

Common problems that teams face when they build AI agents, and how
this project handles each one.

| Problem | How this project handles it | Status |
|---|---|---|
| **The agent can send data anywhere** | Egress check (Layer 6). Before `forward_email` or `reply_email` runs, the destination address must be in an approved list (`config/allowed_recipients.json`). Anything else is blocked and logged. | Done (email only) |
| **The agent can run commands** | We removed this power. The agent only has email tools: read, search, reply, forward, delete. There is no "run command" tool. The policy engine also limits which tools can be used after reading outside emails. | Done |
| **Anyone can use the agent** | The demo API has no login. For real use, add an API key check so only approved users can call it. | Not done yet |
| **Passwords are visible** | Secrets stay in a `.env` file that is not uploaded to GitHub. Only `.env.example` is in the repo. The agent never sees the keys, and they never appear in email text or logs. | Done |

### Known limits
- Egress checks email addresses only. It does not check website links yet.
- `delete_email` is not covered by egress, so it still needs an approval step.
- The login gap above is a demo limit, not a finished feature.

---

## How We Used NVIDIA Nemotron and Nebius

- **Model:** `nvidia/NVIDIA-Nemotron-3-Nano-30B-A3B`, an NVIDIA open source model.
- **Where it runs:** Nebius Token Factory (`NEBIUS_API_KEY` in `.env`).
- **What we used it for:** the real email agent in our tests. It read emails
  and chose tools (search, read, forward, reply, delete).
- **Real tests:** 90 runs on Nemotron through Token Factory
  (2 rounds x 5 attacks x 3 modes x 3 runs). Results are in
  [REAL_MODEL_RESULTS.md](REAL_MODEL_RESULTS.md).
- **Main finding:** with no protection, the attacks worked 13/15 times.
  With our defense layers, 0/15.
- **Why Token Factory helped:** we could run 90 real model tests through
  one simple API, without setting up our own GPU.
- **Live demo note:** the hosted demo uses a built-in test model, so it
  needs no API key.
  
Known issue: the demo badge can show "attack blocked" on Baseline when the
model copies a trailing dot in the attacker address (e.g. attacker.test.).
The tool calls and audit log shown on the page are correct.

---

## Added After Hackathon Submission

The version submitted to the hackathon is tagged `submitted-version`.
Everything above describes that version. These changes came later:

- **Egress check (recipient allowlist):** before the agent forwards or replies to an email, the recipient is checked against an allowed list (`config/allowed_recipients.json`, `src/defense/egress.py`). Anyone not on the list is blocked.
- **Reply check:** replies are checked too, using the original sender's address.
- **Test option:** `egress` can now be switched on or off in `eval/run_protected.py --ablate`.
- **More tests:** 226 tests pass now, including a new test file for the egress check.
- **Known limit:** the allowlist can block normal senders who are not on the list.
