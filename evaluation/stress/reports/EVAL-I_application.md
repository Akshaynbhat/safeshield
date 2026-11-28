# EVAL-I: Application, security and load

*Section 2 was written before any test in this track ran. The rest was written after.*

## 2. Acceptance criteria, set in advance

The machine is one laptop: Intel Core 5 210H, RTX 4050 with 6 GB. The server is a single uvicorn process, as `SETUP.md` runs it. The lines suit one person or a small team, not a public service.

| Test group | PASS when | Why |
|---|---|---|
| Warm text analysis, one client | p95 under 1 s | A person waits on it |
| 8 concurrent clients | No errors, p95 under 5 s | A small team at once |
| 32 concurrent clients | No errors or 5xx. Latency is reported, not judged | Overload must slow the server, not break it |
| Large payloads | 20,000 characters answered; over 20,000 → 422; a declared 300 MB upload refused before it is read | Input limits |
| Repeated submissions, 300 | Memory and the case store grow without errors; cases in memory stay at most 256 | The E8 bound |
| History and eviction | Listing 50 cases under 1 s; an evicted case opens from SQLite | Persistence |
| Reports under load | 20 concurrent PDFs without errors | Report generation |
| Malformed requests | 4xx, never 5xx; a missing Content-Length on an upload → 411 | Input validation |
| Authentication, when switched on | Unsigned requests 401; another user's case reads as not found; a cross-site POST refused; repeated wrong passwords locked out | Authorisation |
| Rate limiting | Exists | Recorded NOT IMPLEMENTED if absent, as the docs already state |
| Restart | A saved case opens after a restart | Recovery |
| Model loading failure | The fallback is named and the result never reads Low | No silent substitution |
| Cold start | Reported | Operational fact |
| Temporary files | None left after uploads | Privacy: uploads are deleted |

## 1, 3. What was tested and how

- **Server:** a real uvicorn server in the test process on 127.0.0.1:8765, with a throwaway case store, the real models (fine-tuned text model on the processor, the media detector, OCR), and outside requests off.
- **Clients:** threads in the same process, so the CPU and memory figures include them.
- **Restart, cold start and the missing model:** run in fresh subprocesses.

28 cases, generated.

## 4. Results

### Load (processor; text model on the CPU)

| ID | Workload | p50 / p95 / p99 | Throughput | Errors | CPU cores | Status |
|---|---|---|---:|---:|---:|---|
| I-1 | 1 client, 100 texts | 146 / 195 / 217 ms | 7.1/s | 0 | 2.8 | PASS |
| I-2 | 8 clients × 10 | 473 / 814 / 846 ms | 14.1/s | 0 | 4.9 | PASS |
| I-3 | 32 clients × 5 | 1.8 / 3.1 / 3.2 s | 13.9/s | 0 | 4.5 | PASS |
| I-4 | 8 clients, mixed text, link and screenshot | 0.5 / 9.0 / 9.5 s | 3.1/s | 0 | 8.6 | PASS. Uploads dominate the tail |
| I-5 | 8 clients × 20,000-character messages | 20.7 / 23.9 / 25.4 s | 0.35/s | 0 | 5.4 | PASS on errors. Slow: each long message is read in many windows, and concurrent requests queue for the model |
| I-12 | 20 concurrent PDF reports | 1.34 / 1.35 / 1.35 s | 14.8/s | 0 | 1.0 | PASS |

- **Throughput:** text throughput levels off at about 14 a second from 8 clients up, because the model takes one request at a time (`PhishingRunner`).
- **Memory:** the peak working set was 3.66 GB with every model loaded.
- **Graphics card:** wasn't used by the server in this run. EVAL-A measured the model alone at about 4 times faster per message on it.

### Growth, history, restart

| ID | Result | Status |
|---|---|---|
| I-9 | 300 repeated submissions: 0 errors, 256 cases in memory (the bound holds), store +8.5 KB a case, working set didn't grow | PASS |
| I-10 | Listing 50 of 600+ cases: 11 ms | PASS |
| I-11 | The first case, long evicted from memory, opens from SQLite in 12 ms | PASS |
| I-17 | A new process on the same store opens it | PASS |
| I-18 | Cold start: import 1.2 s, then 8.6 s to the first scored message (loading the models) | Reported |
| I-19 | The fine-tuned model missing: the public fallback is used and named. A genuine message reads **Low** | FAIL against the line set here. The design allows it (Moderate at most, not "never Low") |

### Input and security

| ID | Result | Status |
|---|---|---|
| I-6, I-7, I-8 | 20,001 characters → 422. A declared 300 MB upload → 413 in 0.02 s, before reading. No Content-Length → 411 | PASS |
| I-13 a to g | Bad JSON and form bodies → 422. A traversal-style ID and a 5,000-character ID → 404. Unknown fields ignored. Deleting an unknown case → 404. A 60 KB header accepted, no error | PASS |
| I-14a | Accounts required, no session → 401 | PASS |
| I-14b | Bob opening Alice's case → 404 (Alice: 200) | PASS |
| I-14c | A POST with Alice's cookie from another origin → 403 | PASS |
| I-14d | After 5 wrong passwords, 429, and the right password is refused too while locked | PASS |
| I-15 | 400 requests in a burst: all served. **No rate limiting** | NOT IMPLEMENTED (already stated in SECURITY.md) |
| I-16 | No upload file left in the temp folder after 10 uploads | PASS |

## 13. Assessment

| Dimension | Verdict |
|---|---|
| Reliability under load | PASS. No error at 32 concurrent clients |
| Latency | PASS for one person or a small team. Long messages and uploads under concurrency take 9 to 25 s |
| Throughput | About 14 texts a second, capped by one model at a time on the processor |
| Persistence, eviction, restart | PASS |
| Input validation and authorisation | PASS |
| Rate limiting | NOT IMPLEMENTED. Exhaustion is limited only by the per-request bounds |
| Missing-model behaviour | PARTIAL. Named and never silent, but the fallback can read Low |

Reproduce: `.venv312/Scripts/python -m evaluation.stress.eval_app` (about 3 minutes).
