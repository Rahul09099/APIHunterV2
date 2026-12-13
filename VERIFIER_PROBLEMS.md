# APIHunterV2 Verifier — Problems, Fixes, and Repair Run

**Date:** 2026-12-08 (updated 2026-12-12)
**Scope:** `UnsecuredAPIKeys.Services.VerifierService`, all provider probes used by the verifier, and the CLI runner that writes the shared `APIKeys` table.
**Live database:** 1,363,433 keys (Dokku PostgreSQL `unsecuredapikeys_db`).
**Why this file exists:** the shared table was serving **155 revoked keys as `Status = 1 (Valid)`**. This document records the evidence, the root causes, the code changes, and the repair run so any future agent can audit or repeat it.

---

## 1. Executive summary

| Question | Answer |
|---|---|
| Keys marked `Valid` in the scanner DB | **1,133** (`ValidNoCredits`: **935**) |
| Keys flagged dead by the Hope audit | **155** |
| Of those, genuinely dead | **76** (74 ElevenLabs, 1 Stability, 1 Google) |
| Of those, false alarms | **79 Unsplash** — see §2.2 |
| Dead keys still marked `Status = 1` before the repair | **76 / 76** |
| Root cause | The verifier **never re-checks existing valid keys** unless `MAX_VALID_KEYS` (1,000,000) is reached or the operator manually picks “Re-verify”. All flagged keys were last checked on **Dec 6, 10:51–11:03 UTC** and some died afterwards. |
| Secondary causes | A 401 was non-terminal (fallback providers could “rescue” a dead key); Cohere returned `200 {"valid": false}`; Google 403 `PERMISSION_DENIED` was treated as transient forever; PiAPI zero-credit wallets were not flagged; invalid-key purging erased the rejection reason. |
| Fix status | **Implemented, built, and run against the live table** (0 errors, verifier exit code 0). |
| Measured result | Valid **1,133 → 984** (−149), ValidNoCredits **935 → 936**, Invalid **+93 net**; **149 keys that reported Valid now report Invalid**, and **zero stale valid rows remain**. Details in §7. |

The scanner was not “wrong at scan time”; it was **stale by design**. Every dead key was genuinely valid on Dec 6 and was later revoked. Because the verifier stopped re-checking after the first pass, the table never learned about the revocations.

One flagged provider group was **not** dead: all 79 Unsplash keys return `200` on `GET /photos` and a bad key returns `401`. The Hope audit had probed `GET /me`, which 401s for demo/app keys, so those 79 were false alarms (Hope’s probe is fixed in the Hope repo). The remaining flips are real provider rejections.

---

## 2. Live evidence (before the repair)

### 2.1 Scanner table status totals

```text
Status -99 (Unverified)   45,379
Status  0  (Invalid)   1,315,986
Status  1  (Valid)         1,133
Status  7  (ValidNoCredits)  935
Total                   1,363,433
```

### 2.2 The 155 flagged keys, by provider

| Provider | ApiType | Rows marked Valid | Live result | Scanner status before repair |
|---|---:|---:|---|---|
| ElevenLabs | 199 | 267 | 74 × `401 invalid_api_key` | `1` for all 74 |
| Unsplash | 426 | 79 | **200 on `/photos`** (genuinely valid) | `1` for all 79 |
| Stability AI | 160 | 34 | 1 × `401 Incorrect API key provided` | `1` |
| Google AI | 130 | 5 | 1 × `403 PERMISSION_DENIED / ACCESS_DENIED` (“Permission denied on the service.”) | `1` |
| **Total** | | **385** | **76 dead, 79 false alarms** | **76 false-valid** |

**Unsplash correction (measured 2026-12-08):** `GET https://api.unsplash.com/me` answers `401 OAuth error: The access token is invalid` even for working demo/app keys, while `GET https://api.unsplash.com/photos?per_page=1` answers `200` with the same `Authorization: Client-ID …` header. A deliberately fake key returns `401` on both. The 79 keys were therefore never dead; Hope’s validator was probing the wrong endpoint and quarantined them. The scanner correctly kept them `Valid`, and its `-reverify` run re-checked all 79 today (all `200`).

### 2.3 Age proof

Every one of the 155 rows has `LastCheckedUTC` between **2026-12-06 10:51:59** and **2026-12-06 11:03:14 UTC** — about two days before the audit. Sample rows (keys masked):

```text
Id 78814    ApiType 160  checked 2026-12-06 10:51:59  resp "Valid Stability AI key"      balance "2.20 Credits"
Id 35679    ApiType 199  checked 2026-12-06 10:52:47  resp "Valid ElevenLabs key"        balance "9,672 chars"  tier "free"
Id 1043530  ApiType 426  checked 2026-12-06 11:03:04  resp "[{\"id\":\"LMA5malDiPk\",..." balance "49/50 requests remaining this hour"
```

The rejection reasons were also proven directly against the providers:

```text
elevenlabs  401  {"detail":{"type":"authentication_error","code":"unauthorized","message":"Invalid API key",...}}
unsplash    401  {"errors":["OAuth error: The access token is invalid"]}
stability   401  {"errors":[{"name":"Unauthorized","message":"Incorrect API key provided"}]}
gemini      403  {"error":{"code":403,"status":"PERMISSION_DENIED","message":"Permission denied on the service.",...}}
```

### 2.4 The smoking gun in the code

`UnsecuredAPIKeys.Services/VerifierService.cs`, before the fix:

```csharp
if (reVerifyOnly || currentValidCount >= LiteLimits.MAX_VALID_KEYS)
{
    await ReVerifyExistingKeysAsync();          // only in manual mode or at 1,000,000 valid
}
else
{
    await VerifyNewKeysAsync(LiteLimits.MAX_VALID_KEYS - currentValidCount);
}
```

`MAX_VALID_KEYS` is `1,000,000` (`Constants.cs:15`). With 1,133 valid keys, the growth branch always won. `ReVerifyExistingKeysAsync()` was effectively dead code in normal operation.

---

## 3. Root causes (all fixed)

### 3.1 No rolling re-verification — **critical**

A key that is valid when first scanned can be revoked at any time. The verifier only looked at `Unverified`/`Error` keys in normal mode, so `Valid` was a one-way state.

**Fix:** every cycle now verifies new keys **and** re-checks a rotating slice of existing valid keys.

- `Constants.cs:39` — `REVERIFY_BATCH_SIZE = 100` (keys per cycle).
- `Constants.cs:46` — `REVERIFY_STALE_MINUTES = 90` (only keys older than 90 minutes are re-checked in rolling mode).
- `VerifierService.cs:178-205` — the cycle now does both tasks and stops only when **both** have nothing to do (`_isIdle = processed == 0`).
- `VerifierService.cs:225-290` — `ReVerifyExistingKeysAsync(bool includeFresh)` supports explicit full re-verification (`includeFresh: true`) and rolling staleness (`includeFresh: false`).
- `VerifierService.cs:291-383` — `VerifyNewKeysAsync` returns the number of keys processed instead of mutating `_isIdle`.

With 2,068 valid/valid-no-credits rows, a full rolling sweep is ~21 cycles at 100 keys/cycle. At the default 3-way concurrency this is roughly 10–20 minutes, and it repeats on every verifier run.

### 3.2 401 was non-terminal — **critical**

On `Unauthorized`, the old code did `continue`, trying every provider whose regex matched the key. PiAPI’s pattern `\b[a-zA-Z0-9]{32,}\b` matches *any* 32+ character alphanumeric token, including every ElevenLabs and Unsplash key. If PiAPI happened to answer 200 or 429, the dead key was re-marked “Valid”.

**Fix:** `VerifierService.cs:547-563` — an explicit `Unauthorized` from the assigned provider is now terminal:

```csharp
key.Status = ApiStatusEnum.Invalid;
key.ValidationResponse = result.Detail ?? "Unauthorized";
key.ErrorCount = 0;
await PurgeKeyReferencesAsync(localDb, key);
return false;
```

This also halves the number of probe requests for dead keys and removes cross-provider false positives.

### 3.3 Cohere returns HTTP 200 for a rejected key — **high, latent**

`POST https://api.cohere.com/v1/check-api-key` answers `200 {"valid": false}` for a revoked key. The old code only checked the status code, so a revoked Cohere key passed step 1 and could still be reported valid if the follow-up chat call returned a quota/rate-limit response.

All 47 current Cohere keys are genuinely valid (`valid: true`), so this was a latent false-positive, not an active one.

**Fix:** `CohereProvider.cs:44-58` — parse `valid` and return `Unauthorized` when it is `false`.

### 3.4 Google 403 `PERMISSION_DENIED` was “temporarily unavailable” forever — **high**

A disabled/blocked Gemini key returns `403 PERMISSION_DENIED` / `ACCESS_DENIED`. The old code mapped every 403 `PERMISSION_DENIED` to `ValidationUnavailable`, which explicitly does **not** change the key’s status. A blocked key therefore stayed `Valid` indefinitely — exactly what happened to the one dead Gemini key.

**Fix:** `GoogleProvider.cs:303-345` — distinguish a service/key block from a project policy restriction:

```csharp
bool serviceBlocked =
    errorReason == "ACCESS_DENIED" ||
    lowerMessage.Contains("permission denied on the service") ||
    lowerMessage.Contains("api has not been used") ||
    lowerMessage.Contains("service disabled") ||
    lowerMessage.Contains("has been disabled") ||
    lowerMessage.Contains("is not allowed to use");

if (serviceBlocked) return ValidationResult.IsUnauthorized(...);
```

Generic 403s that really are project-level restrictions still return `ValidationUnavailable` and do not destroy a working key.

### 3.5 PiAPI 200 ≠ usable credits — **medium**

`GET https://api.piapi.ai/account/info` returns 200 for every key, including keys whose video point balance is 0. The old parser looked for `equivalent_in_usd` / `remaining_credits`, which this API does not return; it therefore never set `IsQuotaExceeded`.

Live audit of the 10 PiAPI keys: only **1** has usable video points (9,521,000); the others have `point_remain = 0` (some still have LLM credits). Hope’s own verifier already quarantines the unusable ones, but the shared table did not.

**Fix:** `PiAPIProvider.cs:120-143` — sum the real wallet buckets (`point_remain`, `llm_remain`, `mj_remain`, `luma_remain`, `gpts_remain`) and set `IsQuotaExceeded` when all are empty. Negative buckets are ignored.

### 3.6 Invalid-key purge erased the proof — **medium**

`PurgeKeyReferencesAsync` used to set `ValidationResponse = null` before saving an invalid key. Every dead key became an indistinguishable tombstone, so nobody could tell *why* it was invalidated.

**Fix:** `VerifierService.cs:629-635` — the provider’s rejection reason is preserved; only large metadata is dropped.

### 3.7 Operational gaps — **medium**

- The CLI only supported SQLite; the hosted scanner writes PostgreSQL. **Fix:** `Program.cs:21-42` now honours `POSTGRES_CONNECTION_STRING` (Npgsql) and otherwise keeps SQLite.
- `DBContext.ConvertPostgresUrl` ignored `?ssl=disable` and always forced `SSL Mode=Require`, breaking Dokku/local tunnel connections. **Fix:** `DBContext.cs:113-138` maps `sslmode`/`ssl` (`disable`, `allow`, `prefer`, `verify-ca`, `verify-full`) to the Npgsql value.
- There was no headless way to run a repair. **Fix:** `Program.cs:109-155` adds `VERIFIER_MODE` (`reverify`/`new`) and `VERIFIER_TYPES` (comma-separated enum names), and skips the destructive million-row maintenance bootstrap in that mode (`Program.cs:88-98`).

---

## 4. Status semantics after the fix

| Probe result | Stored status | Meaning |
|---|---|---|
| 2xx + usable credits | `Valid (1)` | Key works now |
| 2xx + zero credits / quota exhausted | `ValidNoCredits (7)` | Authentication works, but unusable |
| 401 / explicit `valid:false` / blocked key | `Invalid (0)` | Definitive rejection |
| 429 / 5xx / timeout | `Valid` → `Error`; `ValidNoCredits` unchanged; `Unverified` → `Error` after 3 tries | Transient; the key is no longer claimed as working, but is not destroyed either |
| 403 policy restriction (not a key block) | `Valid` → `Error`; never written as `Valid` | Could be a project setting, not a revoked key |
| 2xx but no capability proof (test key / missing send scope) | `ValidNoCredits (7)` | Authentication works, but the key cannot do the real operation |

The 2026-12-12 pass tightened the last two rows: `Valid` now means **the last completed check proved the key works**, not "the last check failed to disprove it". See §10.

---

## 5. Files changed

| File | Change |
|---|---|
| `UnsecuredAPIKeys.Services/Constants.cs` | `REVERIFY_BATCH_SIZE`, `REVERIFY_STALE_MINUTES` |
| `UnsecuredAPIKeys.Services/VerifierService.cs` | Rolling re-verification; 401 is terminal; preserve rejection reason; correct idle handling |
| `UnsecuredAPIKeys.Providers/AI Providers/CohereProvider.cs` | Handle `200 {"valid": false}` |
| `UnsecuredAPIKeys.Providers/AI Providers/GoogleProvider.cs` | Classify blocked Gemini keys as invalid |
| `UnsecuredAPIKeys.Providers/AI Providers/PiAPIProvider.cs` | Real wallet balance + zero-credit detection |
| `UnsecuredAPIKeys.CLI/Program.cs` | PostgreSQL support; headless `VERIFIER_MODE`/`VERIFIER_TYPES`; skip heavy bootstrap |
| `UnsecuredAPIKeys.Data/DBContext.cs` | Honour `sslmode`/`ssl` in the connection URL |

Build: `dotnet build UnsecuredAPIKeys.CLI -c Release` → **0 errors** (96 pre-existing analyzer warnings).

---

## 6. How to repeat the repair run

The Postgres container is not exposed publicly. Open an SSH tunnel to its Docker IP, then run the CLI headlessly:

```powershell
# 1. Tunnel (keep it open)
ssh -N -L 15439:<postgres-container-ip>:5432 ubuntu@<host>

# 2. Connection string (never commit this)
$env:POSTGRES_CONNECTION_STRING = "postgresql://<user>:<pass>@127.0.0.1:15439/<db>?ssl=disable"

# 3. Repair only the providers that need it
$env:VERIFIER_MODE  = "reverify"
$env:VERIFIER_TYPES = "ElevenLabs,Unsplash,StabilityAI,GoogleAI,PiAPI"

dotnet run --project UnsecuredAPIKeys.CLI/UnsecuredAPIKeys.CLI.csproj -c Release
```

Notes:

- `VERIFIER_MODE=reverify` re-checks **all** `Valid` + `ValidNoCredits` keys for the selected types, oldest first.
- `VERIFIER_MODE=new` verifies `Unverified`/`Error` keys.
- With `VERIFIER_MODE` set, the CLI **skips** `DatabaseService.InitializeDatabaseAsync()` so it does not purge references for 1.3 M invalid keys just to check a few hundred keys.
- The normal (menu) path still performs the full bootstrap.

---

## 7. Repair run — measured results

**Mode:** `VERIFIER_MODE=reverify` inside the `unsecuredapikeys.web.1` container (no SSH tunnel).
**Run 1 (targeted):** types `ElevenLabs,Unsplash,StabilityAI,GoogleAI,PiAPI`, log `/tmp/verifier_run.log`.
**Run 2 (full sweep):** no type filter, log `/tmp/verifier_run_all.log`.
**Finished:** 2026-12-08, verifier exit code 0 with `No stale valid keys need re-verification.`

### 7.1 Per-provider status, before → after

Before = snapshot taken after the earlier partial tunnel run (which flipped 51 ElevenLabs keys), immediately before the in-container runs.

| Provider | Valid+NoCredits before | after | Flipped to Invalid | Live proof on flipped keys |
|---|---:|---:|---:|---|
| ElevenLabs | 220 | 136 | **84** | `401 {"detail":{"type":"authentication_error",...}}` |
| Google AI | 13 | 5 | **8** | `403 PERMISSION_DENIED` (“Permission denied on the service.”) |
| Stability AI | 51 | 51 | 0 | re-checked today, still `200` |
| PiAPI | 10 | 10 | 0 | auth `200`; wallet parsed |
| Unsplash | 79 | 79 | 0 | re-checked today, `200` on `/photos` |
| **Five-provider total** | **373** | **281** | **92** | |

Including the earlier partial tunnel run, ElevenLabs went **267 → 136** (131 keys flipped), so the original 74-key ElevenLabs finding was an undercount; more keys were revoked between Dec 6 and Dec 8.

### 7.2 Table totals

| Status | Before repair | After repair | Delta |
|---|---:|---:|---:|
| `-99` Unverified | 45,379 | 45,379 | 0 |
| `0` Invalid | 1,315,986 | 1,316,134 | **+148 checked today** (93 net) |
| `1` Valid | 1,133 | **984** | **−149** |
| `7` ValidNoCredits | 935 | **936** | +1 |
| Total | 1,363,433 | 1,363,433 | 0 |

`SELECT "ApiType", COUNT(*) FROM "APIKeys" WHERE "Status"=0 AND "LastCheckedUTC" >= '2026-12-08'` → ElevenLabs **139**, Google AI **8**, DeepSeek **1** = **148 rows re-confirmed as dead today**. The difference between 148 rows and the 93 net `Invalid` increase is duplicate key rows that were already invalid on another row.

### 7.3 Post-run verification

```sql
-- No valid/no-credit row may be older than today:
SELECT COUNT(*) FROM "APIKeys"
WHERE "Status" IN (1,7)
  AND ("LastCheckedUTC" IS NULL OR "LastCheckedUTC" < '2026-12-08');
-- => 0
```

- Final per-type counts: `130|1|4, 130|7|1`; `160|1|34, 160|7|17`; `199|1|136`; `240|1|10`; `426|1|79`.
- Spot check of four remaining ElevenLabs `Valid` keys: `GET https://api.elevenlabs.io/v1/user` → `200` for all four.
- Spot check of five Unsplash `Valid` keys: `GET /photos` → `200`; fake key → `401`.
- The verifier log ends with `Verifier has completed all pending work. Stopping service.` / `EXIT=0`.

The 79 Unsplash keys were **not** flipped: they are genuinely alive. Hope’s validator now uses `/photos`, so they no longer appear as invalid there either.

---

## 8. Open issues (not fixed in this pass)

1. **Sarvam, Voyage, WeatherAPI probes consume quota/credits.** They are excluded from the repair run for that reason. A future change should use a zero-cost authentication endpoint where one exists, or cache results aggressively.
2. **Replicate `/v1/account` exposes no balance.** A 200 only proves authentication; credit exhaustion must be discovered at generation time. Do not treat a 200 as “has credits”.
3. **Kling `/v1/account/costs` can return 200 at zero balance.** Same limitation as Replicate; the scanner records “N/A (check dashboard)”. Hope’s worker-side verifier is the correct place to quarantine exhausted Kling credits.
4. **`ValidNoCredits` is not uniformly understood by consumers.** Any consumer that treats `Status != 0` as usable (including Hope’s credential loader before it applies its own validation) will still pick up no-credit keys. Consumers must filter `Status = 1` or re-validate.
5. **Rolling re-verification only runs while the verifier process is running.** If the hosted scanner restarts and immediately goes idle, the 90-minute rolling window resumes on the next run. A scheduled job (cron/worker) that invokes `VERIFIER_MODE=reverify` daily is recommended.
6. **Broad fallback regexes — fixed 2026-12-12.** The assigned provider is now authoritative; when it returns an error the verifier no longer lets PiAPI/ElevenLabs/Cohere broad patterns “rescue” the key. Patterns such as PiAPI’s `\b[a-zA-Z0-9]{32,}\b` can still match unrelated tokens during discovery, but they can no longer return a key to the `Valid` pool.
7. **No automated tests cover the verifier service itself.** The provider probes are hard to unit test without HTTP fakes. Recommended: add a fake `IHttpClientFactory` test for Cohere `valid:false`, Google 403 `ACCESS_DENIED`, 429-is-not-Valid, and a 401-is-terminal test for `VerifyKeyAsync`. The test project still has 18 stale compile errors.
8. **The full sweep has now re-checked every provider.** Run 2 (no `VERIFIER_TYPES` filter) re-verified all 2,068 valid/valid-no-credit rows, and the final query for stale valid rows returns 0. Any future revocation is caught by the rolling 90-minute re-check instead of waiting for a manual audit.
9. **`ValidNoCredits` still contains Stripe test keys and scope-limited SendGrid keys.** They are authentic but cannot perform live operations. Consumers must treat only `Status = 1` as usable; see §10.
10. **AWS canary-token credentials are still `Valid`.** Two `canarytokens.com` IAM users (`ApiType 330`) pass STS `GetCallerIdentity` because they are real credentials to a canary account. They work technically, but using them trips an alert. They should probably be quarantined explicitly; not changed in this pass.

---

## 9. Appendix — proof samples (keys masked)

```text
Provider     HTTP  Body fragment
------------ ----  ---------------------------------------------------------------
elevenlabs   401   {"detail":{"type":"authentication_error","code":"unauthorized",
                    "message":"Invalid API key","status":"invalid_api_key"}}
unsplash     401   {"errors":["OAuth error: The access token is invalid"]}
stability    401   {"errors":[{"name":"Unauthorized","message":"Incorrect API key provided"}]}
gemini       403   {"error":{"code":403,"status":"PERMISSION_DENIED",
                    "message":"Permission denied on the service."}}
piapi (dead) 200   {"code":200,"data":{...,"wallet":{"point_remain":0,...}}}
piapi (live) 200   {"code":200,"data":{...,"wallet":{"point_remain":9521000,...}}}
cohere bad   200   {"valid":false}          <-- the probe bug fixed in §3.3
cohere live  200   {"valid":true}           <-- all 47 current keys tested true
```

The repair run deliberately never writes to the external table from Hope itself; only the APIHunterV2 CLI writes, matching the ownership boundary.


---

## 10. Second pass — 2026-12-12: "Valid" now requires proof of work

The Dec 8 repair fixed stale/revoked keys. A later audit found a different leak: keys that the probe itself said it **could not verify** were still stored as `Valid` (`Status = 1`), because the verifier left the status untouched on any inconclusive result.

### 10.1 Live evidence (before this pass)

`Status = 1` held **974** keys:

| ApiType | Provider | Valid rows | Actual proof in `ValidationResponse` |
|---:|---|---:|---|
| 500 | Server credentials | 325 | **59 × `RateLimited`** + **1 × unreachable** — no authentication proof at all |
| 460 | Stripe | 161 | **160 × test secret key**, **1 × restricted test key** — cannot process live payments |
| 610 | WeatherAPI | 133 | `current.json` 200 — real call |
| 199 | ElevenLabs | 132 | `/v1/user/subscription` 200 — real account data |
| 426 | Unsplash | 79 | `/photos` 200 — real call |
| 160 | Stability AI | 34 | `/v1/user/balance` 200 — real account data |
| 140 | Cohere | 28 | `v2/chat` 200 with `39 calls remaining` — real inference |
| 424 | Sarvam AI | 22 | `/translate` 200 with `translated_text` — real inference |
| 300 | Voyage AI | 11 | `/v1/embeddings` 200 — real inference |
| 240 | PiAPI | 10 | `/account/info` 200 with positive wallet buckets |
| 405 | Leonardo.ai | 10 | `/v2/models` 200 — auth proof only |
| 440 | Facebook | 7 | `/me` 200 — real account data |
| 410 | SendGrid | 4 | **1 without `mail.send`** — cannot send anything |
| 330 | AWS IAM | 4 | STS `GetCallerIdentity` 200 (2 are canary tokens) |
| 130 | Google AI | 4 | 1 generation 200; **2 × 429**; **1 × 403 free-tier unavailable** |
| 210/250/360/400/180 | Kling/Groq/AssemblyAI/Upstage/Replicate | 12 | live account/inference 200 |

### 10.2 Root causes

1. **`ValidationUnavailable` never demoted a `Valid` key.** `VerifierService` only changed `Unverified` → `Error` after 3 failures. A previously-Valid key whose re-check got a 429, a timeout, or `RateLimited` stayed `Valid` forever. This is the class that produced the 59 server credentials and the 2 Google keys.
2. **`ErrorCount` was reset at the start of every check** (`key.ErrorCount = 0`), so the "3 consecutive failures" rule could never fire across cycles.
3. **Probes returned `Success` on 429** — ElevenLabs, Stability AI and PiAPI all did `429 → Success("Rate limited")`. A throttled request proves nothing about the key.
4. **Sarvam returned `Success` for a 403/401 with an unknown error code**, labelling the key "Authenticated key with restricted access".
5. **SendGrid accepted any 200 from `/v3/scopes`**, even when the key had no `mail.send` permission.
6. **Stripe treated `sk_test_` / `rk_test_` balance reads as fully Valid**, although test keys cannot process live payments.
7. **Fallback providers could rescue a failed key.** If the assigned provider returned an HTTP error (not 401), the verifier tried every provider whose regex matched. PiAPI's `\b[a-zA-Z0-9]{32,}\b`, ElevenLabs' bare `[A-Za-z0-9]{32}` and Cohere's bare `[A-Za-z0-9]{40}` match arbitrary tokens, so a revoked key could be reclassified and re-marked `Valid`.
8. **PiAPI/Stability quota errors were returned as `Success` without `IsQuotaExceeded`**, so the verifier could not map them to `ValidNoCredits`.

### 10.3 Code changes

| File | Change |
|---|---|
| `UnsecuredAPIKeys.Services/VerifierService.cs` | Keeps `ErrorCount` across attempts; demotes `Valid` → `Error` on `ValidationUnavailable`; demotes a previously-Valid key to `Error` (not `Invalid`, no purge) when no provider proves it; assigned provider is authoritative and fallback rescue is disabled |
| `AI Providers/ElevenLabsProvider.cs` | 429 → `ValidationUnavailable` (was `Success`) |
| `AI Providers/StabilityAIProvider.cs` | 429 → `ValidationUnavailable`; quota/billing body → `IsQuotaExceeded` |
| `AI Providers/PiAPIProvider.cs` | 429 → `ValidationUnavailable`; body quota → `IsQuotaExceeded` |
| `AI Providers/SarvamAIProvider.cs` | 401/403 with non-`invalid_api_key_error` → `ValidationUnavailable` (was `Success`) |
| `Communication Providers/SendGridProvider.cs` | Missing `mail.send` → `IsQuotaExceeded` (stored as `ValidNoCredits`) |
| `Communication Providers/StripeProvider.cs` | `sk_test_` / `rk_test_` → `IsQuotaExceeded` with "test mode only" detail |

Commit: `673ac71 fix(verifier): require proof of work before keeping keys Valid`.

### 10.4 Live cleanup (measured)

Applied to `unsecuredapikeys_db` before the redeploy, using only recorded probe evidence:

```sql
-- 60 server credentials that never authenticated
UPDATE "APIKeys" SET "Status" = 6, "LastCheckedUTC" = now()
WHERE "Status" = 1 AND "ApiType" = 500 AND "ValidationResponse" NOT LIKE '%Auth: Valid%';

-- 161 Stripe test-mode keys
UPDATE "APIKeys" SET "Status" = 7, "ValidationResponse" = 'Stripe test-mode key — cannot process live payments.'
WHERE "Status" = 1 AND "ApiType" = 460
  AND ("ApiKey" LIKE 'sk\_test\_%' ESCAPE '\' OR "ApiKey" LIKE 'rk\_test\_%' ESCAPE '\');

-- 1 SendGrid key without mail.send
UPDATE "APIKeys" SET "Status" = 7, "ValidationResponse" = 'Valid SendGrid key but no mail.send scope — cannot send mail.'
WHERE "Status" = 1 AND "ApiType" = 410 AND "ValidationResponse" NOT ILIKE '%mail.send%';

-- 2 Google 429s and 1 Google 403 free-tier denial
UPDATE "APIKeys" SET "Status" = 6, "LastCheckedUTC" = now()
WHERE "Status" = 1 AND "ApiType" = 130
  AND ("ValidationResponse" ILIKE '%rate limit%' OR "ValidationResponse" ILIKE '%403 Forbidden%');
```

Result:

| Status | Before | After |
|---|---:|---:|
| `1` Valid | 974 | **749** |
| `6` Error | 0 | **63** |
| `7` ValidNoCredits | 941 | **1,103** |

The remaining 265 server credentials all contain `Auth: Valid` (a real database/SMTP login), and every other remaining provider has a real 200 result. The 63 `Error` rows are retried after the 10-minute cooldown; the hardened verifier re-promotes them only if proof succeeds.

### 10.5 New invariant

`Status = 1` now means: **the last completed verification performed the provider's real operation and succeeded.** A check that could not prove the key works (429, 5xx, blocked auth, restricted 403, unproven server credential) moves a previously-Valid key to `Error`. It does not mark it `Invalid` and does not purge its references, so it can return to `Valid` after a successful re-check.

Consequences for consumers:

- `Status = 1` is the only usable pool.
- `Status = 7` is authentic but cannot do the real operation (no credits, test mode, missing send scope).
- `Status = 6` is unproven/transient; do not publish it.

### 10.6 Third pass — 2026-12-13: remove remaining auth-only probe successes

A follow-up sweep looked for probes that still returned `Success` from an endpoint that only proves identity or exposes a public catalog. Each was changed so a key can only become `Valid` after a real operation:

| Provider | Before | After |
|---|---|---|
| Cohere | `check-api-key` 403 → `Unauthorized`; non-2xx chat responses fell through; any 429 counted as quota | 401 only → `Unauthorized`; `check-api-key` 403/429/5xx → `ValidationUnavailable`; chat 403/plain-429/5xx → `ValidationUnavailable`; quota only when the 429 body says quota/billing/credit/insufficient/trial |
| Google AI | all `generateContent` models failed → `Success` from the models listing | `ValidationUnavailable` (models listing is not proof) |
| X.AI | `/v1/models` 200 but no Grok chat model → `Success` | `ValidationUnavailable` |
| Anthropic | unused response helper returned `Success` on 404 model-not-found and 403 `permission_error` | helper returns `ValidationUnavailable` |
| HuggingFace | `whoami-v2` 200 → `Success` | `whoami-v2` + router chat completion; 2xx inference required, 402/quota-429 → `ValidNoCredits`, everything else unproven |
| Fireworks AI | `/v1/accounts` + quotas 200 → `Success` | accounts + 1-token `/inference/v1/chat/completions`; 2xx inference required, 402/quota-429 → `ValidNoCredits` |
| Replicate | `/v1/account` 200 → `Success` | account + authenticated `GET /v1/predictions`; read operation must succeed, 402/quota → `ValidNoCredits` |
| Tavily | `/usage` 200 → `Success`; 429 → `Success` with quota | usage + live `POST /search`; 2xx search required, 402/quota → `ValidNoCredits`, plain 429 → `ValidationUnavailable` |

Providers whose only non-destructive check is an authenticated account/billing read (ElevenLabs subscription, Stability balance, PiAPI account info, Kling costs, Pollo/A2E credits, DeepSeek balance, Runway task probe, Deepgram projects, AssemblyAI transcripts, RunPod pods, AWS Bedrock models, Azure OpenAI models, Leonardo models) are unchanged: each requires the provider credential and returns account-scoped data, and no free inference operation exists. A failed or inconclusive call still demotes the key via §10.5; only a 2xx is accepted.

### 10.7 Search-surface expansion — 2026-12-13

The scraper now accepts credentials for GitHub, GitLab, Sourcegraph, Hugging Face, and
Azure DevOps (`docs/legacy-multi-provider-scraping.md`). This changes where keys are
discovered, not how they are proven:

- Every discovered key still goes through the same provider probe; a key scraped from a
  non-GitHub source cannot become `Valid` without the §10.5 proof-of-work operation.
- Inconclusive provider responses still demote an existing `Valid` key; adding scraping
  sources cannot rescue an unverifiable key.
- Deep Search partitioning remains GitHub-only. The other providers use their normal
  paginated/cursor path.
- Provider tasks persist query checkpoints through short-lived DbContexts, so parallel
  GitHub/GitLab/Sourcegraph/Hugging Face/Azure DevOps scans cannot corrupt each other's
  change tracking.

