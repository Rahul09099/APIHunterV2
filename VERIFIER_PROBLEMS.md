# APIHunterV2 Verifier — Problems, Fixes, and Repair Run

**Date:** 2026-12-08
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
| 429 / 5xx / timeout | unchanged (`Valid` stays `Valid`, `Unverified` → `Error` after 3 tries) | Transient; do not destroy a key |
| 403 policy restriction (not a key block) | unchanged | Could be a project setting, not a revoked key |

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
6. **Broad fallback regexes remain a false-positive risk.** With 401 now terminal, the main risk is gone, but patterns such as PiAPI’s `\b[a-zA-Z0-9]{32,}\b` still match unrelated tokens. Consider tagging patterns as “strong”/“weak” and only allowing weak patterns for discovery, never for fallback verification.
7. **No automated tests cover the verifier service itself.** The provider probes are hard to unit test without HTTP fakes. Recommended: add a fake `IHttpClientFactory` test for Cohere `valid:false`, Google 403 `ACCESS_DENIED`, and a 401-is-terminal test for `VerifyKeyAsync`.
8. **The full sweep has now re-checked every provider.** Run 2 (no `VERIFIER_TYPES` filter) re-verified all 2,068 valid/valid-no-credit rows, and the final query for stale valid rows returns 0. Any future revocation is caught by the rolling 90-minute re-check instead of waiting for a manual audit.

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
