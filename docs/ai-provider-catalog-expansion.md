# AI Provider Catalog Expansion

Date: 2026-12-14
Status: Implemented (generated catalog + generic verifiers + smoke test)

## Result (2026-12-15)

- **271 catalog credential families** generated from the models.dev snapshot, each
  with a scraper regex and a verifier (266 OpenAI-compatible, 5 Anthropic-compatible).
- **272 env-var seed queries**, grouped under `Catalog AI Providers` in Telegram.
- **36 groups excluded** because they need account/host/project context, use
  non-key credentials, are local runtimes, or are already covered by a hand-written
  provider with a stronger verifier. Full inventory: `docs/provider-catalog-report.md`.
- Hand-written providers keep precedence: catalog specs are merged after reflection
  providers and skipped when the `ApiType` is already registered.
- Regenerate with:
  `dotnet run --project tools/CatalogGenerator -- <models.dev api.json> <repoRoot>`
- Validate generated patterns/lookups with:
  `dotnet run --project tools/CatalogSmokeTest -c Release`

## Goal

Cover every AI API provider in the OpenCode / models.dev catalog with both:

1. **Scraper** - detect leaked credentials for that provider on GitHub.
2. **Verifier** - prove the credential works (capability proof, not identity-only).

The unit is the **provider** (credential issuer + API endpoint), not each model.
One key works for every model a provider serves. The model catalog is used only
to pick a cheap model for the capability test.

## Catalog facts (models.dev snapshot, 2026-12-14)

- **330 providers** total.
- **289** use `@ai-sdk/openai-compatible`; **288** of those expose an HTTP base URL.
- **41** use native protocols (`@ai-sdk/anthropic`, `@ai-sdk/openai`, `@ai-sdk/google`,
  `@ai-sdk/azure`, `@ai-sdk/amazon-bedrock`, `@ai-sdk/cohere`, `@ai-sdk/mistral`,
  `@ai-sdk/xai`, `@ai-sdk/groq`, `@ai-sdk/cerebras`, `@ai-sdk/togetherai`,
  `@ai-sdk/perplexity`, `@ai-sdk/gateway`, `watsonx`, etc.).
- **324 unique env var names**; **307 distinct env-var sets** (regional and plan
  variants share the same key: `DASHSCOPE_API_KEY`, `ZHIPU_API_KEY`,
  `MINIMAX_API_KEY`, `MOONSHOT_API_KEY`, `STEPFUN_API_KEY`, `XIAOMI_API_KEY`, etc.).
- **301 unique base URLs**.
- Current project: **37 AI provider classes**.

## Why a catalog engine, not 300 hand-written classes

Hand-writing 300 provider classes duplicates the same OpenAI-compatible
verification logic and makes catalog updates unmaintainable. Instead:

1. **Snapshot the catalog** from `https://models.dev/api.json` and generate C# specs
   with `tools/CatalogGenerator` (the snapshot itself is not committed).
2. **Normalize** each entry: id, display name, env vars, base URL, protocol,
   model list, cheapest verification model, known key prefixes, regional fallbacks.
3. **Generate stable enum values** for catalog providers (content-derived `10000+`)
   and map them to the AI & LLM category. Existing 37 providers keep their enum
   values and bespoke verifiers; catalog groups that would duplicate them are
   skipped so the bespoke verifier keeps ownership.
4. **Generic provider class** for OpenAI-compatible providers:
   - Scraper patterns generated from the provider's env var names and known prefixes.
   - Verifier: `GET /models` (auth) -> `POST /chat/completions` with the cheapest
     text model, `max_tokens: 1` (capability proof).
5. **Native adapters** for catalog entries that use `@ai-sdk/anthropic`: a generic
   Anthropic-compatible verifier (`/messages`, `x-api-key` with Bearer fallback).
   Other native SDKs are covered by existing bespoke providers or excluded.
6. **Registry integration**: `ApiProviderRegistry` merges reflection-discovered
   providers with catalog instances.

## Scraper design

Two detection strategies, both returning **only the key** via capture group 1:

- **Prefix-based** (strongest): providers with a unique key prefix
  (`nvapi-`, `bfl_`, `fc-`, `e2b_`, `pcsk_`, `sk-or-v1-`, `gsk_`, `xai-`, `r8_`, `fw_`,
  `hf_`, `sk-ant-`, etc.). A bare prefix regex is safe.
- **Context-based** for generic keys (`sk-...`, 32-char alphanumerics, etc.):
  regex anchored on the provider's env var names and aliases, e.g.
  `(?i)\bNVIDIA_API_KEY\b\s*[:=]\s*['"]?(?<key>[A-Za-z0-9_.-]{16,})`.
  Never add a bare `sk-...` pattern for catalog providers; it would steal every
  generic key from other providers.

Required fixes in existing code:

- `WorkerSecretExtractor` currently uses `match.Value`; switch it to `Groups[1]`
  when present (matching `ScraperService`) so context-anchored patterns store the
  key, not the assignment text.
- Ensure duplicate matches of the same key across aliases resolve to the most
  specific provider (prefix wins over context).
- Keep verification fallback semantics: context patterns will not match a bare
  key, so generic keys will not be broadcast to 300 providers.

### Search query budget

The catalog emits one targeted query per documented env var (272 total), all
grouped under `Catalog AI Providers` so they never clutter the main Telegram menu
and only run when explicitly selected. Existing broad queries (`sk-`,
`AI_API_KEY`, `extension:env`, etc.) are unchanged, and every fetched file is still
scanned with all compiled catalog patterns, so one broad query can surface many
providers.

## Verifier design

For every provider, `Valid` requires a completed capability call:

- OpenAI-compatible: chat completion (1 token) on the cheapest non-deprecated text
  model from the catalog. `/models` alone is auth-only and must not produce `Valid`.
- Anthropic-compatible: `POST /messages` with `x-api-key`, `anthropic-version`,
  `max_tokens: 1`.
- Existing bespoke providers keep their current proof logic.
- Status mapping follows `VERIFIER_PROBLEMS.md`:
  - 2xx chat/messages -> `Valid` (only proof accepted)
  - 402/explicit quota body -> `Valid` + `IsQuotaExceeded` -> `ValidNoCredits`
  - 429/5xx/timeout/unproven -> `ValidationUnavailable`/`NetworkError`
  - 401/403 on the capability call -> `Unauthorized`
  - 2xx with a JSON error payload -> never `Valid`
- A `/models` 200 is treated as auth metadata only, never proof: several
  providers expose public model listings, so the 1-token inference call decides.
- `ValidationUnavailable` never marks a key `Invalid`; re-checks demote a
  previously-`Valid` key to `Error` until it is proven again.

Providers that need extra context (Azure resource name, Cloudflare account ID,
Databricks host, Snowflake account, watsonx project ID, Bedrock region, Vertex
service account, SAP service key, GitLab token) get best-effort context extraction
or are marked verification-unavailable. They are still discovered by the scraper.

## Coverage tiers

- **Tier A - OpenAI-compatible (288 entries, ~280 real providers after alias
  collapse)**: generic scraper + verifier. Covers NVIDIA, Moonshot/Kimi, SambaNova,
  Z.AI/Zhipu, Alibaba/Qwen, Nebius, Novita, SiliconFlow, Friendli, Baseten, Chutes,
  Requesty, Meta, Vercel, Xiaomi, Tencent, StepFun, Volcengine, etc.
- **Tier B - native protocols (~30 entries after existing coverage)**: Anthropic
  (exists), Google (exists), Azure (exists), Bedrock (exists), Cohere (exists),
  Mistral (exists), xAI (exists), Groq (exists), Cerebras (exists), Together
  (exists), Perplexity (exists), OpenAI (exists), OpenRouter (exists); add
  MiniMax (Anthropic-compatible), Meta, Vercel AI Gateway, Cloudflare Workers AI,
  Cloudflare AI Gateway, Vertex, IBM watsonx, SAP AI Core, GitLab Duo, Databricks,
  Snowflake Cortex, GitHub Copilot, QVAC, SaladCloud, AIHubMix, Venice, etc.
- **Tier C - excluded from key-only verification**: local/self-hosted runtimes
  (Ollama, vLLM, LM Studio, etc., no API key), OAuth-only services, and cloud IAM
  credential pairs (handled under existing AWS/GCP/Azure providers).

## Honest limitations

- Generic `sk-...` keys are only attributable when the env var name, SDK name, or
  base URL appears near the key. A bare generic key cannot be reliably assigned to
  one of hundreds of providers.
- Reseller/gateway entries often share the same upstream models and have no
  documented key prefix. They will have lower detection volume than direct
  providers.
- Some providers require a non-key identifier (account ID, host, project, region).
  A bare leaked key cannot be verified without that context.
- Verifying thousands of keys costs money/rate limit; use the cheapest model,
  1-token calls, per-provider throttles, and skip one provider while another is
  rate-limited.

## Implementation phases

1. **Catalog pipeline**: snapshot script, generated enum section, category mapping,
   display-name helper, registry merge. ✅
2. **Generic OpenAI-compatible provider**: scraper regex generation + verifier
   (`/models` + 1-token chat). ✅
3. **Native adapters**: Anthropic-compatible generic verifier. ✅ (other native SDKs
   reuse bespoke providers or are excluded)
4. **Scraper query plan**: targeted seed queries, worker extractor capture-group fix. ✅
5. **UI/Telegram**: catalog grouped in one entry, paginated/truncated stat output. ✅
6. **Staging validation**: deterministic smoke test across all patterns and lookups;
   live probes with fake keys. ✅ (user-provided key test happens after deploy)

## Key files

- `tools/CatalogGenerator/Program.cs` (catalog -> C# generator)
- `tools/CatalogSmokeTest/Program.cs` (pattern/lookup smoke test)
- `UnsecuredAPIKeys.Data/Common/CommonEnums.cs` (enum + generated section)
- `UnsecuredAPIKeys.Providers/Catalog/ApiCatalog.g.cs` (generated specs)
- `UnsecuredAPIKeys.Providers/Catalog/*.cs` (spec model, patterns, generic verifiers)
- `UnsecuredAPIKeys.Services/DatabaseService.cs` (`GetCategoryForApiType`, seed queries)
- `UnsecuredAPIKeys.Providers/ApiProviderRegistry.cs` (merge catalog providers)
- `UnsecuredAPIKeys.Services/WorkerSecretExtractor.cs` (capture group fix)
- `UnsecuredAPIKeys.Services/ScraperService.cs` (`InferProviderFromQuery`)
- `UnsecuredAPIKeys.Services/VerifierService.cs` (proof-of-work invariants)
- `UnsecuredAPIKeys.Services/Telegram/TelegramBotService.cs` (provider grouping)
- `docs/provider-catalog-report.md` (generated included/excluded inventory)
