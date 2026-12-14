# Legacy multi-provider scraping

The production scraper still runs on the legacy cursor pipeline because the durable
scheduler flags (`CredentialScheduler:Enabled`, `CredentialScheduler:MasterScraperClaimsEnabled`)
are unset. Before this change that pipeline only dispatched GitHub and GitLab credentials,
even though the durable adapter platform already registered seven provider adapters.

## What the legacy pipeline now does

- Loads every enabled, non-archived credential whose provider kind has a legacy bridge:
  GitHub, GitLab, Sourcegraph, Hugging Face, and Azure DevOps. Legacy `SearchProvider = 0`
  rows are still normalized to GitHub.
- Groups credentials by provider kind, gives each kind its own rotation cursor, and runs
  every configured provider in parallel for each query.
- Keeps Deep Search partitioning GitHub-only. All other providers use their normal
  paginated/cursor path because the partition qualifiers are GitHub-specific.
- Passes the non-secret provider-instance snapshot (scheme, host, port, base path,
  settings JSON) to the bridge so self-hosted/enterprise endpoints do not fall back to
  public defaults.
- Fetches file content through the provider's `ApiContentUrl` with provider-appropriate
  authentication (GitLab `PRIVATE-TOKEN` + Bearer, Azure DevOps Basic PAT, Hugging Face
  Bearer, Sourcegraph `Authorization: token <pat>`). GitHub keeps its
  `raw.githubusercontent.com` fallback and `main` → `master` retry.

## Bridges

| Provider | Legacy bridge | Auth | Search surface |
|---|---|---|---|
| GitHub | existing `GitHubSearchProvider` | token required | Code Search API |
| GitLab | existing `GitLabSearchProvider` | token required | `/search?scope=blobs` |
| Sourcegraph | `SourcegraphSearchProvider` | token optional, recommended | `/.api/search/stream` SSE |
| Hugging Face | `HuggingFaceSearchProvider` | token optional | Hub model/dataset/Space enumeration + tree walk |
| Azure DevOps | `AzureDevOpsSearchProvider` | PAT required | `almsearch.dev.azure.com` Code Search |

## Adding credentials for the new providers

The Telegram credential command now accepts an optional provider selector:

```
/add_token sourcegraph <token>
/add_token huggingface <token>
/add_token azure <token>
```

`hf_` tokens are routed to Hugging Face and `sgp_`/`sgs_` tokens to Sourcegraph
automatically; everything else keeps the GitHub default. Administrators can also pass
a provider selector through `/add_token_for <userId> [provider] <token>`.

The HTTP credential route `POST /api/Config/github-token` (kept for compatibility)
accepts an optional `provider` field in the JSON body with the same names. Azure DevOps
is stored even when the instance settings do not yet contain an `Organization`; the
response returns a warning that scraping will fail until the instance is configured.

The dashboard token form has a provider selector next to the token field. The
compatibility listing route `GET /api/Status/github-tokens` now returns credentials for
all providers, including a `provider` label per row, and accepts an optional
`?provider=Sourcegraph` filter. Deletion still works by credential id regardless of
provider.

Gitea and Forgejo remain durable-path only. They are self-hosted providers with no
canonical default instance, the legacy `ISearchProvider` signature has no settings
channel of its own, and `DBContext.GetOrCreateDefaultProviderInstance` intentionally
does not seed a default for them. They can be enabled when their instances and tokens
are created through the durable platform.

## Operational notes

- Azure DevOps requires the instance `SettingsJson` to contain `Organization` (and
  optionally `Project`). A missing organization fails that bridge explicitly instead of
  falling back to an unscoped search.
- Sourcegraph's edge can answer `200 OK` with a Cloudflare HTML challenge. The bridge
  treats any non-`text/event-stream` successful response as a failure so a blocked
  search is never mistaken for "zero matches".
- Hugging Face has no code-search endpoint. The bridge searches recently modified
  models, datasets, and Spaces, walks each repository tree, and scans only the small
  set of secret-bearing file types. Results are bounded per page.
- New provider credentials must be created with a valid `ProviderInstanceId`; the
  loader falls back to the schema default stable id only for legacy rows that predate
  the instance table.
- Credential protection, fingerprinting, and readiness accept every supported
  `SearchProviderEnum` kind (not just GitHub/GitLab). Do not reintroduce
  GitHub/GitLab-only identity checks; they make `/add_token` fail with
  "Credential fingerprint identity is invalid" for the other providers.
- Sourcegraph file content is fetched from `https://sourcegraph.com/{repo}@{rev}/-/raw/{path}`.
  The revision must be addressed with `@rev`; `/-/raw/{rev}/{path}` returns 404.
- Query checkpoint writes use a short-lived `DbContext` per provider task. The shared
  scraper context is reserved for the single GitHub Deep Search task, so parallel
  providers cannot trip EF Core's single-threaded change tracker.
