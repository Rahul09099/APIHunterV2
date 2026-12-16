using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Spectre.Console;
using System.Collections.Concurrent;
using System.Linq;
using System.Net.Http.Json;
using UnsecuredAPIKeys.Data;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Data.DTOs;
using UnsecuredAPIKeys.Data.Models;
using UnsecuredAPIKeys.Providers;
using UnsecuredAPIKeys.Providers._Interfaces;
using UnsecuredAPIKeys.Providers.Catalog;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Services;

/// <summary>
/// Scraper service for finding API keys on GitHub.
/// </summary>
public class ScraperService
{
    private readonly DBContext _dbContext;
    private readonly IDbContextFactory<DBContext> _dbContextFactory;
    private readonly IHttpClientFactory _httpClientFactory;
    private readonly ILogger<ScraperService>? _logger;
    private readonly ICredentialGrantEvaluator _grantEvaluator;
    private readonly CredentialMaterialAccessService? _materialAccessService;
    private readonly IReadOnlyList<IApiKeyProvider> _providers;
    private CancellationTokenSource? _cancellationTokenSource;
    private readonly SemaphoreSlim _parallelSemaphore = new(4); // Limit concurrency for Render Free Tier (512MB RAM)

    // Pre-compiled regex patterns for performance (compiled once at startup, not per-file)
    private readonly IReadOnlyList<(IApiKeyProvider Provider, System.Text.RegularExpressions.Regex Regex)> _compiledPatterns;

    private int _newKeysFound;
    private int _duplicateKeysFound;
    private readonly SearchProviderAdapterRegistry _adapterRegistry;
    private readonly MasterSearchOperationService? _masterOperations;

    // Provider dispatch runs in parallel, but CredentialMaterialAccessService reads
    // through the scoped DbContext. Serialize that read so EF Core never sees two
    // concurrent operations on one context.
    private readonly SemaphoreSlim _credentialDecryptGate = new(1, 1);

    // Provider kinds whose adapters expose the legacy ISearchProvider bridge. Keep this
    // list in sync with the adapters that implement ISearchProvider; loading an extra
    // kind would make GetSearchProvider throw mid-scrape.
    private static readonly SearchProviderEnum[] LegacySearchProviderKinds =
    [
        SearchProviderEnum.GitHub,
        SearchProviderEnum.GitLab,
        SearchProviderEnum.Sourcegraph,
        SearchProviderEnum.HuggingFace,
        SearchProviderEnum.AzureDevOps
    ];

    // Non-secret instance snapshots (scheme/host/base path/settings) keyed by StableId.
    // Legacy bridges need them for non-default endpoints; refreshed at the start of a run.
    // Concurrent because provider tasks may lazily add a disabled instance snapshot.
    private ConcurrentDictionary<Guid, SearchProviderInstance> _providerInstances = new();

    // Worker Mode Properties
    public bool IsWorkerMode { get; set; } = false;
    public string? MasterApiUrl { get; set; }
    public string? NodeToken { get; set; }

    // Helper class to manage token index across async calls
    private class TokenCursor
    {
        public int Index { get; set; }
    }

    // Helper class to track deep search statistics
    private class DeepSearchStats
    {
        public int TotalRangesSearched { get; set; }
        public int TotalResultsFound { get; set; }
        public int NewKeysFound { get; set; }
        public int DuplicateKeysFound { get; set; }
        public DateTime SearchStartDate { get; set; }
        public DateTime SearchEndDate { get; set; }
    }

    // ── Distributed Scrape Lock ───────────────────────────────────────────────
    // Uses ApplicationSettings table as a lightweight mutex.
    // Key format:  scrape_lock:<queryId>
    // Value format: <nodeIdentifier>|<ISO8601 timestamp>
    // A lock is considered stale after 15 minutes (covers the longest scrape cycle).

    private const string LockPrefix = "scrape_lock:";
    private static readonly TimeSpan LockTtl = TimeSpan.FromMinutes(15);

    private string NodeIdentifier =>
        NodeToken ?? Environment.GetEnvironmentVariable("RENDER_EXTERNAL_URL") ?? "master";

    /// <summary>
    /// Try to acquire a scrape lock for a query.
    /// Returns true if the lock was acquired (this node should proceed).
    /// Returns false if another node already holds a fresh lock (skip this query).
    /// </summary>
    private async Task<bool> TryAcquireScrapeQueryLockAsync(long queryId, CancellationToken ct)
    {
        var key = $"{LockPrefix}{queryId}";
        var now = DateTime.UtcNow;

        try
        {
            var existing = await _dbContext.ApplicationSettings
                .AsNoTracking()
                .FirstOrDefaultAsync(s => s.Key == key, ct);

            if (existing != null)
            {
                // Parse existing lock: "nodeId|timestamp"
                var parts = existing.Value.Split('|');
                if (parts.Length == 2 && DateTime.TryParse(parts[1], out var lockedAt))
                {
                    var age = now - lockedAt;
                    if (age < LockTtl && parts[0] != NodeIdentifier)
                    {
                        // Another node holds a fresh lock — skip
                        _logger?.LogDebug("Query {Id} locked by {Node}, skipping", queryId, parts[0]);
                        return false;
                    }
                }
                // Lock is stale or belongs to us — overwrite it
                await _dbContext.ApplicationSettings
                    .Where(s => s.Key == key)
                    .ExecuteDeleteAsync(ct);
            }

            // Insert our lock
            _dbContext.ApplicationSettings.Add(new ApplicationSetting
            {
                Key = key,
                Value = $"{NodeIdentifier}|{now:O}",
                Description = "Scrape lock — auto-expires after 15 min"
            });
            await _dbContext.SaveChangesAsync(ct);
            return true;
        }
        catch (Exception ex)
        {
            // If lock acquisition fails (e.g. race condition unique constraint), skip the query
            _logger?.LogDebug("Lock acquisition failed for query {Id}: {Msg}", queryId, ex.Message);
            return false;
        }
    }

    /// <summary>Release the scrape lock for a query when done.</summary>
    private async Task ReleaseScrapeQueryLockAsync(long queryId)
    {
        var key = $"{LockPrefix}{queryId}";
        try
        {
            await _dbContext.ApplicationSettings
                .Where(s => s.Key == key && s.Value.StartsWith(NodeIdentifier + "|"))
                .ExecuteDeleteAsync();
        }
        catch (Exception ex)
        {
            _logger?.LogDebug("Lock release failed for query {Id}: {Msg}", queryId, ex.Message);
        }
    }

    public ScraperService(
        DBContext dbContext,
        IDbContextFactory<DBContext> dbContextFactory,
        IHttpClientFactory httpClientFactory,
        ILogger<ScraperService>? logger = null,
        ICredentialGrantEvaluator? grantEvaluator = null,
        CredentialMaterialAccessService? materialAccessService = null,
        SearchProviderAdapterRegistry? adapterRegistry = null,
        MasterSearchOperationService? masterOperations = null)
    {
        _dbContext = dbContext;
        _dbContextFactory = dbContextFactory;
        _httpClientFactory = httpClientFactory;
        _logger = logger;
        _grantEvaluator = grantEvaluator ?? new CredentialGrantEvaluator(dbContext);
        _materialAccessService = materialAccessService;
        _masterOperations = masterOperations;
        _providers = ApiProviderRegistry.ScraperProviders;
        _adapterRegistry = adapterRegistry ??
            SearchProviderAdapterRegistration.CreateDefaultRegistry(httpClientFactory);

        // Pre-compile all regex patterns once at startup for performance
        var compiled = new List<(IApiKeyProvider, System.Text.RegularExpressions.Regex)>();
        foreach (var provider in _providers)
        {
            foreach (var pattern in provider.RegexPatterns)
            {
                try
                {
                    compiled.Add((provider, new System.Text.RegularExpressions.Regex(
                        pattern,
                        System.Text.RegularExpressions.RegexOptions.Compiled | System.Text.RegularExpressions.RegexOptions.IgnoreCase,
                        TimeSpan.FromSeconds(2))));
                }
                catch (Exception ex)
                {
                    _logger?.LogWarning("Invalid regex pattern '{Pattern}' for provider {Provider}: {Error}", pattern, provider.ProviderName, ex.Message);
                }
            }
        }
        _compiledPatterns = compiled;
    }

    private ISearchProvider GetSearchProvider(SearchProviderEnum providerEnum)
    {
        var adapter = _adapterRegistry.GetRequiredAdapter(providerEnum);
        AdapterKindGuard.RequireMatchingKind(adapter.ProviderKind, providerEnum);

        return adapter as ISearchProvider
            ?? throw new InvalidOperationException(
                $"The registered adapter for Provider Kind '{providerEnum}' does not expose the legacy search bridge.");
    }

    private async Task<SchedulerPrincipal?> ResolveMasterPrincipalAsync(
        long? initiatingTelegramId,
        CancellationToken cancellationToken)
    {
        if (initiatingTelegramId is null or 0)
        {
            return SchedulerPrincipal.System;
        }

        if (initiatingTelegramId < 0)
        {
            return null;
        }

        var adminChatIdStr = Environment.GetEnvironmentVariable("TELEGRAM_ADMIN_CHAT_ID");
        var isSuperAdmin = long.TryParse(adminChatIdStr, out var adminChatId) && initiatingTelegramId == adminChatId;

        var subscriber = await _dbContext.TelegramSubscribers
            .AsNoTracking()
            .Where(candidate => candidate.TelegramId == initiatingTelegramId.Value)
            .Select(candidate => new { candidate.TelegramId, candidate.IsAdmin })
            .SingleOrDefaultAsync(cancellationToken);

        if (subscriber is not null)
        {
            return SchedulerPrincipal.ForTelegram(subscriber.TelegramId, subscriber.IsAdmin || isSuperAdmin);
        }

        return SchedulerPrincipal.ForTelegram(initiatingTelegramId.Value, isSuperAdmin);
    }

    private static SearchProviderEnum NormalizeProviderKind(SearchProviderEnum providerKind) =>
        (int)providerKind == 0 ? SearchProviderEnum.GitHub : providerKind;

    private static Guid DefaultInstanceStableId(SearchProviderEnum providerKind) => providerKind switch
    {
        SearchProviderEnum.GitHub => ProviderInstanceSchema.DefaultGitHubStableId,
        SearchProviderEnum.GitLab => ProviderInstanceSchema.DefaultGitLabStableId,
        SearchProviderEnum.Sourcegraph => ProviderInstanceSchema.DefaultSourcegraphStableId,
        SearchProviderEnum.HuggingFace => ProviderInstanceSchema.DefaultHuggingFaceStableId,
        SearchProviderEnum.AzureDevOps => ProviderInstanceSchema.DefaultAzureDevOpsStableId,
        _ => ProviderInstanceSchema.DefaultGitHubStableId
    };

    private async Task RefreshProviderInstanceCacheAsync(CancellationToken cancellationToken)
    {
        var instances = await _dbContext.SearchProviderInstances
            .AsNoTracking()
            .ToListAsync(cancellationToken);
        _providerInstances = new ConcurrentDictionary<Guid, SearchProviderInstance>(
            instances.ToDictionary(instance => instance.StableId));
    }

    private async Task<SearchProviderInstance?> GetProviderInstanceSnapshotAsync(
        Guid stableId,
        CancellationToken cancellationToken)
    {
        if (_providerInstances.TryGetValue(stableId, out var cached))
        {
            return cached;
        }

        var instance = await _dbContext.SearchProviderInstances
            .AsNoTracking()
            .FirstOrDefaultAsync(candidate => candidate.StableId == stableId, cancellationToken);
        if (instance is not null)
        {
            _providerInstances[stableId] = instance;
        }
        return instance;
    }

    private async Task<List<CredentialOperationReference>> LoadAuthorizedCredentialReferencesAsync(
        SchedulerPrincipal? principal,
        CancellationToken cancellationToken)
    {
        if (principal is null)
        {
            return [];
        }

        var legacyKinds = LegacySearchProviderKinds;
        var query = _grantEvaluator.ApplyAuthorization(
            _dbContext.SearchProviderTokens
                .AsNoTracking()
                .Include(credential => credential.ProviderInstance)
                .Where(credential =>
                    credential.IsEnabled &&
                    !credential.IsArchived &&
                    ((int)credential.SearchProvider == 0 ||
                     legacyKinds.Contains(credential.SearchProvider))),
            principal);

        var credentials = await query
            .OrderBy(credential => credential.Id)
            .Select(credential => new
            {
                credential.StableId,
                ProviderKind = (int)credential.SearchProvider == 0
                    ? SearchProviderEnum.GitHub
                    : credential.SearchProvider,
                InstanceStableId = credential.ProviderInstance != null
                    ? credential.ProviderInstance.StableId
                    : Guid.Empty,
                credential.Revision,
                credential.LeaseId
            })
            .ToListAsync(cancellationToken);

        return credentials
            .Select(credential => new CredentialOperationReference(
                credential.StableId,
                credential.ProviderKind,
                credential.InstanceStableId != Guid.Empty
                    ? credential.InstanceStableId
                    : DefaultInstanceStableId(credential.ProviderKind),
                credential.Revision,
                credential.LeaseId))
            .ToList();
    }

    /// <summary>
    /// Phase-0 migrated execution for one legacy query across both default search
    /// provider instances (Task 10.4). Returns null when the migrated path is
    /// unavailable — the caller must then use the legacy cursor path (explicit
    /// pre-cutover rollback guarded by the Task 2.4 flag matrix). A non-null return
    /// means both providers were executed through the durable platform and the
    /// query must not be re-scraped by the legacy path.
    /// </summary>
    public async Task<IReadOnlyList<MasterOperationResult>?> TryRunMigratedQueryAsync(
        SearchQuery query,
        SchedulerPrincipal principal,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(query);
        ArgumentNullException.ThrowIfNull(principal);

        if (_masterOperations is null)
        {
            return null;
        }
        if (!await _masterOperations.IsMigratedPathAvailableAsync(cancellationToken))
        {
            return null;
        }

        var kinds = new[] { SearchProviderEnum.GitHub, SearchProviderEnum.GitLab };
        var results = new List<MasterOperationResult>(kinds.Length);
        foreach (var kind in kinds)
        {
            var instanceStableId = kind == SearchProviderEnum.GitHub
                ? ProviderInstanceSchema.DefaultGitHubStableId
                : ProviderInstanceSchema.DefaultGitLabStableId;
            var result = await _masterOperations.ExecuteAsync(
                principal,
                NodeIdentifier,
                Guid.NewGuid(),
                new MasterOperationQuery(
                    instanceStableId,
                    kind,
                    query.Query,
                    SearchQueryId: query.Id >= int.MinValue && query.Id <= int.MaxValue
                        ? (int)query.Id
                        : null),
                cancellationToken);
            if (!result.MigratedPathTaken)
            {
                _logger?.LogWarning(
                    "Migrated query became unavailable mid-execution for {Kind}; falling back to legacy.",
                    kind);
                return null;
            }
            results.Add(result);
        }
        return results;
    }

    public async Task<List<string>> GetAvailableGroupsAsync(CancellationToken cancellationToken = default)
    {
        var groups = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        // 1. Get groups from enabled search queries
        var allQueries = await _dbContext.SearchQueries
            .Where(q => q.IsEnabled)
            .ToListAsync(cancellationToken);

        foreach (var q in allQueries)
        {
            groups.Add(InferProviderFromQuery(q.Query));
        }

        return groups.OrderBy(g => g).ToList();
    }

    public async Task RunScrapeByGroupAsync(string selectedGroupName, bool isDeepSearch, long? discoveredBy, CancellationToken cancellationToken)
    {
        _cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        
        try
        {
            var principal = await ResolveMasterPrincipalAsync(
                discoveredBy,
                _cancellationTokenSource.Token);
            await RefreshProviderInstanceCacheAsync(_cancellationTokenSource.Token);
            var credentials = await LoadAuthorizedCredentialReferencesAsync(
                principal,
                _cancellationTokenSource.Token);

            if (credentials.Count == 0)
            {
                _logger?.LogWarning("No enabled search tokens found for user {UserId}", discoveredBy);
                if (discoveredBy.HasValue && discoveredBy.Value != 0)
                {
                    await SendTelegramNotificationAsync(discoveredBy.Value, 
                        "⚠️ <b>Scraper Startup Failed</b>\n⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯\nNo enabled search tokens (GitHub / GitLab / Sourcegraph / Hugging Face / Azure DevOps) were found for your account.\n\n👉 Please configure at least one token using:\n<code>/add_token &lt;your_token&gt;</code>");
                }
                return;
            }

            var credentialsByKind = BuildCredentialDispatch(credentials);
            var cursorsByKind = LegacySearchProviderKinds
                .ToDictionary(kind => kind, _ => new TokenCursor { Index = 0 });
            
            var allQueries = await _dbContext.SearchQueries
                .Where(q => q.IsEnabled)
                .OrderBy(q => q.LastSearchUTC)
                .ToListAsync(_cancellationTokenSource.Token);

            var queriesToRun = allQueries
                .Where(q => InferProviderFromQuery(q.Query) == selectedGroupName)
                .ToList();

            // The models.dev catalog contributes hundreds of env-var queries. Sweep
            // them in bounded batches ordered by LastSearchUTC (the query above is
            // already ordered that way), so one click cannot exhaust rate limits and
            // repeated runs rotate through the rest of the catalog.
            const int maxQueriesPerRun = 40;
            var groupQueryCount = queriesToRun.Count;
            var truncated = queriesToRun.Count > maxQueriesPerRun;
            if (truncated)
            {
                queriesToRun = queriesToRun.Take(maxQueriesPerRun).ToList();
            }

            if (queriesToRun.Count == 0)
            {
                _logger?.LogWarning("No queries found for group: {GroupName}", selectedGroupName);
                if (discoveredBy.HasValue && discoveredBy.Value != 0)
                {
                    await SendTelegramNotificationAsync(discoveredBy.Value, 
                        $"⚠️ <b>Scraper Startup Warning</b>\n⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯\nNo enabled search queries were found for target group <b>{System.Net.WebUtility.HtmlEncode(selectedGroupName)}</b>.\n\n👉 Please enable or add queries using <code>/queries</code> or <code>/add_query</code>.");
                }
                return;
            }

            _logger?.LogInformation("Starting {Mode} scrape for {Count} queries in group {Group} ({CredentialSummary})...",
                isDeepSearch ? "DEEP" : "LITE",
                truncated ? $"{queriesToRun.Count}/{groupQueryCount}" : queriesToRun.Count.ToString(),
                selectedGroupName,
                string.Join(", ", credentialsByKind.Select(pair => $"{pair.Key}: {pair.Value.Count} credential(s)")));

            foreach (var query in queriesToRun)
            {
                if (_cancellationTokenSource.Token.IsCancellationRequested) break;

                // Acquire distributed lock — skip if another node is already scraping this query
                if (!await TryAcquireScrapeQueryLockAsync(query.Id, _cancellationTokenSource.Token))
                {
                    _logger?.LogInformation("Skipping query '{Query}' — already being scraped by another node", query.Query);
                    continue;
                }

                try
                {
                    // Phase-0 cutover (Task 10.4): when the migrated Claim/Slot path is
                    // available, this query executes through the durable platform for
                    // both search providers. Otherwise fall through to the legacy
                    // cursor path (explicit pre-cutover rollback, Task 2.4 matrix).
                    // The migrated claim/platform path only performs a Lite search. When the
                    // caller explicitly asked for Deep Search, honor it via the legacy
                    // partition path instead of silently downgrading to Lite.
                    if (principal is not null && !isDeepSearch)
                    {
                        var migrated = await TryRunMigratedQueryAsync(
                            query, principal, _cancellationTokenSource.Token);
                        if (migrated is not null)
                        {
                            continue;
                        }
                    }

                    // Run every configured search provider in parallel. Deep Search
                    // partitioning remains GitHub-only; other providers always run the
                    // standard (cursor/offset) path.
                    await ExecuteParallelScrapeForQueryAsync(credentialsByKind, cursorsByKind, query, isDeepSearch, discoveredBy, _cancellationTokenSource.Token);
                }
                finally
                {
                    await ReleaseScrapeQueryLockAsync(query.Id);
                }

                if (query != queriesToRun.Last())
                {
                    await Task.Delay(LiteLimits.SEARCH_DELAY_MS, _cancellationTokenSource.Token);
                }
            }
        }
        catch (OperationCanceledException)
        {
            _logger?.LogInformation("Scraper for group {GroupName} was cancelled gracefully.", selectedGroupName);
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Error executing scraper for group {GroupName}", selectedGroupName);
            if (discoveredBy.HasValue && discoveredBy.Value != 0)
            {
                await SendTelegramNotificationAsync(discoveredBy.Value, 
                    $"🚨 <b>Scraper Execution Error</b>\n⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯\nAn error occurred while running scraper for <b>{System.Net.WebUtility.HtmlEncode(selectedGroupName)}</b>:\n<code>{System.Net.WebUtility.HtmlEncode(ex.Message)}</code>");
            }
            throw;
        }
    }

    private async Task SendTelegramNotificationAsync(long chatId, string message)
    {
        try
        {
            var token = Environment.GetEnvironmentVariable("TELEGRAM_BOT_TOKEN");
            if (string.IsNullOrEmpty(token) || chatId == 0) return;

            using var client = _httpClientFactory.CreateClient();
            var url = $"https://api.telegram.org/bot{token}/sendMessage";
            var payload = new
            {
                chat_id = chatId,
                text = message,
                parse_mode = "HTML"
            };

            await client.PostAsJsonAsync(url, payload);
        }
        catch (Exception ex)
        {
            _logger?.LogWarning(ex, "Failed to send Telegram notification to chat {ChatId}", chatId);
        }
    }

    public async Task RunScrapeAllGroupsAsync(long? discoveredBy, CancellationToken cancellationToken)
    {
        _cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        
        try
        {
            var principal = await ResolveMasterPrincipalAsync(
                discoveredBy,
                _cancellationTokenSource.Token);
            await RefreshProviderInstanceCacheAsync(_cancellationTokenSource.Token);
            var credentials = await LoadAuthorizedCredentialReferencesAsync(
                principal,
                _cancellationTokenSource.Token);
            if (credentials.Count == 0)
            {
                _logger?.LogWarning("No enabled search tokens found for comprehensive scan for user {UserId}", discoveredBy);
                if (discoveredBy.HasValue && discoveredBy.Value != 0)
                {
                    await SendTelegramNotificationAsync(discoveredBy.Value, 
                        "⚠️ <b>Comprehensive Scan Failed to Start</b>\n⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯⎯\nNo enabled search tokens found for your account.\n\n👉 Please configure a token using <code>/add_token &lt;your_token&gt;</code>.");
                }
                return;
            }

            var groups = await GetAvailableGroupsAsync(_cancellationTokenSource.Token);
            
            _logger?.LogInformation("Starting automated scrape for {Count} groups...", groups.Count);
            
            foreach (var group in groups)
            {
                if (_cancellationTokenSource.Token.IsCancellationRequested) break;
                
                // For automated mode, we use Lite search by default to avoid excessive partitioning
                await RunScrapeByGroupAsync(group, false, discoveredBy, _cancellationTokenSource.Token);
                
                if (group != groups.Last())
                {
                    await Task.Delay(5000, _cancellationTokenSource.Token);
                }
            }
            
            _logger?.LogInformation("Automated scrape completed.");
        }
        catch (OperationCanceledException)
        {
            _logger?.LogInformation("Automated scrape was cancelled gracefully.");
        }
    }

    // Default RunAsync for CLI (no discovery tagging)
    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (IsWorkerMode)
        {
            // Worker mode startup
            _cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            
            Console.WriteLine("[cyan]🚀 Starting APIHunterV2 in GHOST WORKER Mode...[/]");
            Console.WriteLine($"[dim]Master Service: {MasterApiUrl}[/]");
            
            // Disable database tracking for workers to ensure they stay stateless
            _dbContext.ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;

            // Start heartbeat in background
            _ = Task.Run(() => StartHeartbeatLoop(_cancellationTokenSource.Token));

            // Main worker loop
            while (!_cancellationTokenSource.Token.IsCancellationRequested)
            {
                try 
                {
                    await RunWorkerCycleAsync(_cancellationTokenSource.Token);
                    
                    // Wait before next cycle
                    Console.WriteLine("[dim]Waiting 2 minutes before next worker sync...[/]");
                    await Task.Delay(TimeSpan.FromMinutes(2), _cancellationTokenSource.Token);
                }
                catch (Exception ex)
                {
                    _logger?.LogError(ex, "Worker cycle error");
                    await Task.Delay(10000, _cancellationTokenSource.Token);
                }
            }
        }
        else
        {
            await RunAsync(null, cancellationToken);
        }
    }

    private async Task RunWorkerCycleAsync(CancellationToken ct)
    {
        // Configuration synchronization is credential-free. Until the operation-scoped
        // Worker Claim path is enabled by a later task, workers must remain safely idle;
        // environment and synchronized credential fallback are intentionally prohibited.
        var syncData = await SyncWithMasterAsync(ct);
        var queriesToRun = syncData?.Queries?
            .Where(q => q.IsEnabled)
            .OrderBy(q => q.LastSearchUTC)
            .ToList() ?? [];

        _logger?.LogWarning(
            "Worker synchronized {QueryCount} queries but no operation-scoped credential Claim path is active; worker remains idle.",
            queriesToRun.Count);
    }

    private async Task<NodeSyncDTO?> SyncWithMasterAsync(CancellationToken ct)
    {
        if (string.IsNullOrEmpty(MasterApiUrl) || string.IsNullOrEmpty(NodeToken)) return null;

        try
        {
            using var client = _httpClientFactory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Node-Token", NodeToken);
            var response = await client.GetAsync($"{MasterApiUrl.TrimEnd('/')}/api/v1/nodes/sync", ct);
            
            if (response.IsSuccessStatusCode)
            {
                return await response.Content.ReadFromJsonAsync<NodeSyncDTO>(cancellationToken: ct);
            }
            else
            {
                _logger?.LogWarning("Failed to sync with master: {Status}", response.StatusCode);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Error syncing with master");
        }
        return null;
    }

    private async Task StartHeartbeatLoop(CancellationToken ct)
    {
        Console.WriteLine("[📡] Heartbeat loop started.");

        while (!ct.IsCancellationRequested)
        {
            try
            {
                if (!string.IsNullOrEmpty(MasterApiUrl) && !string.IsNullOrEmpty(NodeToken))
                {
                    using var client = _httpClientFactory.CreateClient();
                    client.DefaultRequestHeaders.Add("X-Node-Token", NodeToken);
                    
                    // Attach NodeUrl to keep the worker alive on Render
                    var myUrl = Environment.GetEnvironmentVariable("RENDER_EXTERNAL_URL");
                    var heartbeatUrl = $"{MasterApiUrl.TrimEnd('/')}/api/v1/nodes/heartbeat";
                    if (!string.IsNullOrEmpty(myUrl))
                    {
                        heartbeatUrl += $"?nodeUrl={System.Net.WebUtility.UrlEncode(myUrl)}";
                    }

                    var response = await client.PostAsync(heartbeatUrl, null, ct);
                    
                    if (response.IsSuccessStatusCode)
                    {
                        _logger?.LogDebug("Heartbeat sent successfully");
                        Console.WriteLine($"[📡] {DateTime.UtcNow.ToIst():HH:mm:ss} IST Heartbeat reported to Master: [green]Success[/]");
                    }
                    else
                    {
                        Console.WriteLine($"[📡] {DateTime.UtcNow.ToIst():HH:mm:ss} IST Heartbeat reported to Master: [red]Failed ({response.StatusCode})[/]");
                    }
                }
            }
            catch (Exception ex)
            {
                _logger?.LogWarning("Heartbeat failed: {Msg}", ex.Message);
                Console.WriteLine($"[📡] {DateTime.UtcNow.ToIst():HH:mm:ss} IST Heartbeat error: [red]{ex.Message}[/]");
            }

            // Wait 5 minutes before next heartbeat
            await Task.Delay(TimeSpan.FromMinutes(5), ct);
        }
    }

    public async Task RunAsync(long? discoveredBy, CancellationToken cancellationToken)
    {
        _cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);

        Console.WriteLine("[cyan]Starting scraper...[/]");

        await RefreshProviderInstanceCacheAsync(cancellationToken);
        var credentials = await LoadAuthorizedCredentialReferencesAsync(
            SchedulerPrincipal.System,
            cancellationToken);

        if (credentials.Count == 0)
        {
            Console.WriteLine("[red]No authorized search credentials configured. Use 'Configure Settings' to add one.[/]");
            return;
        }

        Console.WriteLine($"[dim]Loaded {credentials.Count} non-secret credential reference(s).[/]");
        var credentialsByKind = BuildCredentialDispatch(credentials);
        var cursorsByKind = LegacySearchProviderKinds
            .ToDictionary(kind => kind, _ => new TokenCursor { Index = 0 });

        while (!_cancellationTokenSource.Token.IsCancellationRequested)
        {
            try
            {
                // 1. Get all enabled queries
                var allQueries = await _dbContext.SearchQueries
                    .Where(q => q.IsEnabled)
                    .ToListAsync(cancellationToken);

                if (allQueries.Count == 0)
                {
                    Console.WriteLine("[yellow]No search queries defined.[/]");
                    return;
                }

                // 2. Group by "Provider" (inferred from common prefixes or generic)
                // We'll use a heuristic or just list them all if few.
                // Better: Group by inferred type.
                var groups = allQueries
                    .GroupBy(q => InferProviderFromQuery(q.Query))
                    .OrderBy(g => g.Key)
                    .ToList();

                // 3. Show Menu
                var choices = new List<string>();
                foreach (var group in groups)
                {
                    choices.Add($"{group.Key} ({group.Count()} queries)");
                }
                choices.Add("[red]Back to Main Menu[/]");

                var selection = AnsiConsole.Prompt(
                    new SelectionPrompt<string>()
                        .Title("[yellow]Select a provider group to scrape:[/]")
                        .PageSize(15)
                        .AddChoices(choices));

                if (selection == "[red]Back to Main Menu[/]")
                    break;

                // 4. Run Sequential Scraping for selected group
                var selectedGroupName = selection.Split('(')[0].Trim();
                
                // Ask for Search Mode
                var modeSelection = AnsiConsole.Prompt(
                    new SelectionPrompt<string>()
                        .Title($"[yellow]Select search mode for {selectedGroupName}:[/]")
                        .AddChoices(new[]
                        {
                            "1. Lite Search (Fast, Max 1000 results/query)",
                            "2. Deep Search (Slow, Unlimited results, Uses Date Partitioning)",
                            "Back"
                        }));

                if (modeSelection == "Back") continue;

                bool isDeepSearch = modeSelection.StartsWith("2");
                var queriesToRun = groups.First(g => g.Key == selectedGroupName).ToList();

                Console.WriteLine($"\n[green]Starting {(isDeepSearch ? "DEEP" : "LITE")} scrape for {queriesToRun.Count} queries...[/]");
                
                foreach (var query in queriesToRun)
                {
                    if (_cancellationTokenSource.Token.IsCancellationRequested) break;

                    await ExecuteParallelScrapeForQueryAsync(credentialsByKind, cursorsByKind, query, isDeepSearch, discoveredBy, _cancellationTokenSource.Token);

                    // Delay between queries (if not the last one)
                    if (query != queriesToRun.Last())
                    {
                        Console.WriteLine($"[dim]Waiting {LiteLimits.SEARCH_DELAY_MS / 1000}s before next query...[/]");
                        await Task.Delay(LiteLimits.SEARCH_DELAY_MS, _cancellationTokenSource.Token);
                    }
                }

                Console.WriteLine($"[green]Completed scraping for {selectedGroupName}.[/]");
                Console.WriteLine("[dim]Press any key to continue to menu...[/]");
                if (!Console.IsInputRedirected) Console.ReadKey(true);
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[red]Error during scraping: {Markup.Escape(ex.Message)}[/]");
                _logger?.LogError(ex, "Scraping cycle error");
                await Task.Delay(2000, _cancellationTokenSource.Token);
            }
        }
    }

    private string InferProviderFromQuery(string query)
    {
        // Exact env-var matches for generated catalog providers win over the
        // substring heuristics below: e.g. NANO_GPT_API_KEY contains "gpt" and
        // INCO_API_KEY contains "co_api", which would otherwise be misgrouped.
        if (ApiCatalog.TryResolveEnvQuery(query, out _)) return "Catalog AI Providers";

        var q = query.ToLower();
        // Check specific prefixes BEFORE generic sk- to avoid misclassification
        if (q.Contains("sk-ant") || q.Contains("anthropic") || q.Contains("claude")) return "Anthropic";
        if (q.Contains("sk-or-v1") || q.Contains("openrouter")) return "OpenRouter";
        if (q.Contains("openai") || q.Contains("sk-proj") || q.Contains("sk-svcacct") || q.Contains("gpt")) return "OpenAI";
        if (q.Contains("google") || q.Contains("gemini") || q.Contains("aizasy") || q.Contains("aiza") || q.Contains("aq.")) return "Google";
        if (q.Contains("groq") || q.Contains("gsk_")) return "Groq";
        if (q.Contains("perplexity") || q.Contains("pplx")) return "Perplexity";
        if (q.Contains("cerebras") || q.Contains("csk-")) return "Cerebras";
        if (q.Contains("voyage")) return "Voyage AI";
        if (q.Contains("bedrock") || q.Contains("aws_bearer")) return "AWS Bedrock";
        if (q.Contains("akia") || q.Contains("asia") || q.Contains("aws")) return "AWS IAM";
        if (q.Contains("azure")) return "Azure OpenAI";
        if (q.Contains("mistral")) return "Mistral AI";
        if (q.Contains("kling")) return "Kling AI";
        if (q.Contains("pollo")) return "Pollo AI";
        if (q.Contains("runway") || q.Contains("runwayml")) return "Runway";
        if (q.Contains("deepseek")) return "DeepSeek";
        if (q.Contains("cohere") || q.Contains("co_api")) return "Cohere";
        if (q.Contains("eleven") || q.Contains("xi-api")) return "ElevenLabs";
        if (q.Contains("stability")) return "Stability AI";
        if (q.Contains("together")) return "Together AI";
        if (q.Contains("xai") || q.Contains("grok")) return "xAI";
        if (q.Contains("replicate") || q.StartsWith("r8_")) return "Replicate";
        if (q.Contains("fireworks") || q.StartsWith("fw_")) return "Fireworks AI";
        if (q.Contains("hugging") || q.Contains("hf_token") || q.StartsWith("hf_")) return "Hugging Face";
        if (q.Contains("a2e")) return "A2E AI";
        if (q.Contains("facebook") || q.Contains("fb_access_token") || q.Contains("eaaq") || q.Contains("eaaf")) return "Facebook";
        if (q.Contains("gocspx") || q.Contains("googleusercontent") || q.Contains("google_oauth")) return "Google OAuth";
        if (q.Contains("stripe") || q.Contains("rk_live") || q.Contains("whsec")) return "Stripe";
        if (q.Contains("tiktok")) return "TikTok";
        if (q.Contains("goog1") || q.Contains("hmac_access_key")) return "Google Cloud HMAC";
        if (q.Contains("sarvam") || q.Contains("shravam")) return "Sarvam AI";
        if (q.Contains("unsplash")) return "Unsplash";

        return "Other";
    }

    private static Dictionary<SearchProviderEnum, IReadOnlyList<CredentialOperationReference>> BuildCredentialDispatch(
        IReadOnlyList<CredentialOperationReference> credentials)
    {
        return credentials
            .GroupBy(credential => NormalizeProviderKind(credential.ProviderKind))
            .ToDictionary(
                group => group.Key,
                group => (IReadOnlyList<CredentialOperationReference>)group.ToList());
    }

    private async Task ExecuteParallelScrapeForQueryAsync(
        IReadOnlyDictionary<SearchProviderEnum, IReadOnlyList<CredentialOperationReference>> credentialsByKind,
        IReadOnlyDictionary<SearchProviderEnum, TokenCursor> cursorsByKind,
        SearchQuery query,
        bool isDeepSearch,
        long? discoveredBy,
        CancellationToken ct)
    {
        var tasks = new List<Task>();

        foreach (var pair in credentialsByKind)
        {
            if (pair.Value.Count == 0)
            {
                continue;
            }
            if (!cursorsByKind.TryGetValue(pair.Key, out var cursor))
            {
                _logger?.LogWarning(
                    "No token cursor is configured for {ProviderKind}; skipping it for query '{Query}'.",
                    pair.Key,
                    query.Query);
                continue;
            }

            var providerKind = pair.Key;
            var tokens = pair.Value;
            var usesDeepSearch = providerKind == SearchProviderEnum.GitHub && isDeepSearch;

            tasks.Add(Task.Run(async () =>
            {
                try
                {
                    if (usesDeepSearch)
                    {
                        await RunDeepSearchAsync(tokens, query, cursor, discoveredBy);
                    }
                    else
                    {
                        await RunScrapingCycleUtilsAsync(tokens, query, cursor, null, discoveredBy);
                    }
                }
                catch (OperationCanceledException) { }
                catch (Exception ex)
                {
                    _logger?.LogError(ex, "{ProviderKind} parallel scrape failed for query: {Query}", providerKind, query.Query);
                }
            }, ct));
        }

        if (tasks.Count > 0)
        {
            await Task.WhenAll(tasks);
        }
    }

    private async Task RunDeepSearchAsync(IReadOnlyList<CredentialOperationReference> tokens, SearchQuery query, TokenCursor cursor, long? discoveredBy)
    {
        // Deep search strategy using language and file extension filters with progress tracking
        
        Console.WriteLine("\n[cyan]═══ Deep Search Configuration ═══[/]");
        Console.WriteLine("[yellow]Deep Search will partition results by language and file type to bypass the 1000-result limit.[/]");
        Console.WriteLine("[dim]Note: GitHub Code Search doesn't support date filtering.[/]\n");
        
        // Define search partitions
        var languages = new[] { "python", "javascript", "typescript", "go", "java", "csharp", "ruby", "php", "shell" };
        var extensions = new[] { "env", "yml", "yaml", "json", "config", "txt", "md", "properties" };
        
        // Load existing progress
        var existingProgress = await _dbContext.DeepSearchProgress
            .Where(p => p.SearchQueryId == query.Id)
            .ToListAsync(_cancellationTokenSource!.Token);

        // Clean up any historical corrupted partitions that contained invalid date qualifiers (created:> or pushed:>)
        var corruptedPartitions = existingProgress
            .Where(p => p.PartitionValue.Contains("created:>") || p.PartitionValue.Contains("pushed:"))
            .ToList();
        if (corruptedPartitions.Any())
        {
            if (!IsWorkerMode)
            {
                _dbContext.DeepSearchProgress.RemoveRange(corruptedPartitions);
                await _dbContext.SaveChangesAsync(_cancellationTokenSource!.Token);
            }
            existingProgress.RemoveAll(p => p.PartitionValue.Contains("created:>") || p.PartitionValue.Contains("pushed:"));
        }

        // Check if all previous partitions were completed
        bool isPreviousRunFullyCompleted = existingProgress.Any() && existingProgress.All(p => p.IsCompleted);

        // If all partitions were previously completed, reset progress so a new DeepSearch cycle can run
        if (isPreviousRunFullyCompleted)
        {
            if (query.LastDeepSearchDateUTC.HasValue)
            {
                Console.WriteLine($"[yellow]Previous Deep Search was completed on {query.LastDeepSearchDateUTC.Value.ToIst():yyyy-MM-dd HH:mm:ss} IST.[/]");
            }
            Console.WriteLine($"[cyan]Starting new Deep Search cycle across partitions...[/]\n");
            
            if (!IsWorkerMode)
            {
                _dbContext.DeepSearchProgress.RemoveRange(existingProgress);
                await _dbContext.SaveChangesAsync(_cancellationTokenSource!.Token);
            }
            existingProgress.Clear();
        }
        
        // Display progress if any in-progress partitions remain
        if (existingProgress.Any())
        {
            Console.WriteLine("[yellow]Found existing progress for this query:[/]\n");
            
            var progressTable = new Table().Border(TableBorder.Rounded);
            progressTable.AddColumn("[bold]Partition[/]");
            progressTable.AddColumn("[bold]Type[/]");
            progressTable.AddColumn("[bold]Last Page[/]");
            progressTable.AddColumn("[bold]Results[/]");
            progressTable.AddColumn("[bold]Status[/]");
            
            foreach (var prog in existingProgress.OrderBy(p => p.PartitionType).ThenBy(p => p.PartitionValue))
            {
                string status = prog.IsCompleted ? "[green]✓ Complete[/]" : "[yellow]In Progress[/]";
                progressTable.AddRow(
                    prog.PartitionValue,
                    prog.PartitionType,
                    prog.LastPageSearched.ToString(),
                    prog.TotalResultsFound.ToString(),
                    status
                );
            }
            
            AnsiConsole.Write(progressTable);
            AnsiConsole.WriteLine();
            
            string resumeChoice;
            if (!Environment.UserInteractive || Console.IsInputRedirected)
            {
                // Non-interactive environment (Telegram Bot, Docker, Background Service)
                // Default automatically to resuming from last position without throwing SelectionPrompt exception
                resumeChoice = "Resume from last position";
                Console.WriteLine("[yellow]Non-interactive session detected: Auto-resuming Deep Search from last position...[/]\n");
            }
            else
            {
                resumeChoice = AnsiConsole.Prompt(
                    new SelectionPrompt<string>()
                        .Title("[yellow]What would you like to do?[/]")
                        .AddChoices(new[]
                        {
                            "Resume from last position",
                            "Start fresh (clear all progress)",
                            "Cancel"
                        }));
            }
            
            if (resumeChoice == "Cancel") return;
            
            if (resumeChoice == "Start fresh (clear all progress)")
            {
                if (!IsWorkerMode)
                {
                    _dbContext.DeepSearchProgress.RemoveRange(existingProgress);
                    await _dbContext.SaveChangesAsync(_cancellationTokenSource.Token);
                }
                existingProgress.Clear();
                Console.WriteLine("[green]Progress cleared. Starting fresh...[/]\n");
            }
            else
            {
                Console.WriteLine("[green]Resuming from last position...[/]\n");
            }
        }
        
        int totalExistingResults = 0;
        foreach (var prog in existingProgress)
        {
            totalExistingResults += prog.TotalResultsFound;
        }
        
        var stats = new DeepSearchStats
        {
            SearchStartDate = DateTime.MinValue,
            SearchEndDate = DateTime.UtcNow,
            TotalRangesSearched = 0,
            TotalResultsFound = totalExistingResults
        };
        
        Console.WriteLine($"[yellow]Starting deep search for: {Markup.Escape(query.Query)}[/]");
        Console.WriteLine($"[dim]Will search across {languages.Length} languages and {extensions.Length} file types[/]\n");
        
        // Search by language
        foreach (var language in languages)
        {
            if (_cancellationTokenSource.Token.IsCancellationRequested) break;
            
            string langFilter = $"language:{language}";
            await SearchPartitionAsync(tokens, query, cursor, "language", langFilter, stats, discoveredBy);
        }
        
        // Search by file extension
        foreach (var extension in extensions)
        {
            if (_cancellationTokenSource.Token.IsCancellationRequested) break;
            
            string extFilter = $"extension:{extension}";
            await SearchPartitionAsync(tokens, query, cursor, "extension", extFilter, stats, discoveredBy);
        }

        // Record LastDeepSearchDateUTC completion checkpoint
        if (!IsWorkerMode)
        {
            query.LastDeepSearchDateUTC = DateTime.UtcNow;
            _dbContext.SearchQueries.Update(query);
            await _dbContext.SaveChangesAsync(_cancellationTokenSource!.Token);
        }
        
        // Display summary
        Console.WriteLine("\n[cyan]═══ Deep Search Summary ═══[/]");
        var summaryTable = new Table().Border(TableBorder.Rounded);
        summaryTable.AddColumn("[bold]Metric[/]");
        summaryTable.AddColumn("[bold]Value[/]");
        
        summaryTable.AddRow("Query", Markup.Escape(query.Query));
        summaryTable.AddRow("Search Partitions", $"{languages.Length} languages + {extensions.Length} extensions");
        summaryTable.AddRow("Total Searches", stats.TotalRangesSearched.ToString());
        summaryTable.AddRow("Total Results Found", $"[green]{stats.TotalResultsFound}[/]");
        summaryTable.AddRow("New Keys Discovered", $"[green]{stats.NewKeysFound}[/]");
        summaryTable.AddRow("Duplicates Found", $"[dim]{stats.DuplicateKeysFound}[/]");
        
        AnsiConsole.Write(summaryTable);
        AnsiConsole.WriteLine();
    }

    private async Task<SearchResponse?> SearchPartitionAsync(IReadOnlyList<CredentialOperationReference> tokens, SearchQuery query, TokenCursor cursor, string partitionType, string partitionValue, DeepSearchStats stats, long? discoveredBy, int depth = 0)
    {
        // Get or create progress record
        var progress = await _dbContext.DeepSearchProgress
            .FirstOrDefaultAsync(p => 
                p.SearchQueryId == query.Id && 
                p.PartitionType == partitionType && 
                p.PartitionValue == partitionValue,
                _cancellationTokenSource!.Token);
        
        if (progress == null)
        {
            progress = new DeepSearchProgress
            {
                SearchQueryId = query.Id,
                PartitionType = partitionType,
                PartitionValue = partitionValue,
                LastPageSearched = 0,
                TotalResultsFound = 0,
                IsCompleted = false,
                LastSearchedUTC = DateTime.UtcNow
            };

            if (!IsWorkerMode)
            {
                _dbContext.DeepSearchProgress.Add(progress);
                await _dbContext.SaveChangesAsync(_cancellationTokenSource.Token);
            }
        }
        
        // Skip if already completed
        if (progress.IsCompleted)
        {
            Console.WriteLine($"[dim]→ Skipping {partitionValue} ({partitionType}) - already completed[/]");
            return null;
        }
        
        // partitionValue IS the full GitHub query filter (e.g. "extension:txt", "language:python").
        // partitionType is only a DB label for tracking progress — do NOT prepend it to the query.
        string filter = partitionValue;
        int startPage = progress.LastPageSearched + 1;
        
        Console.WriteLine($"[dim]→ Searching {partitionValue} ({partitionType}) from page {startPage}...[/]");
        
        stats.TotalRangesSearched++;
        var response = await RunScrapingCycleUtilsAsync(tokens, query, cursor, filter, discoveredBy, startPage);

        if (response == null)
        {
            // Every credential failed for this partition (all tokens rejected / rate-limited /
            // network failure). Do NOT mark the partition complete, otherwise a later Deep
            // Search would skip it and the results would be permanently lost.
            Console.WriteLine($"[red]Partition '{Markup.Escape(partitionValue)}' ({partitionType}) failed on all credentials; leaving it incomplete for the next run.[/]");
            progress.LastSearchedUTC = DateTime.UtcNow;
            if (!IsWorkerMode)
            {
                await _dbContext.SaveChangesAsync(_cancellationTokenSource.Token);
            }
            await Task.Delay(1000, _cancellationTokenSource!.Token);
            return null;
        }

        int resultCount = response.Results?.Count() ?? 0;

        // Update progress
        progress.TotalResultsFound += resultCount;
        progress.LastPageSearched = response?.LastPageReached ?? progress.LastPageSearched;
        progress.LastSearchedUTC = DateTime.UtcNow;
        
        stats.TotalResultsFound += resultCount;
        stats.NewKeysFound += _newKeysFound;
        stats.DuplicateKeysFound += _duplicateKeysFound;

        if (!IsWorkerMode)
        {
            await _dbContext.SaveChangesAsync(_cancellationTokenSource.Token);
        }
        
        // Handle "Hit Wall" logic
        if (response != null && response.HitLimit && depth == 0)
        {
            Console.WriteLine($"[yellow]⚠ Partition '{partitionValue}' hit the 1,000 result limit. Triggering sub-partitions...[/]");
            
            // Subdivision Strategy 1: File Sizes
            var sizeBuckets = new[] { "0..500", "501..2000", "2001..5000", "5001..15000", ">15000" };
            foreach (var bucket in sizeBuckets)
            {
                if (_cancellationTokenSource!.Token.IsCancellationRequested) break;
                string subFilter = $"{filter} size:{bucket}";
                await SearchPartitionAsync(tokens, query, cursor, "sub-partition", subFilter, stats, discoveredBy, depth + 1);
            }

            // Subdivision Strategy 2: Common Paths
            var paths = new[] { "config", "src", ".env", "keys", "deploy", "setup" };
            foreach (var path in paths)
            {
                if (_cancellationTokenSource!.Token.IsCancellationRequested) break;
                string subFilter = $"{filter} path:{path}";
                await SearchPartitionAsync(tokens, query, cursor, "sub-partition", subFilter, stats, discoveredBy, depth + 1);
            }

            // Subdivision Strategy 3: Common Filenames
            var filenames = new[] { ".env", "config", "settings", "credentials", "secrets", "application" };
            foreach (var fn in filenames)
            {
                if (_cancellationTokenSource!.Token.IsCancellationRequested) break;
                string subFilter = $"{filter} filename:{fn}";
                await SearchPartitionAsync(tokens, query, cursor, "sub-partition", subFilter, stats, discoveredBy, depth + 1);
            }

            progress.IsCompleted = true; // The parent partition is effectively "managed" by sub-partitions now
        }
        else if (response != null && response.HitLimit)
        {
            // A sub-partition is already the finest granularity we generate. Never subdivide
            // again: that produced exponentially growing qualifiers such as
            // "size:0..500 size:0..500 size:0..500 ...".
            Console.WriteLine($"[yellow]⚠ Sub-partition '{partitionValue}' still hit the 1,000 result limit; accepting partial results without further recursion.[/]");
            progress.IsCompleted = true;
        }
        else if (resultCount < 1000)
        {
            progress.IsCompleted = true;
        }
        
        if (!IsWorkerMode)
        {
            await _dbContext.SaveChangesAsync(_cancellationTokenSource!.Token);
        }

        // Small delay between searches to be polite
        await Task.Delay(1000, _cancellationTokenSource!.Token);

        // MEMORY OPTIMIZATION
        GC.Collect();
        GC.WaitForPendingFinalizers();

        return response;
    }

    private async Task<SearchResponse?> RunScrapingCycleUtilsAsync(IReadOnlyList<CredentialOperationReference> tokens, SearchQuery query, TokenCursor cursor, string? extraParams, long? discoveredBy, int startPage = 1)
    {
        int retryCount = 0;
        bool querySuccess = false;
        SearchResponse? finalResponse = null;
        var depletedTokens = new Dictionary<int, DateTime>();

        if (tokens.Count == 0)
        {
            return null;
        }

        while (!querySuccess && retryCount < (tokens.Count * 2)) // Allow orbiting credentials once
        {
            if (depletedTokens.ContainsKey(cursor.Index))
            {
                if (DateTime.UtcNow < depletedTokens[cursor.Index])
                {
                    if (depletedTokens.Count == tokens.Count)
                    {
                        // ALL tokens are rate limited — wait for the soonest reset instead of busy-looping
                        var nextReset = depletedTokens.Values.Min();
                        var waitTime = nextReset - DateTime.UtcNow;
                        if (waitTime > TimeSpan.Zero)
                        {
                            Console.WriteLine($"[yellow]All {tokens.Count} tokens are currently rate-limited.[/]");
                            Console.WriteLine($"[yellow]Waiting {Math.Ceiling(waitTime.TotalMinutes)} minutes for first token to reset (at {nextReset.ToIst():HH:mm:ss} IST)...[/]");
                            await Task.Delay(waitTime, _cancellationTokenSource!.Token);
                            depletedTokens.Remove(depletedTokens.First(x => x.Value == nextReset).Key);
                        }
                        // Don't increment retryCount here — we're just waiting, not failing
                        continue;
                    }
                    // Still depleted, move to next token (don't burn retry budget)
                    cursor.Index = (cursor.Index + 1) % tokens.Count;
                    continue;
                }
                else
                {
                    depletedTokens.Remove(cursor.Index);
                }
            }

            var currentCredential = tokens[cursor.Index];
            try
            {
                if (_materialAccessService is null)
                {
                    throw new CredentialProtectionException(
                        "Current-operation credential access is not configured.");
                }

                var grant = _materialAccessService.GrantAfterCommit(
                    currentCredential,
                    Guid.NewGuid());
                using var material = await DecryptCredentialAsync(
                    grant,
                    _cancellationTokenSource!.Token);
                var providerInstance = await GetProviderInstanceSnapshotAsync(
                    currentCredential.ProviderInstanceStableId,
                    _cancellationTokenSource.Token);
                var operationToken = new SearchProviderToken
                {
                    StableId = currentCredential.CredentialStableId,
                    SearchProvider = currentCredential.ProviderKind,
                    ProviderInstanceId = providerInstance?.Id ?? 0,
                    ProviderInstance = providerInstance,
                    Token = material.Value,
                    IsEnabled = true
                };
                try
                {
                    finalResponse = await RunScrapingCycleAsync(
                        operationToken,
                        query,
                        extraParams,
                        discoveredBy,
                        startPage);
                    querySuccess = true;
                }
                finally
                {
                    operationToken.Token = string.Empty;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (Octokit.RateLimitExceededException ex)
            {
                Console.WriteLine($"[yellow]Token {cursor.Index + 1} hit GitHub rate limit. Reset at {ex.Reset.LocalDateTime.ToIst():HH:mm:ss} IST.[/]");
                MetricsService.Instance.RecordGitHubRateLimit();
                depletedTokens[cursor.Index] = ex.Reset.UtcDateTime.AddSeconds(5); // Add buffer
                cursor.Index = (cursor.Index + 1) % tokens.Count;
                retryCount++;
            }
            catch (Exception ex)
            {
                var alias = currentCredential.CredentialStableId.ToString("N")[..12];
                Console.WriteLine($"[red]Credential {alias} failed. Switching credential...[/]");
                _logger?.LogWarning(
                    "Credential {CredentialAlias} operation failed with {FailureType}; switching credential.",
                    alias,
                    ex.GetType().Name);
                cursor.Index = (cursor.Index + 1) % tokens.Count;
                retryCount++;

                if (retryCount >= tokens.Count && !querySuccess)
                {
                    Console.WriteLine("[red]Many tokens failed for this query. Moving on...[/]");
                    break;
                }
            }
        }
        return finalResponse;
    }

    private async Task<SearchResponse?> RunScrapingCycleAsync(SearchProviderToken token, SearchQuery query, string? extraParams, long? discoveredBy, int startPage = 1)
    {
        // Reset counters for this cycle
        _newKeysFound = 0;
        _duplicateKeysFound = 0;

        // Build date filter based on last successful scrape checkpoint.
        // IMPORTANT: GitHub Code Search API does NOT support the 'pushed:' qualifier.
        // 'pushed:' is only valid for REPOSITORY search, not code search.
        // Code search supports 'created:' for filtering by file creation date.
        // We only apply this filter on page 1 of primary (non-partitioned) searches on GitHub
        // to allow re-scanning recent content when we have a known checkpoint.
        // NOTE: GitHub Code Search API does not support created: or pushed: filters (returns 0 results).
        // Standard code search should execute clean queries without broken qualifiers.
        string? dateFilter = null;

        // Compose the effective extra params
        string? effectiveParams = dateFilter != null
            ? (string.IsNullOrEmpty(extraParams) ? dateFilter : $"{dateFilter} {extraParams}")
            : extraParams;

        string displayQuery = query.Query + (effectiveParams != null ? $" {effectiveParams}" : "");
        Console.WriteLine($"[cyan]Searching: {Markup.Escape(displayQuery)}[/]");

        // Update last search time (Only for Master). Use a short-lived factory context:
        // provider tasks run in parallel and must never share one DbContext.
        if (!IsWorkerMode)
        {
            query.LastSearchUTC = DateTime.UtcNow;
            await PersistQueryProgressAsync(query, _cancellationTokenSource!.Token);
        }

        // Search provider
        SearchResponse? response;

        try
        {
            var searchProvider = GetSearchProvider(token.SearchProvider);
            response = await searchProvider.SearchAsync(query, token, effectiveParams, startPage);
            
            // Update results count stat on Master if we got a response
            if (!IsWorkerMode && response != null && startPage == 1 && string.IsNullOrEmpty(extraParams))
            {
                query.SearchResultsCount = response.TotalResultsCount;

                // Checkpoint: LastRepoPushedSeenUTC tracks the most recently pushed repo seen
                // in this search batch. Uses RepoPushedAt from GitHub (item.Repository.PushedAt),
                // NOT FoundUTC which is generated locally by the scraper.
                var checkpointResults = response.Results?.ToList();
                if (checkpointResults != null && checkpointResults.Count > 0)
                {
                    var latestRepoPush = checkpointResults
                        .Where(r => r.RepoPushedAt.HasValue)
                        .Select(r => r.RepoPushedAt!.Value.UtcDateTime)
                        .DefaultIfEmpty()
                        .Max();

                    if (latestRepoPush != default &&
                        (!query.LastRepoPushedSeenUTC.HasValue || latestRepoPush > query.LastRepoPushedSeenUTC.Value))
                    {
                        query.LastRepoPushedSeenUTC = latestRepoPush;
                    }
                }

                // NOTE: LastSuccessfulSearchUTC is updated AFTER processing completes (see end of method)
                await PersistQueryProgressAsync(query, _cancellationTokenSource!.Token);
            }
        }
        catch (Exception)
        {
            // Re-throw so the main loop can handle token rotation
            throw;
        }

        if (response?.Results == null)
        {
            Console.WriteLine("[yellow]No results from search.[/]");
            return response;
        }

        var resultsList = response.Results.ToList();
        
        Console.WriteLine($"[dim]Fetched {resultsList.Count} matches[/]");

        // Process results in parallel with a concurrency limit
        var discoveries = new System.Collections.Concurrent.ConcurrentBag<NodeReportDto>();
        int processingFailures = 0; // Atomic counter; checkpoint only advances if this stays 0

        
        // Use a more memory-efficient approach by processing in chunks
        const int chunkSize = 50;
        var chunks = resultsList.Chunk(chunkSize);
        
        foreach (var chunk in chunks)
        {
            if (_cancellationTokenSource!.Token.IsCancellationRequested) break;

            var processingTasks = chunk.Select(async repoRef =>
            {
                try
                {
                    await _parallelSemaphore.WaitAsync(_cancellationTokenSource!.Token);
                }
                catch (OperationCanceledException)
                {
                    return;
                }

                try
                {
                    if (_cancellationTokenSource!.Token.IsCancellationRequested) return;
                    
                    // Use a factory-created context per result to avoid thread-safety issues
                    await using var localDb = await _dbContextFactory.CreateDbContextAsync(_cancellationTokenSource!.Token);
                    var found = await ProcessResultAndCollectAsync(localDb, repoRef, token, query, discoveredBy);
                    if (found != null && found.Any())
                    {
                        foreach (var discovery in found) discoveries.Add(discovery);
                    }
                }
                catch (OperationCanceledException)
                {
                    return;
                }
                catch (Exception ex)
                {
                    // Track failures without swallowing — checkpoint will not advance if any file fails
                    Interlocked.Increment(ref processingFailures);
                    _logger?.LogError(ex, "Error processing result: {Url}", repoRef.FileURL);
                }
                finally
                {
                    _parallelSemaphore.Release();
                }
            });

            await Task.WhenAll(processingTasks);
            
            // Memory conservation: yield control and check for cancellation
            await Task.Yield();
        }

        // Bulk Report Findings (Worker Mode)
        if (IsWorkerMode && discoveries.Any())
        {
            await ReportBulkDiscoveryAsync(discoveries.ToList());
        }

        // Advance LastSuccessfulSearchUTC only when:
        //   1. GitHub returned at least one result (search itself was not empty)
        //   2. All file-processing tasks completed without exceptions
        // This gives the exact guarantee: checkpoint = "all files processed successfully"
        if (!IsWorkerMode && resultsList.Count > 0 && processingFailures == 0)
        {
            query.LastSuccessfulSearchUTC = DateTime.UtcNow;
            await PersistQueryProgressAsync(query, _cancellationTokenSource!.Token);
        }
        else if (!IsWorkerMode && processingFailures > 0)
        {
            Console.WriteLine($"[yellow]Checkpoint not advanced: {processingFailures} file(s) failed to process.[/]");
        }

        // Summary
        var table = new Table()
            .Border(TableBorder.Rounded)
            .AddColumn("[bold]Metric[/]")
            .AddColumn("[bold]Value[/]");

        table.AddRow("Query", Markup.Escape(displayQuery));
        table.AddRow("Results", resultsList.Count.ToString());
        table.AddRow("New Keys", $"[green]{_newKeysFound}[/]");
        table.AddRow("Duplicates", $"[dim]{_duplicateKeysFound}[/]");

        AnsiConsole.Write(table);

        // NOTE: Do not clear the shared change tracker here. Provider tasks run in
        // parallel; the shared DbContext belongs to the single deep-search task (if any).

        return response;
    }

    /// <summary>
    /// Serializes the credential-envelope read because provider dispatch runs in
    /// parallel while the material-access service reads through the scoped DbContext.
    /// </summary>
    private async Task<CurrentOperationCredentialMaterial> DecryptCredentialAsync(
        CredentialOperationGrant grant,
        CancellationToken cancellationToken)
    {
        if (_materialAccessService is null)
        {
            throw new CredentialProtectionException(
                "Current-operation credential access is not configured.");
        }

        await _credentialDecryptGate.WaitAsync(cancellationToken);
        try
        {
            return await _materialAccessService.DecryptGrantedAsync(grant, cancellationToken);
        }
        finally
        {
            _credentialDecryptGate.Release();
        }
    }

    /// <summary>
    /// Persists query progress with a short-lived context so parallel provider tasks
    /// never share (or clear) the long-lived DbContext's change tracker.
    /// </summary>
    private async Task PersistQueryProgressAsync(SearchQuery query, CancellationToken cancellationToken)
    {
        await using var db = await _dbContextFactory.CreateDbContextAsync(cancellationToken);
        await db.SearchQueries
            .Where(candidate => candidate.Id == query.Id)
            .ExecuteUpdateAsync(setters => setters
                .SetProperty(candidate => candidate.LastSearchUTC, query.LastSearchUTC)
                .SetProperty(candidate => candidate.SearchResultsCount, query.SearchResultsCount)
                .SetProperty(candidate => candidate.LastRepoPushedSeenUTC, query.LastRepoPushedSeenUTC)
                .SetProperty(candidate => candidate.LastSuccessfulSearchUTC, query.LastSuccessfulSearchUTC),
                cancellationToken);
    }

    private async Task<List<NodeReportDto>> ProcessResultAndCollectAsync(DBContext db, RepoReference repoRef, SearchProviderToken token, SearchQuery query, long? discoveredBy)
    {
        var discoveredKeys = new List<NodeReportDto>();
        try
        {
            // Get file content
            var content = await FetchFileContentAsync(repoRef, token);
            MetricsService.Instance.RecordGitHubRequest();

            if (string.IsNullOrEmpty(content))
                return discoveredKeys;

            MetricsService.Instance.RecordFileScanned();

            // Search for API keys using all provider patterns (pre-compiled for performance)
            foreach (var (provider, regex) in _compiledPatterns)
            {
                System.Text.RegularExpressions.MatchCollection matches;
                try { matches = regex.Matches(content); }
                catch (System.Text.RegularExpressions.RegexMatchTimeoutException) { continue; }

                foreach (System.Text.RegularExpressions.Match match in matches)
                {
                    var apiKey = (provider.ApiType == ApiTypeEnum.ServerCredential || match.Groups.Count <= 1)
                        ? match.Value
                        : match.Groups[1].Value;

                    // Reject env-var names, placeholders and slices of longer
                    // tokens before they become rows. Several legacy provider
                    // patterns are deliberately broad; without this a git SHA
                    // or the literal text "COHERE_API_KEY" is stored as a key.
                    if (provider.ApiType != ApiTypeEnum.ServerCredential)
                    {
                        var span = match.Groups.Count > 1 && match.Groups[1].Success
                            ? match.Groups[1]
                            : match;

                        if (KeyCandidateGuards.LooksLikeJunk(apiKey) ||
                            KeyCandidateGuards.IsEmbeddedInLargerToken(content, span.Index, span.Length))
                        {
                            continue;
                        }
                    }

                        // Special handling for Kling AI (Access Key + Secret Key pairing)
                        if (provider.ApiType == ApiTypeEnum.KlingAI && !apiKey.Contains(':'))
                        {
                            var secretKey = await ExtractKlingSecretFromContextAsync(content, match.Index);
                            if (!string.IsNullOrEmpty(secretKey))
                            {
                                apiKey = $"{apiKey}:{secretKey}";
                            }
                        }

                        // Special handling for AWS IAM (AKIA/ASIA + Secret + optional Session Token context pairing)
                        if (provider.ApiType == ApiTypeEnum.AWSIAM && !apiKey.Contains(":::") && !apiKey.Contains("|"))
                        {
                            var (secretKey, sessionToken) = await ExtractAwsSecretAndTokenFromContextAsync(content, apiKey, match.Index);
                            if (!string.IsNullOrEmpty(secretKey))
                            {
                                apiKey = string.IsNullOrEmpty(sessionToken) 
                                    ? $"{apiKey}:::{secretKey}"
                                    : $"{apiKey}:::{secretKey}:::{sessionToken}";
                            }
                        }

                        // Special handling for Azure OpenAI (Key + Endpoint pairing)
                        if (provider.ApiType == ApiTypeEnum.AzureOpenAI && !apiKey.Contains('|'))
                        {
                            var azureEndpoint = await ExtractAzureOpenAiEndpointFromContextAsync(content, match.Index);
                            if (!string.IsNullOrEmpty(azureEndpoint))
                            {
                                apiKey = $"{apiKey}|{azureEndpoint}";
                            }
                        }

                        if (IsWorkerMode)
                        {
                            discoveredKeys.Add(new NodeReportDto
                            {
                                 ApiKey = apiKey,
                                 ApiType = provider.ApiType,
                                 Metadata = $"[Worker {(!string.IsNullOrEmpty(NodeToken) && NodeToken.Length > 5 ? NodeToken.Substring(0, 5) : "Unknown")}]",
                                 RepoName = repoRef.RepoName ?? string.Empty,
                                 RepoOwner = repoRef.RepoOwner ?? string.Empty,
                                 FilePath = repoRef.FilePath ?? string.Empty,
                                 FileUrl = repoRef.FileURL ?? string.Empty
                             });
                            Interlocked.Increment(ref _newKeysFound);
                            MetricsService.Instance.RecordKeyFound();
                        }
                        else
                        {
                            var exists = await db.APIKeys
                                .AnyAsync(k => k.ApiKey == apiKey, _cancellationTokenSource!.Token);

                            if (exists)
                            {
                                Interlocked.Increment(ref _duplicateKeysFound);
                                MetricsService.Instance.RecordDuplicate();
                                continue;
                            }

                        // Add new key
                        var newKey = new APIKey
                        {
                            ApiKey = apiKey,
                            ApiType = provider.ApiType,
                            Status = ApiStatusEnum.Unverified,
                            SearchProvider = token.SearchProvider,
                            FirstFoundUTC = DateTime.UtcNow,
                            LastFoundUTC = DateTime.UtcNow,
                            DiscoveredByTelegramId = discoveredBy
                        };

                        // Add repo reference (clone to avoid EF tracking conflicts if same file has multiple keys)
                        var newRepoRef = new RepoReference
                        {
                            RepoURL = repoRef.RepoURL,
                            RepoOwner = repoRef.RepoOwner,
                            RepoName = repoRef.RepoName,
                            RepoDescription = repoRef.RepoDescription,
                            RepoId = repoRef.RepoId,
                            FileURL = repoRef.FileURL,
                            FileName = repoRef.FileName,
                            FilePath = repoRef.FilePath,
                            FileSHA = repoRef.FileSHA,
                            ApiContentUrl = repoRef.ApiContentUrl,
                            CodeContext = repoRef.CodeContext,
                            LineNumber = repoRef.LineNumber,
                            Branch = repoRef.Branch,
                            SearchQueryId = query.Id,
                            FoundUTC = DateTime.UtcNow,
                            Provider = repoRef.Provider ??
                                ((int)token.SearchProvider == 0
                                    ? "GitHub"
                                    : token.SearchProvider.ToString())
                        };
                        newKey.References.Add(newRepoRef);

                            try
                            {
                                db.APIKeys.Add(newKey);
                                await db.SaveChangesAsync(_cancellationTokenSource!.Token);

                                Interlocked.Increment(ref _newKeysFound);
                                MetricsService.Instance.RecordKeyFound();
                                Console.WriteLine($"[green]+ New {Markup.Escape(provider.ProviderName)} key found![/]");
                                Console.WriteLine($"  [dim]Source: {Markup.Escape(repoRef.FileURL ?? "Unknown")}[/]");
                                Console.WriteLine($"  [dim]Repo: {Markup.Escape(repoRef.RepoURL ?? "Unknown")}[/]");
                            }
                            catch (DbUpdateException) // Likely a unique constraint violation
                            {
                                db.Entry(newKey).State = EntityState.Detached; // Remove from tracker
                                Interlocked.Increment(ref _duplicateKeysFound);
                            }
                        }
                    }
            }
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Error processing result: {Url}", repoRef.FileURL);
        }
        return discoveredKeys;
    }

    private async Task ReportBulkDiscoveryAsync(List<NodeReportDto> discoveries)
    {
        if (string.IsNullOrEmpty(MasterApiUrl) || string.IsNullOrEmpty(NodeToken) || !discoveries.Any())
            return;

        try
        {
            using var client = _httpClientFactory.CreateClient();
            client.DefaultRequestHeaders.Add("X-Node-Token", NodeToken);

            var report = new NodeBulkReportDto { Discoveries = discoveries };
            var response = await client.PostAsJsonAsync($"{MasterApiUrl.TrimEnd('/')}/api/v1/nodes/report", report);

            if (response.IsSuccessStatusCode)
            {
                _logger?.LogInformation("Successfully reported {Count} keys to Master.", discoveries.Count);
            }
            else
            {
                _logger?.LogWarning("Failed to report bulk discoveries: {Status}", response.StatusCode);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Exception in bulk reporting");
        }
    }

    private async Task ReportDiscoveryAsync(NodeReportDto discovery)
    {
        if (string.IsNullOrEmpty(MasterApiUrl) || string.IsNullOrEmpty(NodeToken))
            return;

        try
        {
            using var client = _httpClientFactory.CreateClient(); // use 'using' to ensure disposal
            client.DefaultRequestHeaders.Add("X-Node-Token", NodeToken);

            var report = new NodeBulkReportDto { Discoveries = new List<NodeReportDto> { discovery } };
            var response = await client.PostAsJsonAsync($"{MasterApiUrl.TrimEnd('/')}/api/v1/nodes/report", report);

            if (response.IsSuccessStatusCode)
            {
                var result = await response.Content.ReadFromJsonAsync<dynamic>();
                // We could track successful reports here
            }
            else
            {
                _logger?.LogWarning("Failed to report discovery to master: {Status}", response.StatusCode);
            }
        }
        catch (Exception ex)
        {
            _logger?.LogError(ex, "Exception reporting discovery to master");
        }
    }

    private async Task<string?> FetchFileContentAsync(RepoReference repoRef, SearchProviderToken token)
    {
        try
        {
            var ct = _cancellationTokenSource?.Token ?? CancellationToken.None;
            using var client = _httpClientFactory.CreateClient();
            client.Timeout = TimeSpan.FromSeconds(15);
            client.DefaultRequestHeaders.UserAgent.ParseAdd("UnsecuredAPIKeys-Lite/1.1");

            var provider = string.IsNullOrWhiteSpace(repoRef.Provider) ? "GitHub" : repoRef.Provider;
            string? url = null;

            if (string.Equals(provider, "GitHub", StringComparison.OrdinalIgnoreCase))
            {
                // GitHub code-search results expose the HTML blob URL in
                // ApiContentUrl. Fetch the raw file instead so the scanner never
                // parses rendered HTML for secrets.
                ApplyProviderCredential(client, provider, token.Token);

                // Format: https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}
                if (!string.IsNullOrEmpty(repoRef.RepoOwner) &&
                    !string.IsNullOrEmpty(repoRef.RepoName) &&
                    !string.IsNullOrEmpty(repoRef.FilePath))
                {
                    var branch = repoRef.Branch ?? "main";
                    url = $"https://raw.githubusercontent.com/{repoRef.RepoOwner}/{repoRef.RepoName}/{branch}/{repoRef.FilePath}";
                }
            }
            else if (!string.IsNullOrWhiteSpace(repoRef.ApiContentUrl))
            {
                // GitLab, Sourcegraph, Hugging Face, and Azure DevOps results all
                // provide a canonical raw/API content URL for the matched file.
                ApplyProviderCredential(client, provider, token.Token);
                url = repoRef.ApiContentUrl;
            }
            else
            {
                // A non-GitHub provider without a content URL cannot be fetched from
                // raw.githubusercontent.com; skip rather than silently mis-fetching.
                return null;
            }

            if (string.IsNullOrEmpty(url))
                return null;

            var response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);

            // Try 'master' if 'main' fails for GitHub
            if (!response.IsSuccessStatusCode &&
                repoRef.Branch == null &&
                string.Equals(provider, "GitHub", StringComparison.OrdinalIgnoreCase) &&
                !string.IsNullOrWhiteSpace(repoRef.RepoOwner) &&
                !string.IsNullOrWhiteSpace(repoRef.RepoName) &&
                !string.IsNullOrWhiteSpace(repoRef.FilePath))
            {
                url = $"https://raw.githubusercontent.com/{repoRef.RepoOwner}/{repoRef.RepoName}/master/{repoRef.FilePath}";
                response = await client.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct);
            }

            if (!response.IsSuccessStatusCode)
                return null;

            // Skip excessively large files (e.g. > 1MB) to prevent LOH memory fragmentation on Render Free Tier
            if (response.Content.Headers.ContentLength.HasValue && response.Content.Headers.ContentLength.Value > 1024 * 1024)
            {
                _logger?.LogDebug("Skipping large file {Path} ({Size} bytes)", repoRef.FilePath, response.Content.Headers.ContentLength.Value);
                return null;
            }

            // Stream and limit reading to max 512KB
            const int maxBytes = 512 * 1024;
            using var stream = await response.Content.ReadAsStreamAsync(ct);
            using var reader = new StreamReader(stream, System.Text.Encoding.UTF8, true, 4096, leaveOpen: false);
            var charBuffer = new char[maxBytes / 2];
            int charsRead = await reader.ReadAsync(charBuffer, 0, charBuffer.Length);
            if (charsRead <= 0) return null;
            return new string(charBuffer, 0, charsRead);
        }
        catch (OperationCanceledException) when (_cancellationTokenSource?.Token.IsCancellationRequested == true)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    private static void ApplyProviderCredential(HttpClient client, string provider, string credential)
    {
        if (string.IsNullOrWhiteSpace(credential))
        {
            return;
        }

        if (string.Equals(provider, "GitLab", StringComparison.OrdinalIgnoreCase))
        {
            client.DefaultRequestHeaders.Add("PRIVATE-TOKEN", credential);
            client.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", credential);
            return;
        }

        if (string.Equals(provider, "AzureDevOps", StringComparison.OrdinalIgnoreCase))
        {
            // Azure DevOps PATs authenticate through HTTP Basic with an empty username.
            client.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue(
                    "Basic",
                    Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes($":{credential}")));
            return;
        }

        if (string.Equals(provider, "Sourcegraph", StringComparison.OrdinalIgnoreCase))
        {
            // Sourcegraph access tokens use the "token" scheme, not Bearer.
            client.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("token", credential);
            return;
        }

        if (string.Equals(provider, "Gitea", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(provider, "Forgejo", StringComparison.OrdinalIgnoreCase))
        {
            client.DefaultRequestHeaders.Authorization =
                new System.Net.Http.Headers.AuthenticationHeaderValue("token", credential);
            return;
        }

        client.DefaultRequestHeaders.Authorization =
            new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", credential);
    }

    private static async Task<(string? secretKey, string? sessionToken)> ExtractAwsSecretAndTokenFromContextAsync(string content, string accessKeyId, int matchIndex)
    {
        var contextExtractor = new UnsecuredAPIKeys.Providers.ServerProviders.Services.ContextExtractor();
        var credentialContext = await contextExtractor.ExtractContextAsync(content, matchIndex, 15);
        var context = credentialContext.FullContext;
        if (string.IsNullOrEmpty(context)) return (null, null);

        string? secretKey = null;
        string? sessionToken = null;

        // Named secret key assignment pattern (prevents false positive matches against arbitrary 40-char strings)
        var secretMatch = System.Text.RegularExpressions.Regex.Match(context,
            @"\b(?:AWS_SECRET_ACCESS_KEY|aws_secret_access_key|SecretAccessKey|secret_key|secret)\s*[:=]\s*['""]?([A-Za-z0-9/+=]{20,})['""]?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromSeconds(2));

        if (secretMatch.Success)
        {
            secretKey = secretMatch.Groups[1].Value.Trim('\'', '"', ';', ',');
        }

        // Session Token pattern
        var tokenMatch = System.Text.RegularExpressions.Regex.Match(context,
            @"\b(?:AWS_SESSION_TOKEN|aws_session_token|SessionToken|security_token)\s*[:=]\s*['""]?([A-Za-z0-9/+=]{50,})['""]?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromSeconds(2));

        if (tokenMatch.Success)
        {
            sessionToken = tokenMatch.Groups[1].Value.Trim('\'', '"', ';', ',');
        }

        return (secretKey, sessionToken);
    }

    private static async Task<string?> ExtractAzureOpenAiEndpointFromContextAsync(string content, int matchIndex)
    {
        var contextExtractor = new UnsecuredAPIKeys.Providers.ServerProviders.Services.ContextExtractor();
        var credentialContext = await contextExtractor.ExtractContextAsync(content, matchIndex, 15);
        var context = credentialContext.FullContext;
        if (string.IsNullOrEmpty(context)) return null;

        var endpointMatch = System.Text.RegularExpressions.Regex.Match(context,
            @"\b(?:AZURE_OPENAI_ENDPOINT|AZURE_ENDPOINT|AZURE_OPENAI_BASE_PATH)\s*[:=]\s*['""]?(https://[a-zA-Z0-9_\-]+\.(?:openai\.azure\.com|cognitiveservices\.azure\.com|ai\.azure\.com))['""]?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromSeconds(2));

        if (endpointMatch.Success)
        {
            return endpointMatch.Groups[1].Value.Trim('\'', '"', ';', ',');
        }

        var rawUrlMatch = System.Text.RegularExpressions.Regex.Match(context,
            @"\b(https://[a-zA-Z0-9_\-]+\.(?:openai\.azure\.com|cognitiveservices\.azure\.com|ai\.azure\.com))\b",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromSeconds(2));

        if (rawUrlMatch.Success)
        {
            return rawUrlMatch.Groups[1].Value.Trim('\'', '"', ';', ',');
        }

        return null;
    }

    private static async Task<string?> ExtractKlingSecretFromContextAsync(string content, int matchIndex)
    {
        var contextExtractor = new UnsecuredAPIKeys.Providers.ServerProviders.Services.ContextExtractor();
        var credentialContext = await contextExtractor.ExtractContextAsync(content, matchIndex, 15);
        var context = credentialContext.FullContext;
        if (string.IsNullOrEmpty(context)) return null;

        var secretMatch = System.Text.RegularExpressions.Regex.Match(context,
            @"\b(?:KLING_SECRET_KEY|kling_secret_key|KLING_SK|kling_sk|secret_key|secret)\s*[:=]\s*['""]?([A-Za-z0-9]{16,})['""]?",
            System.Text.RegularExpressions.RegexOptions.IgnoreCase,
            TimeSpan.FromSeconds(2));

        if (secretMatch.Success)
        {
            return secretMatch.Groups[1].Value.Trim('\'', '"', ';', ',');
        }

        return null;
    }
}
