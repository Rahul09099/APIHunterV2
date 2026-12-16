using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Spectre.Console;
using System.Diagnostics;
using System.Text.Json;
using UnsecuredAPIKeys.Data;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Data.Models;
using UnsecuredAPIKeys.Providers;
using UnsecuredAPIKeys.Providers._Interfaces;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Services;

/// <summary>
/// Per-provider rate limiter using SemaphoreSlim.
/// Prevents hammering any single provider with too many concurrent requests.
///
/// IMPACT: Reduces 429 (Too Many Requests) errors from providers.
/// Each provider gets its own semaphore sized from ProviderRateLimits constants.
/// </summary>
internal static class ProviderRateLimiter
{
    private static readonly System.Collections.Concurrent.ConcurrentDictionary<string, SemaphoreSlim> _semaphores = new();

    public static SemaphoreSlim GetSemaphore(string providerName)
    {
        return _semaphores.GetOrAdd(providerName, name =>
        {
            int limit = name switch
            {
                "OpenAI"       => ProviderRateLimits.OpenAI,
                "Anthropic"    => ProviderRateLimits.Anthropic,
                "Google"       => ProviderRateLimits.Google,
                "DeepSeek"     => ProviderRateLimits.DeepSeek,
                "Groq"         => ProviderRateLimits.Groq,
                "Mistral AI"   => ProviderRateLimits.Mistral,
                "OpenRouter"   => ProviderRateLimits.OpenRouter,
                "Perplexity"   => ProviderRateLimits.Perplexity,
                "Cerebras"     => ProviderRateLimits.Cerebras,
                "Voyage AI"    => ProviderRateLimits.VoyageAI,
                "AWS Bedrock"  => ProviderRateLimits.AWSBedrock,
                "Azure OpenAI" => ProviderRateLimits.AzureOpenAI,
                "AWS IAM"      => ProviderRateLimits.AWSIAM,
                _              => ProviderRateLimits.Default
            };
            return new SemaphoreSlim(limit, limit);
        });
    }
}

/// <summary>
/// Verifier service that maintains up to 50 valid API keys.
/// When a key becomes invalid, verifies new keys to maintain the limit.
/// </summary>
public class VerifierService(
    DBContext dbContext,
    IDbContextFactory<DBContext> dbContextFactory,
    IHttpClientFactory httpClientFactory,
    HashSet<ApiTypeEnum>? selectedApiTypes = null,
    bool reVerifyOnly = false,
    ILogger<VerifierService>? logger = null,
    bool includeInvalid = false,
    DateTime? invalidSweepCutoff = null,
    bool skipLegacyProviders = false)
{
    private readonly IReadOnlyList<IApiKeyProvider> _providers = ApiProviderRegistry.VerifierProviders;
    private readonly HashSet<ApiTypeEnum>? _selectedApiTypes = selectedApiTypes;
    private readonly bool _includeInvalid = includeInvalid;
    private readonly DateTime? _invalidSweepCutoff = invalidSweepCutoff;
    private readonly bool _skipLegacyProviders = skipLegacyProviders;

    // Providers whose old patterns matched bare 32/40-char tokens. Their rows are
    // mostly hashes and fragments, so the sweep handles them after every
    // attributable provider has been rechecked.
    private static readonly ApiTypeEnum[] LegacyBarePatternProviders =
    [
        ApiTypeEnum.Cohere,
        ApiTypeEnum.ElevenLabs,
        ApiTypeEnum.PiAPI,
        ApiTypeEnum.WeatherApi
    ];
    private CancellationTokenSource? _cancellationTokenSource;

    private int _validCount;
    private int _invalidCount;
    private int _verifiedCount;
    private bool _isIdle;
    private DateTime _serviceStartTime;
    
    public bool IsWorkerMode { get; set; } = string.Equals(Environment.GetEnvironmentVariable("IS_WORKER_MODE"), "true", StringComparison.OrdinalIgnoreCase);

    public async Task RunAsync(CancellationToken cancellationToken)
    {
        if (IsWorkerMode)
        {
            Console.WriteLine("[yellow]⚠️ Verifier skipped: Ghost Worker node is strictly stateless and won't run verification cycles.[/]");
            return;
        }

        _cancellationTokenSource = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _serviceStartTime = DateTime.UtcNow;

        Console.WriteLine("[green]Starting verifier service...[/]");
        Console.WriteLine($"[dim]Target valid keys: [yellow]{LiteLimits.MAX_VALID_KEYS}[/][/]");
        Console.WriteLine($"[dim]Loaded {_providers.Count} verification providers[/]");

        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0)
        {
            Console.WriteLine($"[yellow]Verifying only selected API types:[/]");
            foreach (var apiType in _selectedApiTypes.OrderBy(t => t.ToString()))
            {
                Console.WriteLine($"  [dim]- {apiType}[/]");
            }
        }
        else
        {
            foreach (var provider in _providers)
            {
                Console.WriteLine($"  [dim]- {Markup.Escape(provider.ProviderName)}[/]");
            }
        }

        // Run continuously
        while (!_cancellationTokenSource.Token.IsCancellationRequested)
        {
            try
            {
                await RunVerificationCycleAsync();

                if (_cancellationTokenSource.Token.IsCancellationRequested)
                    break;

                if (_isIdle)
                {
                    Console.WriteLine("[green]Verifier has completed all pending work. Stopping service.[/]");
                    break;
                }

                // Flush metrics to DB periodically (best-effort, non-blocking with isolated DbContext)
                _ = Task.Run(async () =>
                {
                    try
                    {
                        await using var metricsDb = await dbContextFactory.CreateDbContextAsync();
                        await MetricsService.Instance.FlushIfDueAsync(metricsDb);
                    }
                    catch (Exception ex)
                    {
                        logger?.LogWarning("Failed to flush metrics: {Error}", ex.Message);
                    }
                });

                // Wait before next cycle
                if (!_isIdle)
                {
                    Console.WriteLine($"[dim]Waiting {LiteLimits.VERIFICATION_DELAY_MS / 1000}s before next verification cycle...[/]");
                }
                await Task.Delay(LiteLimits.VERIFICATION_DELAY_MS, _cancellationTokenSource.Token);

                // Reset counters
                _validCount = 0;
                _invalidCount = 0;
                _verifiedCount = 0;
            }
            catch (OperationCanceledException)
            {
                break;
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[red]Error during verification: {Markup.Escape(ex.Message)}[/]");
                logger?.LogError(ex, "Verification cycle error");
                await Task.Delay(5000, _cancellationTokenSource.Token);
            }
        }

        Console.WriteLine("[green]Verifier stopped.[/]");
    }

    private async Task RunVerificationCycleAsync()
    {
        // Count current valid keys (filtered by selected types if applicable)
        var query = dbContext.APIKeys.Where(k => k.Status == ApiStatusEnum.Valid);
        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0)
        {
            query = query.Where(k => _selectedApiTypes.Contains(k.ApiType));
        }
        var currentValidCount = await query.CountAsync(_cancellationTokenSource!.Token);
        
        if (!_isIdle)
        {
            Console.WriteLine($"[dim]Current valid keys: [yellow]{currentValidCount}[/] / [yellow]{LiteLimits.MAX_VALID_KEYS}[/][/]");
        }

        int processed;
        if (_includeInvalid)
        {
            // Explicit invalid-key sweep: only rows that were previously marked
            // Invalid and have not been re-checked since the sweep cutoff.
            processed = await VerifyHistoricalInvalidKeysAsync();
        }
        else if (reVerifyOnly)
        {
            // Explicit re-verify mode: re-check every valid key not already
            // touched in this run.
            processed = await ReVerifyExistingKeysAsync(includeFresh: true);
        }
        else if (currentValidCount >= LiteLimits.MAX_VALID_KEYS)
        {
            processed = await ReVerifyExistingKeysAsync(includeFresh: false);
        }
        else
        {
            // Always verify new keys, but also rotate a slice of existing valid
            // keys through re-verification. Without this, a key that is revoked
            // after being marked Valid stays "Valid" forever, because the growth
            // limit (MAX_VALID_KEYS = 1,000,000) is never reached.
            var newProcessed = await VerifyNewKeysAsync(
                LiteLimits.MAX_VALID_KEYS - currentValidCount);
            var reProcessed = await ReVerifyExistingKeysAsync(includeFresh: false);
            processed = newProcessed + reProcessed;
        }

        // Only stop when a full cycle had nothing to do. New-key verification and
        // re-verification must not mark each other idle.
        _isIdle = processed == 0;

        // Display summary only if not idle
        if (!_isIdle)
        {
            var table = new Table()
                .Border(TableBorder.Rounded)
                .AddColumn("[bold]Metric[/]")
                .AddColumn("[bold]Value[/]");

            table.AddRow("Keys Verified", _verifiedCount.ToString());
            table.AddRow("Now Valid", $"[green]{_validCount}[/]");
            table.AddRow("Now Invalid", $"[red]{_invalidCount}[/]");

            var newValidCount = await dbContext.APIKeys
                .CountAsync(k => k.Status == ApiStatusEnum.Valid, _cancellationTokenSource!.Token);
            table.AddRow("Total Valid", $"[yellow]{newValidCount}[/] / [yellow]{LiteLimits.MAX_VALID_KEYS}[/]");

            AnsiConsole.Write(table);
        }
    }

    private async Task<int> ReVerifyExistingKeysAsync(bool includeFresh)
    {
        Console.WriteLine("[dim]Re-verifying existing valid keys...[/]");

        // Explicit re-verify mode re-checks everything not already checked in
        // this run. The rolling path only touches keys older than
        // REVERIFY_STALE_MINUTES so a freshly confirmed key is not hammered.
        var cutoff = includeFresh
            ? _serviceStartTime
            : DateTime.UtcNow.AddMinutes(-LiteLimits.REVERIFY_STALE_MINUTES);

        // Get oldest verified keys first (filtered by selected types if applicable)
        var query = dbContext.APIKeys.Where(k => (k.Status == ApiStatusEnum.Valid || k.Status == ApiStatusEnum.ValidNoCredits)
            && (k.LastCheckedUTC == null || k.LastCheckedUTC < cutoff));
            
        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0)
        {
            query = query.Where(k => _selectedApiTypes.Contains(k.ApiType));
        }
        var keysToReVerify = await query
            .OrderBy(k => k.LastCheckedUTC)
            .Take(LiteLimits.REVERIFY_BATCH_SIZE)
            .ToListAsync(_cancellationTokenSource!.Token);

        if (keysToReVerify.Count == 0)
        {
            if (!_isIdle)
            {
                Console.WriteLine("[yellow]No stale valid keys need re-verification.[/]");
            }
            return 0;
        }

        await AnsiConsole.Progress()
            .StartAsync(async ctx =>
            {
                var task = ctx.AddTask("[green]Re-verifying keys[/]", maxValue: keysToReVerify.Count);

                await Parallel.ForEachAsync(keysToReVerify, new ParallelOptions
                {
                    MaxDegreeOfParallelism = 3,
                    CancellationToken = _cancellationTokenSource.Token
                }, async (key, ct) =>
                {
                    try
                    {
                        await using var localDb = await dbContextFactory.CreateDbContextAsync(ct);
                        var localKey = await localDb.APIKeys.FindAsync(new object[] { key.Id }, ct);
                        if (localKey != null)
                        {
                            await VerifyKeyAsync(localDb, localKey);
                            await localDb.SaveChangesAsync(ct);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        logger?.LogWarning(ex, "Failed to re-verify key {KeyId}", key.Id);
                    }
                    finally
                    {
                        task.Increment(1);
                    }
                });
            });

        return keysToReVerify.Count;
    }

    /// <summary>
    /// Re-checks keys that were previously marked Invalid. Invalid rows are
    /// normally excluded from every verification path; this sweep gives each
    /// row one more attempt under the current claimant logic.
    ///
    /// The fixed cutoff makes the sweep resumable and auditable: every row that
    /// is processed gets LastCheckedUTC >= cutoff, so it is never selected again
    /// in the same sweep. Restarting with a fresh cutoff continues where the
    /// previous run stopped. Junk rows (env names, placeholders) are rejected by
    /// the guards without any provider call.
    /// </summary>
    private async Task<int> VerifyHistoricalInvalidKeysAsync()
    {
        var cutoff = _invalidSweepCutoff ?? _serviceStartTime;

        var query = dbContext.APIKeys.Where(k =>
            k.Status == ApiStatusEnum.Invalid &&
            (k.LastCheckedUTC == null || k.LastCheckedUTC < cutoff));

        if (_skipLegacyProviders)
        {
            query = query.Where(k => !LegacyBarePatternProviders.Contains(k.ApiType));
        }

        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0)
        {
            query = query.Where(k => _selectedApiTypes.Contains(k.ApiType));
        }

        var keysToSweep = await query
            .OrderBy(k => LegacyBarePatternProviders.Contains(k.ApiType) ? 1 : 0)
            .ThenBy(k => k.LastCheckedUTC)
            .ThenBy(k => k.Id)
            .Take(LiteLimits.INVALID_SWEEP_BATCH_SIZE)
            .ToListAsync(_cancellationTokenSource!.Token);

        if (keysToSweep.Count == 0)
        {
            Console.WriteLine($"[green]Invalid sweep complete: no rows older than {cutoff:u} remain.[/]");
            return 0;
        }

        Console.WriteLine($"[dim]Invalid sweep: re-checking {keysToSweep.Count} rows (cutoff {cutoff:u})...[/]");

        var recovered = 0;
        await AnsiConsole.Progress().StartAsync(async ctx =>
        {
            var task = ctx.AddTask("[green]Re-checking invalid keys[/]", maxValue: keysToSweep.Count);

            await Parallel.ForEachAsync(keysToSweep, new ParallelOptions
            {
                MaxDegreeOfParallelism = LiteLimits.INVALID_SWEEP_CONCURRENCY,
                CancellationToken = _cancellationTokenSource.Token
            }, async (key, ct) =>
            {
                try
                {
                    await using var localDb = await dbContextFactory.CreateDbContextAsync(ct);
                    var localKey = await localDb.APIKeys.FindAsync(new object[] { key.Id }, ct);
                    if (localKey != null)
                    {
                        if (await VerifyKeyAsync(localDb, localKey))
                            Interlocked.Increment(ref recovered);
                        await localDb.SaveChangesAsync(ct);
                    }
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    logger?.LogWarning(ex, "Failed to re-check invalid key {KeyId}", key.Id);
                }
                finally
                {
                    task.Increment(1);
                }
            });
        });

        Console.WriteLine(recovered > 0
            ? $"[green]Invalid sweep recovered {recovered} key(s) in this batch.[/]"
            : "[dim]Invalid sweep: no valid keys in this batch.[/]");

        return keysToSweep.Count;
    }

    private async Task<int> VerifyNewKeysAsync(int neededCount)
    {
        if (!_isIdle)
        {
            Console.WriteLine($"[dim]Verifying unverified keys (need {neededCount} more valid)...[/]");
        }

        // Get unverified keys (filtered by selected types if applicable)
        // Get keys that need verification (Unverified or previously encountered an Error)
        var cooldownCutoff = DateTime.UtcNow.AddMinutes(-LiteLimits.VERIFICATION_RETRY_COOLDOWN_MINUTES);
        var query = dbContext.APIKeys.Where(k =>
            (k.Status == ApiStatusEnum.Unverified || k.Status == ApiStatusEnum.Error) &&
            (k.LastCheckedUTC == null || k.LastCheckedUTC < cooldownCutoff));
        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0)
        {
            query = query.Where(k => _selectedApiTypes.Contains(k.ApiType));
        }
        // Debug: Log breakdown of keys for selected types (single query instead of N×5 queries)
        if (_selectedApiTypes != null && _selectedApiTypes.Count > 0 && !_isIdle)
        {
            var breakdown = await dbContext.APIKeys
                .Where(k => _selectedApiTypes.Contains(k.ApiType))
                .GroupBy(k => new { k.ApiType, k.Status })
                .Select(g => new { g.Key.ApiType, g.Key.Status, Count = g.Count() })
                .ToListAsync(_cancellationTokenSource!.Token);

            foreach (var apiType in _selectedApiTypes)
            {
                var unverified = breakdown.FirstOrDefault(x => x.ApiType == apiType && x.Status == ApiStatusEnum.Unverified)?.Count ?? 0;
                var valid      = breakdown.FirstOrDefault(x => x.ApiType == apiType && x.Status == ApiStatusEnum.Valid)?.Count ?? 0;
                var invalid    = breakdown.FirstOrDefault(x => x.ApiType == apiType && x.Status == ApiStatusEnum.Invalid)?.Count ?? 0;
                var noCredits  = breakdown.FirstOrDefault(x => x.ApiType == apiType && x.Status == ApiStatusEnum.ValidNoCredits)?.Count ?? 0;
                var errorCount = breakdown.FirstOrDefault(x => x.ApiType == apiType && x.Status == ApiStatusEnum.Error)?.Count ?? 0;
                Console.WriteLine($"[dim]Type {apiType}: {unverified} unverified, {valid} valid, {invalid} invalid, {noCredits} no-credits, {errorCount} error[/]");
            }
        }

        // Bounded batch fetch: Process at most LiteLimits.VERIFICATION_BATCH_SIZE keys per cycle to prevent OOM
        var batchSize = Math.Min(neededCount * 2, LiteLimits.VERIFICATION_BATCH_SIZE);
        var keysToVerify = await query
            .OrderBy(k => k.FirstFoundUTC)
            .Take(batchSize)
            .ToListAsync(_cancellationTokenSource!.Token);

        if (keysToVerify.Count == 0)
        {
            if (!_isIdle)
            {
                Console.WriteLine("[yellow]No unverified keys available.[/]");
            }
            return 0;
        }

        await AnsiConsole.Progress()
            .StartAsync(async ctx =>
            {
                var task = ctx.AddTask("[green]Verifying new keys[/]", maxValue: keysToVerify.Count);
                var validFound = 0;

                await Parallel.ForEachAsync(keysToVerify, new ParallelOptions
                {
                    MaxDegreeOfParallelism = 3,
                    CancellationToken = _cancellationTokenSource.Token
                }, async (key, ct) =>
                {
                    if (Volatile.Read(ref validFound) >= neededCount) return;

                    try
                    {
                        // Use a factory-created context per key for concurrency safety
                        await using var localDb = await dbContextFactory.CreateDbContextAsync(ct);
                        var localKey = await localDb.APIKeys.FindAsync(new object[] { key.Id }, ct);
                        if (localKey != null)
                        {
                            var wasValid = await VerifyKeyAsync(localDb, localKey);
                            if (wasValid) Interlocked.Increment(ref validFound);
                            await localDb.SaveChangesAsync(ct);
                        }
                    }
                    catch (Exception ex) when (ex is not OperationCanceledException)
                    {
                        logger?.LogWarning(ex, "Failed to verify key {KeyId}", key.Id);
                    }
                    finally
                    {
                        task.Increment(1);
                    }
                });
            });

        return keysToVerify.Count;
    }

    private async Task<bool> VerifyKeyAsync(DBContext localDb, APIKey key)
    {
        Interlocked.Increment(ref _verifiedCount);
        MetricsService.Instance.RecordVerified();

        // Clear the previous response but keep ErrorCount across attempts. Resetting it
        // on every check made all "consecutive failures" rules below unreachable, so a
        // key whose checks kept failing could never be moved out of the Valid pool.
        key.ValidationResponse = null;

        // Retire pre-existing junk rows (env-var names, placeholders) without
        // spending provider calls on them. These were stored before the scrape
        // guards existed and can never validate.
        if (key.ApiType != ApiTypeEnum.ServerCredential && KeyCandidateGuards.LooksLikeJunk(key.ApiKey))
        {
            key.Status = ApiStatusEnum.Invalid;
            key.ValidationResponse = "Rejected: env-var name or placeholder, not a credential.";
            key.LastCheckedUTC = DateTime.UtcNow;
            key.ErrorCount = 0;
            await PurgeKeyReferencesAsync(localDb, key);
            Interlocked.Increment(ref _invalidCount);
            MetricsService.Instance.RecordInvalid();
            return false;
        }

        // Build list of providers to try, starting with the assigned one
        var providersToTry = GetProvidersToTry(key);

        if (providersToTry.Count == 0)
        {
            key.Status = ApiStatusEnum.Error;
            key.LastCheckedUTC = DateTime.UtcNow;
            Console.WriteLine($"[yellow]No matching providers for key[/]");
            return false;
        }

        // Try each matching provider until one succeeds
        bool sawTransientFailure = false;
        string? transientDetail = null;

        foreach (var provider in providersToTry)
        {
            // Acquire per-provider rate limit slot before making the API call
            var semaphore = ProviderRateLimiter.GetSemaphore(provider.ProviderName);
            await semaphore.WaitAsync(_cancellationTokenSource!.Token);

            var sw = Stopwatch.StartNew();
            try
            {
                var result = await provider.ValidateKeyAsync(key.ApiKey, httpClientFactory);
                sw.Stop();

                // Record latency for this provider
                MetricsService.Instance.RecordProviderLatency(provider.ProviderName, sw.ElapsedMilliseconds);

                key.ValidationResponse = result.Detail;
                key.LastCheckedUTC = DateTime.UtcNow;

                switch (result.Status)
                {
                    case Providers.Common.ValidationAttemptStatus.Valid:
                        // Check if the response indicates quota/rate limit issues FIRST
                        // Priority 1: Explicit flag from provider
                        // Priority 2: Keyword search (fallback for older providers)
                        if (result.IsQuotaExceeded ||
                            result.Detail?.Contains("quota", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("credit exhausted", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("insufficient quota", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("rate limit", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("rate_limit", StringComparison.OrdinalIgnoreCase) == true)
                        {
                            // Update the key's API type if a different provider validated it
                            if (key.ApiType != provider.ApiType)
                            {
                                Console.WriteLine($"[dim]Reclassified from {key.ApiType} to {provider.ApiType}[/]");
                                key.ApiType = provider.ApiType;
                            }
                            key.Status = ApiStatusEnum.ValidNoCredits;
                            key.ErrorCount = 0;
                            key.ValidationResponse = result.RawResponse ?? result.Detail ?? "Valid key but no credits";
                            Interlocked.Increment(ref _validCount);
                            Console.WriteLine($"[yellow]✓ Valid [no credits]: {Markup.Escape(provider.ProviderName)} key[/]");
                            if (!string.IsNullOrEmpty(result.Detail))
                                Console.WriteLine($"  [dim]Response: {Markup.Escape(result.Detail.Length > 100 ? result.Detail.Substring(0, 100) + "..." : result.Detail)}[/]");
                            return true;
                        }
                        
                        // Otherwise, it's genuinely valid with credits
                        // Update the key's API type if a different provider validated it
                        if (key.ApiType != provider.ApiType)
                        {
                            Console.WriteLine($"[dim]Reclassified from {key.ApiType} to {provider.ApiType}[/]");
                            key.ApiType = provider.ApiType;
                        }
                        // Update balance and account tier info
                        key.Balance = result.Balance;
                        key.AccountTier = result.AccountTier;
                        key.ValidationResponse = result.RawResponse ?? result.Detail ?? "Key is valid";
                        
                        // Merge models and structured metadata into Metadata field
                        var metadataObj = new Dictionary<string, object>();
                        if (result.Metadata != null)
                        {
                            foreach (var kvp in result.Metadata)
                                metadataObj[kvp.Key] = kvp.Value;
                        }

                        if (result.AvailableModels != null && result.AvailableModels.Any())
                        {
                            metadataObj["available_models"] = result.AvailableModels;
                        }

                        // Special case: Remove metadata for providers where standard fields are sufficient to save space
                        if (provider.ApiType == ApiTypeEnum.DeepSeek || provider.ApiType == ApiTypeEnum.OpenRouter)
                        {
                            key.Metadata = null;
                        }
                        else if (metadataObj.Any())
                        {
                            key.Metadata = JsonSerializer.Serialize(metadataObj, new JsonSerializerOptions { WriteIndented = true });
                        }
                        else
                        {
                            key.Metadata = null;
                        }

                        // Capture AWS metadata if applicable
                        if (result.AwsAccountId != null || result.AwsUserArn != null)
                        {
                            key.AwsAccountId = result.AwsAccountId;
                            key.AwsUserArn = result.AwsUserArn;
                            key.AwsUserId = result.AwsUserId;
                            key.AwsCredentialType = result.AwsCredentialType;
                            key.AwsRiskLevel = result.AwsRiskLevel;
                            key.AwsIsRootAccount = result.AwsIsRootAccount;
                            key.AwsAttachedPolicies = result.AwsAttachedPolicies != null
                                ? System.Text.Json.JsonSerializer.Serialize(result.AwsAttachedPolicies)
                                : null;
                        }

                        key.Status = ApiStatusEnum.Valid;
                        key.ErrorCount = 0;
                        key.ValidationResponse = result.RawResponse ?? result.Detail ?? "Key is valid";
                        Interlocked.Increment(ref _validCount);
                        MetricsService.Instance.RecordValid();
                        
                        var balanceInfo = !string.IsNullOrEmpty(key.Balance) ? $" [dim](Balance: {key.Balance})[/]" : "";
                        var tierInfo = !string.IsNullOrEmpty(key.AccountTier) ? $" [dim](Tier: {key.AccountTier})[/]" : "";
                        
                        Console.WriteLine($"[green]✓ Valid: {Markup.Escape(provider.ProviderName)} key[/]{balanceInfo}{tierInfo}");
                        if (!string.IsNullOrEmpty(result.Detail) && result.Detail != "Key is valid")
                            Console.WriteLine($"  [dim]Response: {Markup.Escape(result.Detail.Length > 100 ? result.Detail.Substring(0, 100) + "..." : result.Detail)}[/]");
                        return true;

                    case Providers.Common.ValidationAttemptStatus.HttpError:
                        // Check if it's a quota/credits issue based on detail
                        if (result.IsQuotaExceeded ||
                            result.Detail?.Contains("quota", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("credit exhausted", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("insufficient quota", StringComparison.OrdinalIgnoreCase) == true ||
                            result.Detail?.Contains("billing", StringComparison.OrdinalIgnoreCase) == true)
                        {
                            // Update the key's API type if a different provider validated it
                            if (key.ApiType != provider.ApiType)
                            {
                                Console.WriteLine($"[dim]Reclassified from {key.ApiType} to {provider.ApiType}[/]");
                                key.ApiType = provider.ApiType;
                            }
                            key.Status = ApiStatusEnum.ValidNoCredits;
                            key.ErrorCount = 0;
                            key.ValidationResponse = result.Detail ?? "Valid key but quota issue";
                            Interlocked.Increment(ref _validCount);
                            Console.WriteLine($"[yellow]✓ Valid [no credits]: {Markup.Escape(provider.ProviderName)} key[/]");
                            if (!string.IsNullOrEmpty(result.Detail))
                                Console.WriteLine($"  [dim]Response: {Markup.Escape(result.Detail.Length > 100 ? result.Detail.Substring(0, 100) + "..." : result.Detail)}[/]");
                            return true;
                        }
                        // HTTP error but not quota - try next provider
                        continue;

                    case Providers.Common.ValidationAttemptStatus.Unauthorized:
                        // A 401/403 from one claimant is not final: the key may
                        // belong to another provider whose pattern captures the
                        // same string (a legacy OpenAI sk- key is also claimed by
                        // DeepSeek and StabilityAI). Keep trying the remaining
                        // whole-key claimants before declaring it Invalid.
                        key.ValidationResponse = result.Detail ?? "Unauthorized";
                        continue;

                    case Providers.Common.ValidationAttemptStatus.NetworkError:
                        MetricsService.Instance.RecordNetworkError();
                        sawTransientFailure = true;
                        transientDetail = $"Network error: {result.Detail}";
                        continue;

                    case Providers.Common.ValidationAttemptStatus.ValidationUnavailable:
                        // The provider could not validate right now (HTTP 429, 5xx,
                        // overloaded, suspended project, etc.). This says nothing
                        // about whether the key is valid, so try the other claimants
                        // and, if none prove it, leave it for a later check.
                        sawTransientFailure = true;
                        transientDetail = result.Detail ?? "Validation temporarily unavailable";
                        continue;

                    default:
                        // Provider-specific error - try next provider
                        continue;
                }
            }
            catch (Exception ex)
            {
                logger?.LogWarning(ex, "Error verifying key {KeyId} with provider {Provider}", key.Id, provider.ProviderName);
                key.ValidationResponse = $"Exception: {ex.Message}";
                // Continue to next provider on exception
                continue;
            }
            finally
            {
                // Always release the rate limit slot, whether we returned, continued, or threw
                semaphore.Release();
            }
        }

        key.LastCheckedUTC = DateTime.UtcNow;

        // At least one claimant could not answer (429/5xx/network). If no
        // claimant proved the key, this is an unproven check, not a rejection:
        // count it once and leave the key for a later attempt.
        if (sawTransientFailure)
        {
            key.ErrorCount++;
            key.ValidationResponse = transientDetail ?? "Validation temporarily unavailable";

            if (key.Status is ApiStatusEnum.Valid or ApiStatusEnum.ValidNoCredits)
            {
                key.Status = ApiStatusEnum.Error;
                Console.WriteLine($"[yellow]↓ Demoted Valid→Error (unproven): key #{key.Id}[/]");
            }
            else if (key.ErrorCount >= 3 && key.Status == ApiStatusEnum.Unverified)
            {
                key.Status = ApiStatusEnum.Error;
            }

            Console.WriteLine($"[yellow]~ Validation unavailable for key #{key.Id}: {Markup.Escape(transientDetail ?? "transient error")}[/]");
            return false;
        }

        // No provider produced proof that the key works. For a previously Valid key
        // this is an unproven check (HTTP 400/403/404, candidate-only format, provider
        // error), not a revocation: demote to Error and keep its data for a later
        // re-check. New keys still become Invalid so dead candidates are reaped.
        if (key.Status is ApiStatusEnum.Valid or ApiStatusEnum.ValidNoCredits)
        {
            key.Status = ApiStatusEnum.Error;
            key.LastCheckedUTC = DateTime.UtcNow;
            if (string.IsNullOrEmpty(key.ValidationResponse))
            {
                key.ValidationResponse = "Could not re-establish that the key works";
            }
            Console.WriteLine($"[yellow]↓ Demoted to Error (no proof): key #{key.Id}[/]");
            return false;
        }

        key.Status = ApiStatusEnum.Invalid;
        if (string.IsNullOrEmpty(key.ValidationResponse))
        {
             key.ValidationResponse = "Invalid or unauthorized";
        }

        Interlocked.Increment(ref _invalidCount);
        MetricsService.Instance.RecordInvalid();
        
        // Optimization: Purge references for invalid keys to save space
        await PurgeKeyReferencesAsync(localDb, key);
        
        return false;
    }

    private async Task PurgeKeyReferencesAsync(DBContext localDb, APIKey key)
    {
        try
        {
            // 1. Delete associated repo references to reclaim 90%+ disk space
            await localDb.RepoReferences
                .Where(r => r.APIKeyId == key.Id)
                .ExecuteDeleteAsync();

            // 2. Strip large text fields, but keep the provider's rejection reason.
            //    ValidationResponse is the only proof of why the key was invalidated;
            //    clearing it made every dead key indistinguishable (and unreviewable).
            key.Metadata = null;
            key.Balance = null;
            key.AccountTier = null;
            key.AwsAttachedPolicies = null;
            key.Status = ApiStatusEnum.Invalid;
            key.LastCheckedUTC = DateTime.UtcNow;

            // Keep the key row in APIKeys table so Scraper deduplication skips it!
            Console.WriteLine($"[dim][DB] Purged repo references for invalid APIKey #{key.Id} (retained for deduplication)[/]");
        }
        catch (Exception ex)
        {
            // Fail silently — reference cleanup is an optimization, not critical
            logger?.LogWarning(ex, "Failed to purge key references for {KeyId}", key.Id);
        }
    }

    /// <summary>
    /// Gets the providers that may own this key: the assigned provider first,
    /// then every other provider whose pattern captures the whole key string.
    /// Partial/fragment matches are ignored — they are the source of the
    /// "git SHA stored as ElevenLabs key" noise and can never be proven valid.
    /// </summary>
    private List<IApiKeyProvider> GetProvidersToTry(APIKey key)
    {
        var result = new List<IApiKeyProvider>();
        var added = new HashSet<ApiTypeEnum>();

        // First, add the assigned provider (if it exists)
        var assignedProvider = _providers.FirstOrDefault(p => p.ApiType == key.ApiType);
        if (assignedProvider != null)
        {
            result.Add(assignedProvider);
            added.Add(assignedProvider.ApiType);
        }

        // Then add other providers that claim the complete key. A 401 from the
        // assigned provider is not final when a specific prefix (sk-, gsk_, etc.)
        // or a catalog env-var pattern proves the same string belongs elsewhere.
        foreach (var provider in _providers)
        {
            if (added.Contains(provider.ApiType))
                continue;

            // Note: intentionally not filtered by _selectedApiTypes. The
            // selection decides WHICH keys run, not which provider may own one.
            if (!KeyCandidateGuards.ClaimsWholeKey(provider.RegexPatterns, key.ApiKey))
                continue;

            result.Add(provider);
            added.Add(provider.ApiType);

            // Safety bound: whole-key matches should be 1-4 providers.
            if (result.Count >= 10)
                break;
        }

        return result;
    }
}
