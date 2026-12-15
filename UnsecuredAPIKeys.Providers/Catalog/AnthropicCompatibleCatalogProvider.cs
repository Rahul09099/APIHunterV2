using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Base;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Providers.Catalog;

/// <summary>
/// Generic verifier for Anthropic-compatible catalog providers (MiniMax, Tinker,
/// Subconscious, Rayline, FreeModel and similar).
///
/// Proof-of-work contract: a 2xx <c>/messages</c> response with <c>max_tokens: 1</c>.
/// Authentication-only outcomes are never reported as Valid.
/// </summary>
public sealed class AnthropicCompatibleCatalogProvider : BaseApiKeyProvider
{
    private const string AnthropicVersion = "2023-06-01";

    private readonly CatalogProviderSpec _spec;
    private readonly IReadOnlyList<string> _patterns;

    public AnthropicCompatibleCatalogProvider(CatalogProviderSpec spec, ILogger? logger = null) : base(logger)
    {
        _spec = spec ?? throw new ArgumentNullException(nameof(spec));
        _patterns = CatalogKeyPatterns.Build(spec);
    }

    public override string ProviderName => _spec.ProviderName;

    public override ApiTypeEnum ApiType => _spec.ApiType;

    public override IEnumerable<string> RegexPatterns => _patterns;

    protected override int GetMaxRetries() => 2;

    protected override int GetTimeoutSeconds() => 20;

    protected override bool IsValidKeyFormat(string apiKey) =>
        !string.IsNullOrWhiteSpace(apiKey) && apiKey.Length >= 12;

    protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(string apiKey, HttpClient httpClient)
    {
        var unauthorizedCount = 0;
        var networkCount = 0;
        ValidationResult? lastUnavailable = null;

        foreach (var baseUrl in _spec.BaseUrls)
        {
            var result = await TryEndpointAsync(apiKey, baseUrl, httpClient);

            switch (result.Status)
            {
                case ValidationAttemptStatus.Valid:
                    return result;
                case ValidationAttemptStatus.Unauthorized:
                    unauthorizedCount++;
                    break;
                case ValidationAttemptStatus.NetworkError:
                    networkCount++;
                    break;
                default:
                    lastUnavailable = result;
                    break;
            }
        }

        if (lastUnavailable is not null) return lastUnavailable;

        if (unauthorizedCount > 0 && unauthorizedCount == _spec.BaseUrls.Count)
        {
            return ValidationResult.IsUnauthorized(
                HttpStatusCode.Unauthorized,
                $"{ProviderName}: every endpoint rejected the credential.");
        }

        if (networkCount > 0)
        {
            return ValidationResult.HasNetworkError(
                $"{ProviderName}: could not reach any verification endpoint.");
        }

        return ValidationResult.HasProviderSpecificError(
            $"{ProviderName}: no verification endpoint produced a usable response.");
    }

    private async Task<ValidationResult> TryEndpointAsync(string apiKey, string baseUrl, HttpClient httpClient)
    {
        var root = baseUrl.TrimEnd('/');
        var authenticated = false;
        List<string>? liveModelIds = null;
        List<ModelInfo>? availableModels = null;

        using (var modelsRequest = new HttpRequestMessage(HttpMethod.Get, root + "/models"))
        {
            AddAuthHeaders(modelsRequest, apiKey);

            HttpResponseMessage modelsResponse;
            string modelsBody;
            try
            {
                modelsResponse = await httpClient.SendAsync(modelsRequest);
                modelsBody = await modelsResponse.Content.ReadAsStringAsync();
            }
            catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
            {
                return ValidationResult.HasNetworkError($"{ProviderName}: {ex.Message}");
            }

            using (modelsResponse)
            {
                var code = (int)modelsResponse.StatusCode;

                if (modelsResponse.IsSuccessStatusCode)
                {
                    authenticated = true;
                    liveModelIds = CatalogVerificationSupport.ParseModelIds(modelsBody);
                    availableModels = liveModelIds?
                        .Take(50)
                        .Select(id => new ModelInfo { ModelId = id, DisplayName = id })
                        .ToList();
                }
                // Any other models-listing outcome only affects model discovery.
                // Anthropic-compatible gateways frequently omit /models entirely, and
                // a scoped key may be denied listing while inference still works.
                // The 1-token /messages call below is the authoritative proof.
            }
        }

        var candidates = BuildModelCandidates(liveModelIds);
        if (candidates.Count == 0)
        {
            return ValidationResult.ValidationUnavailable(
                HttpStatusCode.OK,
                $"{ProviderName}: the key authenticated, but no chat-capable model is available for an inference proof.");
        }

        ValidationResult? lastFailure = null;
        foreach (var model in candidates)
        {
            var outcome = await TryMessagesAsync(apiKey, root, model, authenticated, availableModels, httpClient);

            if (outcome.Status is ValidationAttemptStatus.Valid or ValidationAttemptStatus.Unauthorized)
            {
                return outcome;
            }

            lastFailure = outcome;
        }

        return lastFailure ?? ValidationResult.ValidationUnavailable(
            HttpStatusCode.OK,
            $"{ProviderName}: no chat-capable model completed an inference proof.");
    }

    private List<string> BuildModelCandidates(List<string>? liveModelIds)
    {
        var candidates = new List<string>();

        if (liveModelIds is { Count: > 0 })
        {
            foreach (var preferred in _spec.VerificationModels)
            {
                if (liveModelIds.Contains(preferred, StringComparer.OrdinalIgnoreCase))
                {
                    candidates.Add(preferred);
                }
            }

            if (candidates.Count == 0)
            {
                candidates.AddRange(liveModelIds.Where(CatalogVerificationSupport.LooksChatCapable).Take(3));
            }
        }

        if (candidates.Count == 0)
        {
            candidates.AddRange(_spec.VerificationModels);
        }

        if (candidates.Count == 0 && liveModelIds is { Count: > 0 })
        {
            candidates.AddRange(liveModelIds.Take(2));
        }

        return candidates
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(4)
            .ToList();
    }

    private async Task<ValidationResult> TryMessagesAsync(
        string apiKey,
        string root,
        string model,
        bool authenticated,
        List<ModelInfo>? availableModels,
        HttpClient httpClient)
    {
        var (response, body) = await SendMessagesAsync(apiKey, root, model, useBearer: false, httpClient);
        if (response is null)
        {
            return ValidationResult.HasNetworkError($"{ProviderName}: chat request failed for model {model}.");
        }

        // Some Anthropic-compatible gateways accept only Bearer auth. Try the
        // alternate style before treating a 401/403 as a revoked credential.
        if ((int)response.StatusCode is 401 or 403)
        {
            response.Dispose();
            (response, body) = await SendMessagesAsync(apiKey, root, model, useBearer: true, httpClient);
            if (response is null)
            {
                return ValidationResult.HasNetworkError($"{ProviderName}: chat retry failed for model {model}.");
            }
        }

        using (response)
        {
            var code = (int)response.StatusCode;

            if (response.IsSuccessStatusCode)
            {
                // Some gateways answer 200 with a JSON error object. That is not
                // an inference proof and must never be reported as Valid.
                if (CatalogVerificationSupport.LooksLikeErrorBody(body))
                {
                    var errorPayload = ValidationResult.ValidationUnavailable(
                        response.StatusCode,
                        $"{ProviderName}: inference returned HTTP 200 with an error payload: {CatalogVerificationSupport.Truncate(body)}");
                    errorPayload.AvailableModels = availableModels;
                    errorPayload.RawResponse = body;
                    return errorPayload;
                }

                var valid = ValidationResult.Success(response.StatusCode, availableModels);
                valid.AvailableModels = availableModels;
                valid.Detail = $"Valid {ProviderName} key — live inference succeeded on {model}.";
                valid.Metadata = new Dictionary<string, object>
                {
                    ["authentication_valid"] = true,
                    ["inference_tested"] = true,
                    ["inference_working"] = true,
                    ["tested_model"] = model,
                    ["base_url"] = root,
                    ["protocol"] = "anthropic"
                };
                CatalogVerificationSupport.AddRateLimitMetadata(response, valid.Metadata);
                valid.RawResponse = body;
                return valid;
            }

            if (code == 401)
            {
                return authenticated
                    ? ValidationResult.ValidationUnavailable(
                        response.StatusCode,
                        $"{ProviderName}: the key authenticated against /models, but /messages returned 401 for {model}.")
                    : ValidationResult.IsUnauthorized(
                        response.StatusCode,
                        $"{ProviderName}: chat inference rejected the credential (HTTP 401).");
            }

            if (code == 403)
            {
                return authenticated
                    ? ValidationResult.ValidationUnavailable(
                        response.StatusCode,
                        $"{ProviderName}: the key authenticated, but chat inference was forbidden for {model} (HTTP 403).")
                    : ValidationResult.IsUnauthorized(
                        response.StatusCode,
                        $"{ProviderName}: chat inference rejected the credential (HTTP 403).");
            }

            if (code == 402)
            {
                return QuotaResult(response.StatusCode, body, availableModels, model, root);
            }

            if (code == 429)
            {
                if (CatalogVerificationSupport.LooksLikeQuota(body))
                {
                    return QuotaResult(response.StatusCode, body, availableModels, model, root);
                }

                var limited = ValidationResult.ValidationUnavailable(
                    response.StatusCode,
                    $"{ProviderName}: inference was rate limited for {model}; validation is unavailable right now.");
                limited.AvailableModels = availableModels;
                limited.RawResponse = body;
                return limited;
            }

            if (code >= 500)
            {
                var unavailable = ValidationResult.ValidationUnavailable(
                    response.StatusCode,
                    $"{ProviderName}: inference returned HTTP {code} for {model}.");
                unavailable.AvailableModels = availableModels;
                unavailable.RawResponse = body;
                return unavailable;
            }

            if (code is 400 or 404 or 422)
            {
                var modelFailure = ValidationResult.ValidationUnavailable(
                    response.StatusCode,
                    $"{ProviderName}: model {model} could not run an inference proof (HTTP {code}): {CatalogVerificationSupport.Truncate(body)}");
                modelFailure.AvailableModels = availableModels;
                modelFailure.RawResponse = body;
                return modelFailure;
            }

            var httpError = ValidationResult.HasHttpError(
                response.StatusCode,
                $"{ProviderName}: inference failed with HTTP {code} for {model}: {CatalogVerificationSupport.Truncate(body)}");
            httpError.AvailableModels = availableModels;
            httpError.RawResponse = body;
            return httpError;
        }
    }

    private ValidationResult QuotaResult(
        HttpStatusCode statusCode,
        string body,
        List<ModelInfo>? availableModels,
        string model,
        string root)
    {
        var quota = ValidationResult.Success(statusCode, availableModels);
        quota.IsQuotaExceeded = true;
        quota.Detail = $"{ProviderName}: the key authenticated, but the account has no remaining credits/quota.";
        quota.AvailableModels = availableModels;
        quota.Metadata = new Dictionary<string, object>
        {
            ["authentication_valid"] = true,
            ["inference_tested"] = true,
            ["inference_working"] = false,
            ["quota_exhausted"] = true,
            ["tested_model"] = model,
            ["base_url"] = root,
            ["protocol"] = "anthropic"
        };
        quota.RawResponse = body;
        return quota;
    }

    private async Task<(HttpResponseMessage? Response, string Body)> SendMessagesAsync(
        string apiKey,
        string root,
        string model,
        bool useBearer,
        HttpClient httpClient)
    {
        using var request = new HttpRequestMessage(HttpMethod.Post, root + "/messages");
        if (useBearer)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
            request.Headers.TryAddWithoutValidation("anthropic-version", AnthropicVersion);
        }
        else
        {
            AddAuthHeaders(request, apiKey);
        }

        request.Content = new StringContent(
            JsonSerializer.Serialize(new
            {
                model,
                max_tokens = 1,
                messages = new[] { new { role = "user", content = "Hi" } }
            }),
            Encoding.UTF8,
            "application/json");

        try
        {
            var response = await httpClient.SendAsync(request);
            var body = await response.Content.ReadAsStringAsync();
            return (response, body);
        }
        catch (Exception ex) when (ex is HttpRequestException or TaskCanceledException)
        {
            _logger?.LogDebug(ex, "{Provider} messages request failed for {Model}", ProviderName, model);
            return (null, string.Empty);
        }
    }

    private static void AddAuthHeaders(HttpRequestMessage request, string apiKey)
    {
        request.Headers.TryAddWithoutValidation("x-api-key", apiKey);
        request.Headers.TryAddWithoutValidation("anthropic-version", AnthropicVersion);
    }
}
