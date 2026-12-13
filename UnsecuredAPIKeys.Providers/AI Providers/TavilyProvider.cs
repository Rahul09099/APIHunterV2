using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Microsoft.Extensions.Logging;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Base;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Providers.AI_Providers
{
    /// <summary>
    /// Provider implementation for validating Tavily AI Search API keys via Tavily's official usage endpoint:
    /// GET https://api.tavily.com/usage
    /// Headers: Authorization: Bearer <token>
    /// Extracts exact account plan and key usage metrics:
    /// - account.current_plan (e.g. Researcher, Bootstrap, Startup, Growth, Pay-as-you-go, Enterprise)
    /// - account.plan_usage / account.plan_limit
    /// - key.usage / key.limit
    /// - Detailed usage breakdowns (search, extract, crawl, map, research, paygo)
    /// </summary>
    [ApiProvider]
    public class TavilyProvider : BaseApiKeyProvider
    {
        private const string USAGE_ENDPOINT = "https://api.tavily.com/usage";

        public override string ProviderName => "Tavily";
        public override ApiTypeEnum ApiType => ApiTypeEnum.Tavily;

        public override IEnumerable<string> RegexPatterns =>
        [
            @"\btvly-[a-zA-Z0-9_-]{25,60}\b",
            @"TAVILY[_-]?KEY",
            @"TAVILY[_-]?API[_-]?KEY"
        ];

        public TavilyProvider() : base() { }
        public TavilyProvider(ILogger<TavilyProvider>? logger) : base(logger) { }

        protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(string apiKey, HttpClient httpClient)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, USAGE_ENDPOINT);
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);

                var response = await httpClient.SendAsync(request);
                var content = await response.Content.ReadAsStringAsync();

                _logger?.LogDebug("Tavily usage response: Status={StatusCode}, Body={Body}",
                    response.StatusCode, TruncateResponse(content));

                // 200 OK: Valid Tavily key with full account usage object
                if (response.IsSuccessStatusCode)
                {
                    string currentPlan = "Researcher";
                    long planUsage = 0, planLimit = 0, paygoUsage = 0, paygoLimit = 0;
                    long keyUsage = 0, keyLimit = 0;
                    long searchUsage = 0, extractUsage = 0, crawlUsage = 0, mapUsage = 0, researchUsage = 0;

                    try
                    {
                        using var doc = JsonDocument.Parse(content);
                        var root = doc.RootElement;

                        if (root.TryGetProperty("account", out var accountObj))
                        {
                            if (accountObj.TryGetProperty("current_plan", out var planProp))
                            {
                                currentPlan = planProp.GetString() ?? "Researcher";
                            }
                            if (accountObj.TryGetProperty("plan_usage", out var puProp)) planUsage = puProp.GetInt64();
                            if (accountObj.TryGetProperty("plan_limit", out var plProp)) planLimit = plProp.GetInt64();
                            if (accountObj.TryGetProperty("paygo_usage", out var pguProp)) paygoUsage = pguProp.GetInt64();
                            if (accountObj.TryGetProperty("paygo_limit", out var pglProp)) paygoLimit = pglProp.GetInt64();
                        }

                        if (root.TryGetProperty("key", out var keyObj))
                        {
                            if (keyObj.TryGetProperty("usage", out var kuProp)) keyUsage = kuProp.GetInt64();
                            if (keyObj.TryGetProperty("limit", out var klProp)) keyLimit = klProp.GetInt64();
                            if (keyObj.TryGetProperty("search_usage", out var suProp)) searchUsage = suProp.GetInt64();
                            if (keyObj.TryGetProperty("extract_usage", out var euProp)) extractUsage = euProp.GetInt64();
                            if (keyObj.TryGetProperty("crawl_usage", out var cuProp)) crawlUsage = cuProp.GetInt64();
                            if (keyObj.TryGetProperty("map_usage", out var muProp)) mapUsage = muProp.GetInt64();
                            if (keyObj.TryGetProperty("research_usage", out var ruProp)) researchUsage = ruProp.GetInt64();
                        }
                    }
                    catch (JsonException)
                    {
                        // Fallback if parsing encounters unexpected JSON schema
                    }

                    bool quotaExceeded = planLimit > 0 && planUsage >= planLimit;

                    var metadata = new Dictionary<string, object>
                    {
                        ["CurrentPlan"] = currentPlan,
                        ["PlanUsage"] = planUsage,
                        ["PlanLimit"] = planLimit,
                        ["PaygoUsage"] = paygoUsage,
                        ["PaygoLimit"] = paygoLimit,
                        ["KeyUsage"] = keyUsage,
                        ["KeyLimit"] = keyLimit,
                        ["SearchUsage"] = searchUsage,
                        ["ExtractUsage"] = extractUsage,
                        ["CrawlUsage"] = crawlUsage,
                        ["MapUsage"] = mapUsage,
                        ["ResearchUsage"] = researchUsage
                    };

                    if (quotaExceeded)
                    {
                        // Usage metadata alone is not proof; still require a live search.
                        var quotaSearch = await TrySearchAsync(apiKey, httpClient, currentPlan, metadata);
                        if (quotaSearch.IsQuotaExceeded)
                        {
                            quotaSearch.Detail = $"Valid Tavily key ({currentPlan} Plan) but monthly limit reached ({planUsage}/{planLimit})";
                        }
                        quotaSearch.RawResponse ??= content;
                        return quotaSearch;
                    }

                    var searchResult = await TrySearchAsync(apiKey, httpClient, currentPlan, metadata);
                    searchResult.RawResponse ??= content;
                    return searchResult;
                }

                var contentLower = content.ToLowerInvariant();

                // 401 Unauthorized / Invalid key errors first: a 401 body may contain
                // words like "limit", so it must not be mistaken for a quota failure.
                if (response.StatusCode == HttpStatusCode.Unauthorized ||
                    contentLower.Contains("invalid") ||
                    contentLower.Contains("unauthorized"))
                {
                    return ValidationResult.IsUnauthorized(response.StatusCode, "Invalid Tavily API key.");
                }

                // Explicit payment/quota failure means authentication succeeded but the
                // key cannot search right now.
                if (response.StatusCode == HttpStatusCode.PaymentRequired ||
                    contentLower.Contains("quota"))
                {
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.Valid,
                        HttpStatusCode = response.StatusCode,
                        IsQuotaExceeded = true,
                        Detail = $"Valid key but quota exhausted: {TruncateResponse(content)}"
                    };
                }

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Tavily usage endpoint rate limited (429) — validation unavailable");
                }

                if (response.StatusCode == HttpStatusCode.Forbidden)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Tavily returned 403 Forbidden — permission restriction, key validity could not be determined");
                }

                if ((int)response.StatusCode >= 500)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        $"Tavily service error ({(int)response.StatusCode}) — validation unavailable");
                }

                return ValidationResult.HasHttpError(response.StatusCode, $"API Error: {TruncateResponse(content)}");
            }
            catch (Exception ex)
            {
                return ValidationResult.HasNetworkError(ex.Message);
            }
        }

        private async Task<ValidationResult> TrySearchAsync(
            string apiKey, HttpClient httpClient, string plan, Dictionary<string, object> metadata)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.tavily.com/search");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
                request.Content = new StringContent(
                    JsonSerializer.Serialize(new { query = "test", max_results = 1 }),
                    System.Text.Encoding.UTF8,
                    "application/json");

                using var response = await httpClient.SendAsync(request);
                var body = await response.Content.ReadAsStringAsync();
                var bodyLower = body.ToLowerInvariant();

                _logger?.LogDebug("Tavily search response: Status={Status}, Body={Body}",
                    response.StatusCode, TruncateResponse(body));

                if (IsSuccessStatusCode(response.StatusCode))
                {
                    metadata["search_proven"] = true;
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.Valid,
                        HttpStatusCode = response.StatusCode,
                        AccountTier = plan,
                        Detail = $"Valid Tavily key ({plan} Plan) — live search succeeded.",
                        Metadata = metadata,
                        RawResponse = body
                    };
                }

                bool quotaExhausted =
                    response.StatusCode == HttpStatusCode.PaymentRequired ||
                    (response.StatusCode == HttpStatusCode.TooManyRequests &&
                     (bodyLower.Contains("quota") || bodyLower.Contains("credit") ||
                      bodyLower.Contains("limit") || bodyLower.Contains("exceeded")));

                if (quotaExhausted)
                {
                    metadata["search_proven"] = true;
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.Valid,
                        HttpStatusCode = response.StatusCode,
                        IsQuotaExceeded = true,
                        AccountTier = plan,
                        Detail = $"Valid Tavily key ({plan} Plan) — quota or credit limit reached.",
                        Metadata = metadata,
                        RawResponse = body
                    };
                }

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Tavily search rate limited (429) — validation unavailable");
                }

                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Tavily usage endpoint authenticated, but search returned 401 — key scope restriction");
                }

                return ValidationResult.ValidationUnavailable(response.StatusCode,
                    $"Tavily usage endpoint authenticated, but the search operation failed with HTTP {(int)response.StatusCode}");
            }
            catch (Exception ex)
            {
                return ValidationResult.ValidationUnavailable(HttpStatusCode.ServiceUnavailable,
                    $"Tavily search could not complete: {ex.Message}");
            }
        }

        protected override bool IsValidKeyFormat(string apiKey)
        {
            if (string.IsNullOrWhiteSpace(apiKey)) return false;
            var cleanKey = CleanApiKey(apiKey);
            return cleanKey.StartsWith("tvly-", StringComparison.OrdinalIgnoreCase) && cleanKey.Length >= 25;
        }
    }
}
