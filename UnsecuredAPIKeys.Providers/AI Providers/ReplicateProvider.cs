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
    /// Provider for Replicate API tokens.
    /// Replicate API tokens always start with "r8_".
    /// Verification: GET https://api.replicate.com/v1/account — returns user/organization account details.
    /// Official docs: https://replicate.com/docs/reference/http#account.get
    /// </summary>
    [ApiProvider]
    public class ReplicateProvider : BaseApiKeyProvider
    {
        public override string ProviderName => "Replicate";
        public override ApiTypeEnum ApiType => ApiTypeEnum.Replicate;

        public override IEnumerable<string> RegexPatterns =>
        [
            @"\br8_[A-Za-z0-9]{32,}\b",
            @"REPLICATE_API_TOKEN",
            @"REPLICATE_API_KEY",
            @"replicate[_-]?token"
        ];

        public ReplicateProvider() : base() { }
        public ReplicateProvider(ILogger<ReplicateProvider>? logger) : base(logger) { }

        protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(string apiKey, HttpClient httpClient)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get, "https://api.replicate.com/v1/account");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
                request.Headers.UserAgent.ParseAdd("UnsecuredAPIKeys-Lite/1.0");

                var response = await httpClient.SendAsync(request);
                string responseBody = await response.Content.ReadAsStringAsync();

                _logger?.LogDebug("Replicate account response: Status={Status}, Body={Body}",
                    response.StatusCode, TruncateResponse(responseBody));

                if (IsSuccessStatusCode(response.StatusCode))
                {
                    var result = ValidationResult.Success(response.StatusCode, "Valid Replicate token");
                    result.RawResponse = responseBody;
                    result.Metadata = new Dictionary<string, object>
                    {
                        ["authentication_valid"] = true
                    };

                    try
                    {
                        using var doc = JsonDocument.Parse(responseBody);
                        var root = doc.RootElement;

                        if (root.TryGetProperty("type", out var tProp) && tProp.ValueKind == JsonValueKind.String)
                        {
                            string type = tProp.GetString() ?? "";
                            result.Metadata["account_type"] = type;
                            if (!string.IsNullOrEmpty(type))
                                result.Detail = $"Valid Replicate token ({type} account)";
                        }

                        if (root.TryGetProperty("username", out var uProp) && uProp.ValueKind == JsonValueKind.String)
                        {
                            string username = uProp.GetString() ?? "";
                            result.Metadata["username"] = username;
                            if (!string.IsNullOrEmpty(username))
                                result.AccountTier = username;
                        }

                        if (root.TryGetProperty("name", out var nProp) && nProp.ValueKind == JsonValueKind.String)
                        {
                            result.Metadata["name"] = nProp.GetString() ?? "";
                        }

                        if (root.TryGetProperty("github_url", out var ghProp) && ghProp.ValueKind == JsonValueKind.String)
                        {
                            result.Metadata["github_url"] = ghProp.GetString() ?? "";
                        }
                    }
                    catch
                    {
                        // Best-effort account metadata extraction
                    }

                    // /v1/account only proves identity. Prove an account-scoped
                    // operation (reading the token owner's predictions) instead.
                    return await TryListPredictionsAsync(apiKey, httpClient, result);
                }

                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    return ValidationResult.IsUnauthorized(response.StatusCode,
                        "Invalid or expired Replicate API token");
                }

                if (response.StatusCode == HttpStatusCode.Forbidden)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Replicate API token forbidden (403) — permission restriction");
                }

                if (response.StatusCode == HttpStatusCode.PaymentRequired)
                {
                    var result = ValidationResult.Success(response.StatusCode,
                        "Valid Replicate token — 402 Payment Required (no active payment method or balance)");
                    result.IsQuotaExceeded = true;
                    result.RawResponse = responseBody;
                    result.Metadata = new Dictionary<string, object>
                    {
                        ["authentication_valid"] = true,
                        ["quota_exceeded"] = true
                    };
                    return result;
                }

                if (response.StatusCode == HttpStatusCode.TooManyRequests)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Replicate API rate limited (429)");
                }

                if ((int)response.StatusCode >= 500)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        $"Replicate service error ({response.StatusCode}) — validation unavailable");
                }

                return ValidationResult.HasHttpError(response.StatusCode,
                    $"Unexpected status {response.StatusCode}. Body: {TruncateResponse(responseBody)}");
            }
            catch (Exception ex)
            {
                return ValidationResult.HasNetworkError(ex.Message);
            }
        }

        private async Task<ValidationResult> TryListPredictionsAsync(
            string apiKey, HttpClient httpClient, ValidationResult identityResult)
        {
            try
            {
                using var request = new HttpRequestMessage(HttpMethod.Get,
                    "https://api.replicate.com/v1/predictions?limit=1");
                request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", apiKey);
                request.Headers.UserAgent.ParseAdd("UnsecuredAPIKeys-Lite/1.0");

                using var response = await httpClient.SendAsync(request);
                var body = await response.Content.ReadAsStringAsync();
                var bodyLower = body.ToLowerInvariant();

                _logger?.LogDebug("Replicate predictions response: Status={Status}, Body={Body}",
                    response.StatusCode, TruncateResponse(body));

                if (IsSuccessStatusCode(response.StatusCode))
                {
                    identityResult.Detail = "Valid Replicate token — account predictions are readable.";
                    identityResult.Metadata["operation_tested"] = "GET /v1/predictions";
                    identityResult.Metadata["operation_working"] = true;
                    identityResult.RawResponse = body;
                    return identityResult;
                }

                bool quotaExhausted =
                    response.StatusCode == HttpStatusCode.PaymentRequired ||
                    (response.StatusCode == HttpStatusCode.TooManyRequests &&
                     (bodyLower.Contains("quota") || bodyLower.Contains("credit") ||
                      bodyLower.Contains("billing") || bodyLower.Contains("insufficient")));

                if (quotaExhausted)
                {
                    var quota = ValidationResult.Success(response.StatusCode,
                        "Valid Replicate token — billing or quota limit blocks predictions");
                    quota.IsQuotaExceeded = true;
                    quota.AccountTier = identityResult.AccountTier;
                    quota.Metadata = identityResult.Metadata;
                    quota.Metadata["operation_tested"] = "GET /v1/predictions";
                    quota.Metadata["operation_working"] = false;
                    quota.RawResponse = body;
                    return quota;
                }

                if (response.StatusCode == HttpStatusCode.Unauthorized)
                {
                    return ValidationResult.ValidationUnavailable(response.StatusCode,
                        "Replicate token authenticated via /v1/account, but /v1/predictions returned 401 — token scope restriction");
                }

                return ValidationResult.ValidationUnavailable(response.StatusCode,
                    $"Replicate token authenticated via /v1/account, but the predictions operation failed with HTTP {(int)response.StatusCode}");
            }
            catch (Exception ex)
            {
                return ValidationResult.ValidationUnavailable(HttpStatusCode.ServiceUnavailable,
                    $"Replicate predictions probe could not complete: {ex.Message}");
            }
        }

        protected override bool IsValidKeyFormat(string apiKey)
        {
            return !string.IsNullOrWhiteSpace(apiKey) &&
                   apiKey.StartsWith("r8_", StringComparison.Ordinal) &&
                   apiKey.Length >= 35;
        }
    }
}
