using System.Net;
using Microsoft.Extensions.Logging;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Base;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Providers.AI_Providers
{

    [ApiProvider]
    public class CohereProvider : BaseApiKeyProvider
    {
        public override string ProviderName => "Cohere";
        public override ApiTypeEnum ApiType => ApiTypeEnum.Cohere;

        public override IEnumerable<string> RegexPatterns =>
        [
            // Cohere keys have no distinctive prefix. A bare 40-char
            // alphanumeric pattern matches every git SHA and base64 slice, so
            // ownership requires the env/assignment context.
            @"(?i)\bCOHERE(?:_API)?_KEY\b[^\r\n]{0,20}?[=:][^\r\n]{0,10}?[""']?([A-Za-z0-9]{32,})",
            @"(?i)\bCO_API_KEY\b[^\r\n]{0,20}?[=:][^\r\n]{0,10}?[""']?([A-Za-z0-9]{32,})",
            @"(?i)\bcohere[_-]?[A-Za-z0-9]{32,}\b"
        ];

        public CohereProvider() : base() { }
        public CohereProvider(ILogger<CohereProvider>? logger) : base(logger) { }

        protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(string apiKey, HttpClient httpClient)
        {
            try
            {
                // 1. Get account IDs using v1 check-api-key
                string orgId = null;
                string ownerId = null;
                
                using var checkRequest = new HttpRequestMessage(HttpMethod.Post, "https://api.cohere.com/v1/check-api-key");
                checkRequest.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
                
                var checkResponse = await httpClient.SendAsync(checkRequest);
                if (checkResponse.StatusCode == HttpStatusCode.Unauthorized)
                {
                    return ValidationResult.IsUnauthorized(checkResponse.StatusCode);
                }

                if (checkResponse.StatusCode == HttpStatusCode.Forbidden)
                {
                    return ValidationResult.ValidationUnavailable(checkResponse.StatusCode,
                        "Cohere check-api-key returned 403 Forbidden — permission restriction");
                }

                if ((int)checkResponse.StatusCode == 429)
                {
                    return ValidationResult.ValidationUnavailable(checkResponse.StatusCode,
                        "Cohere check-api-key rate limited (429) — validation unavailable");
                }

                if ((int)checkResponse.StatusCode >= 500)
                {
                    return ValidationResult.ValidationUnavailable(checkResponse.StatusCode,
                        $"Cohere check-api-key service error ({(int)checkResponse.StatusCode})");
                }

                if (IsSuccessStatusCode(checkResponse.StatusCode))
                {
                    var checkBody = await checkResponse.Content.ReadAsStringAsync();
                    using var doc = System.Text.Json.JsonDocument.Parse(checkBody);

                    // Cohere answers HTTP 200 with {"valid": false} for a revoked key.
                    // Treating the 2xx as success would keep every dead Cohere key
                    // marked valid forever.
                    if (doc.RootElement.TryGetProperty("valid", out var validProp) &&
                        validProp.ValueKind == System.Text.Json.JsonValueKind.False)
                    {
                        return ValidationResult.IsUnauthorized(
                            HttpStatusCode.Unauthorized,
                            "Cohere rejected the key (valid=false)");
                    }

                    if (doc.RootElement.TryGetProperty("organization_id", out var orgProp)) orgId = orgProp.GetString();
                    if (doc.RootElement.TryGetProperty("owner_id", out var ownerProp)) ownerId = ownerProp.GetString();
                }

                // 2. Check chat capability and extract limits from headers
                using var request = new HttpRequestMessage(HttpMethod.Post, "https://api.cohere.com/v2/chat");
                request.Headers.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Bearer", apiKey);
                request.Headers.Accept.Add(new System.Net.Http.Headers.MediaTypeWithQualityHeaderValue("application/json"));

                var requestBody = new
                {
                    model = "command-a-03-2025",
                    messages = new[] { new { role = "user", content = "hi" } },
                    max_tokens = 1
                };

                var jsonContent = System.Text.Json.JsonSerializer.Serialize(requestBody);
                request.Content = new StringContent(jsonContent, System.Text.Encoding.UTF8, "application/json");

                var response = await httpClient.SendAsync(request);
                string responseBody = await response.Content.ReadAsStringAsync();

                _logger?.LogDebug("Cohere API response: Status={StatusCode}, Body={Body}",
                    response.StatusCode, TruncateResponse(responseBody));

                // Extract metadata from headers
                string remaining = response.Headers.Contains("x-trial-endpoint-call-remaining") 
                    ? response.Headers.GetValues("x-trial-endpoint-call-remaining").FirstOrDefault() 
                    : null;
                string limit = response.Headers.Contains("x-endpoint-monthly-call-limit") 
                    ? response.Headers.GetValues("x-endpoint-monthly-call-limit").FirstOrDefault() 
                    : null;
                bool isTrial = response.Headers.Contains("x-trial-endpoint-call-limit") || responseBody.Contains("Trial key");

                var detailStr = $"Org: {orgId}, Owner: {ownerId}";
                var tierStr = isTrial ? $"Trial (Limit: {limit})" : $"Paid (Limit: {limit})";

                if (IsSuccessStatusCode(response.StatusCode))
                {
                    var result = ValidationResult.Success(response.StatusCode, "Key is valid.");
                    result.AccountTier = tierStr;
                    result.Detail = string.IsNullOrEmpty(remaining) ? detailStr : $"{remaining} calls remaining. {detailStr}";
                    return result;
                }
                else
                {
                    var lowerBody = responseBody.ToLowerInvariant();
                    bool isQuotaExhausted =
                        response.StatusCode == (HttpStatusCode)429 &&
                        (lowerBody.Contains("quota") ||
                         lowerBody.Contains("billing") ||
                         lowerBody.Contains("credit") ||
                         lowerBody.Contains("insufficient") ||
                         lowerBody.Contains("trial"));

                    if (isQuotaExhausted)
                    {
                        var result = ValidationResult.Success(response.StatusCode, "Valid Cohere key — quota or trial limit exhausted");
                        result.AccountTier = tierStr;
                        result.IsQuotaExceeded = true;
                        result.Detail = $"Quota reached. {detailStr}";
                        return result;
                    }

                    if (response.StatusCode == HttpStatusCode.Forbidden)
                    {
                        return ValidationResult.ValidationUnavailable(response.StatusCode,
                            $"Cohere key authenticated, but chat inference was forbidden (403). {detailStr}");
                    }

                    if ((int)response.StatusCode == 429)
                    {
                        return ValidationResult.ValidationUnavailable(response.StatusCode,
                            $"Cohere inference rate limited (429) — validation unavailable. {detailStr}");
                    }

                    if ((int)response.StatusCode >= 500)
                    {
                        return ValidationResult.ValidationUnavailable(response.StatusCode,
                            $"Cohere chat service error ({(int)response.StatusCode}) — validation unavailable. {detailStr}");
                    }

                    return ValidationResult.HasHttpError(response.StatusCode,
                        $"Cohere chat request failed with status {response.StatusCode}. {detailStr}");
                }
            }
            catch (Exception ex)
            {
                return ValidationResult.HasNetworkError(ex.Message);
            }
        }

        protected override bool IsValidKeyFormat(string apiKey)
        {
            return !string.IsNullOrWhiteSpace(apiKey) && apiKey.Length >= 32;
        }
    }
}
