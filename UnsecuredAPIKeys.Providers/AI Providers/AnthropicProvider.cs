using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Base;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Providers.AI_Providers
{
    /// <summary>
    /// Provider implementation for handling Anthropic (Claude) API keys with enhanced validation.
    /// </summary>
    [ApiProvider]
    public class AnthropicProvider : BaseApiKeyProvider
    {
        private const string API_ENDPOINT = "https://api.anthropic.com/v1/messages";
        private const string ANTHROPIC_VERSION = "2023-06-01";
        private const string DEFAULT_MODEL = "claude-haiku-5-5";

        public override string ProviderName => "Anthropic";
        public override ApiTypeEnum ApiType => ApiTypeEnum.AnthropicClaude;

        public override IEnumerable<string> RegexPatterns =>
        [
            @"\bsk-ant-api\d{2}-[a-zA-Z0-9\-_]{40,120}\b",
            @"\bsk-ant-[a-zA-Z0-9\-_]{20,120}\b"
        ];

        public AnthropicProvider() : base() { }
        public AnthropicProvider(ILogger<AnthropicProvider>? logger) : base(logger) { }

        protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(string apiKey, HttpClient httpClient)
        {
            try
            {
                // Step 1: official model listing endpoint authenticates the key and
                // discovers a model this account can actually call.
                using var modelsRequest = new HttpRequestMessage(HttpMethod.Get,
                    "https://api.anthropic.com/v1/models?limit=20");
                modelsRequest.Headers.Add("x-api-key", apiKey);
                modelsRequest.Headers.Add("anthropic-version", ANTHROPIC_VERSION);
                modelsRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

                var modelsResponse = await httpClient.SendAsync(modelsRequest);
                var modelsBody = await modelsResponse.Content.ReadAsStringAsync();

                _logger?.LogDebug("Anthropic models response: Status={StatusCode}, Body={Body}",
                    modelsResponse.StatusCode, TruncateResponse(modelsBody));

                if (modelsResponse.StatusCode == HttpStatusCode.Unauthorized)
                {
                    return ValidationResult.IsUnauthorized(modelsResponse.StatusCode,
                        "Invalid or expired Anthropic API key");
                }

                if (modelsResponse.StatusCode == HttpStatusCode.Forbidden)
                {
                    return ValidationResult.ValidationUnavailable(modelsResponse.StatusCode,
                        "Anthropic API key forbidden (403) — permission or organization restriction");
                }

                if ((int)modelsResponse.StatusCode == 429)
                {
                    return ValidationResult.ValidationUnavailable(modelsResponse.StatusCode,
                        "Anthropic models endpoint rate limited (429) — validation unavailable");
                }

                if ((int)modelsResponse.StatusCode >= 500)
                {
                    return ValidationResult.ValidationUnavailable(modelsResponse.StatusCode,
                        $"Anthropic service error ({(int)modelsResponse.StatusCode}) — validation unavailable");
                }

                if (!IsSuccessStatusCode(modelsResponse.StatusCode))
                {
                    return ValidationResult.HasHttpError(modelsResponse.StatusCode,
                        $"Anthropic model listing failed: {TruncateResponse(modelsBody)}");
                }

                var candidateModels = ParseAnthropicModelIds(modelsBody);
                if (candidateModels.Count == 0)
                {
                    candidateModels.Add(DEFAULT_MODEL);
                }

                // Step 2: real 1-token inference. Try a few discovered models so a
                // retired model does not make a working key look unproven.
                ValidationResult? lastFailure = null;
                foreach (var model in candidateModels.Take(3))
                {
                    using var chatRequest = new HttpRequestMessage(HttpMethod.Post, API_ENDPOINT);
                    chatRequest.Headers.Add("x-api-key", apiKey);
                    chatRequest.Headers.Add("anthropic-version", ANTHROPIC_VERSION);
                    chatRequest.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
                    chatRequest.Content = new StringContent(JsonSerializer.Serialize(new
                    {
                        model,
                        max_tokens = 1,
                        messages = new[] { new { role = "user", content = "Hi" } }
                    }), Encoding.UTF8, "application/json");

                    var chatResponse = await httpClient.SendAsync(chatRequest);
                    var chatBody = await chatResponse.Content.ReadAsStringAsync();
                    var bodyLower = chatBody.ToLowerInvariant();

                    if (IsSuccessStatusCode(chatResponse.StatusCode))
                    {
                        var ok = ValidationResult.Success(chatResponse.StatusCode,
                            $"Valid Anthropic key — live inference successful with model '{model}'.");
                        ok.Metadata = new Dictionary<string, object>
                        {
                            ["authentication_valid"] = true,
                            ["inference_tested"] = true,
                            ["inference_working"] = true,
                            ["tested_model"] = model
                        };
                        ok.RawResponse = chatBody;
                        return ok;
                    }

                    if (chatResponse.StatusCode == HttpStatusCode.Unauthorized)
                    {
                        // /models already returned 200; a 401 here is a scoped-key
                        // anomaly, not proof of an invalid key.
                        return ValidationResult.ValidationUnavailable(chatResponse.StatusCode,
                            "Anthropic key authenticated via /v1/models, but inference returned 401 — possible scoped-key restriction");
                    }

                    if (chatResponse.StatusCode == HttpStatusCode.Forbidden)
                    {
                        return ValidationResult.ValidationUnavailable(chatResponse.StatusCode,
                            "Anthropic key authenticated via /v1/models, but inference was forbidden (403)");
                    }

                    if ((int)chatResponse.StatusCode == 429)
                    {
                        return ValidationResult.ValidationUnavailable(chatResponse.StatusCode,
                            "Anthropic inference rate limited (429) — validation unavailable");
                    }

                    if ((int)chatResponse.StatusCode >= 500)
                    {
                        return ValidationResult.ValidationUnavailable(chatResponse.StatusCode,
                            $"Anthropic inference service error ({(int)chatResponse.StatusCode})");
                    }

                    if (chatResponse.StatusCode == HttpStatusCode.PaymentRequired ||
                        bodyLower.Contains("credit balance") ||
                        bodyLower.Contains("credit_balance") ||
                        ContainsAny(bodyLower, QuotaIndicators))
                    {
                        var quota = ValidationResult.Success(chatResponse.StatusCode,
                            "Valid Anthropic key — credit balance or quota exhausted");
                        quota.IsQuotaExceeded = true;
                        quota.Metadata = new Dictionary<string, object>
                        {
                            ["authentication_valid"] = true,
                            ["inference_tested"] = true,
                            ["inference_working"] = false,
                            ["tested_model"] = model
                        };
                        quota.RawResponse = chatBody;
                        return quota;
                    }

                    if (chatResponse.StatusCode == HttpStatusCode.BadRequest ||
                        chatResponse.StatusCode == HttpStatusCode.NotFound)
                    {
                        // Model-specific failure (retired/unknown model). Keep the
                        // recorded failure and try the next discovered model.
                        lastFailure = ValidationResult.HasHttpError(chatResponse.StatusCode,
                            $"Anthropic inference rejected for model '{model}': {TruncateResponse(chatBody)}");
                        lastFailure.RawResponse = chatBody;
                        continue;
                    }

                    lastFailure = ValidationResult.HasHttpError(chatResponse.StatusCode,
                        $"Anthropic inference failed: {TruncateResponse(chatBody)}");
                    lastFailure.RawResponse = chatBody;
                    break;
                }

                return lastFailure ?? ValidationResult.ValidationUnavailable(HttpStatusCode.ServiceUnavailable,
                    "Anthropic key authenticated, but no inference model could be tested");
            }
            catch (Exception ex)
            {
                return ValidationResult.HasNetworkError(ex.Message);
            }
        }

        private static List<string> ParseAnthropicModelIds(string json)
        {
            var ids = new List<string>();
            try
            {
                using var doc = JsonDocument.Parse(json);
                if (!doc.RootElement.TryGetProperty("data", out var data) ||
                    data.ValueKind != JsonValueKind.Array)
                {
                    return ids;
                }

                foreach (var item in data.EnumerateArray())
                {
                    if (item.TryGetProperty("id", out var idProp) && idProp.ValueKind == JsonValueKind.String)
                    {
                        var id = idProp.GetString();
                        if (!string.IsNullOrWhiteSpace(id) &&
                            id.StartsWith("claude", StringComparison.OrdinalIgnoreCase))
                        {
                            ids.Add(id);
                        }
                    }
                }
            }
            catch
            {
                // Fall back to DEFAULT_MODEL when the body cannot be parsed.
            }

            return ids;
        }

        private HttpRequestMessage CreateValidationRequest(string apiKey)
        {
            var request = new HttpRequestMessage(HttpMethod.Post, API_ENDPOINT);

            request.Headers.Add("x-api-key", apiKey);
            request.Headers.Add("anthropic-version", ANTHROPIC_VERSION);
            request.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            var payload = new
            {
                model = DEFAULT_MODEL,
                max_tokens = 1,
                messages = new[]
                {
                    new { role = "user", content = "1" }
                },
                temperature = 0
            };

            var jsonContent = JsonSerializer.Serialize(payload);
            request.Content = new StringContent(jsonContent, Encoding.UTF8, "application/json");

            return request;
        }

        private ValidationResult InterpretResponse(HttpStatusCode statusCode, string responseBody)
        {
            var result = ParseResponseToValidationResult(statusCode, responseBody);
            result.RawResponse = responseBody;
            return result;
        }

        private ValidationResult ParseResponseToValidationResult(HttpStatusCode statusCode, string responseBody)
        {
            if (IsSuccessStatusCode(statusCode))
            {
                return ValidationResult.Success(statusCode, "Valid Anthropic API key");
            }

            var bodyLower = responseBody.ToLowerInvariant();
            string? errorType = null;
            string? errorMessage = null;
            string? requestId = null;

            try
            {
                using var doc = JsonDocument.Parse(responseBody);
                var root = doc.RootElement;
                if (root.TryGetProperty("request_id", out var reqIdProp))
                {
                    requestId = reqIdProp.GetString();
                }

                if (root.TryGetProperty("error", out var errObj) && errObj.ValueKind == JsonValueKind.Object)
                {
                    if (errObj.TryGetProperty("type", out var t)) errorType = t.GetString();
                    if (errObj.TryGetProperty("message", out var m)) errorMessage = m.GetString();
                }
            }
            catch
            {
                // Fall back to string inspection if JSON parsing fails
            }

            switch (statusCode)
            {
                case HttpStatusCode.Unauthorized: // 401
                    return ValidationResult.IsUnauthorized(statusCode, errorMessage ?? "Invalid Anthropic API key");

                case HttpStatusCode.NotFound: // 404
                    if (bodyLower.Contains("model") || bodyLower.Contains("not_found_error") || string.Equals(errorType, "not_found_error", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger?.LogInformation("Anthropic 404 model error: key accepted but no inference proof");
                        return ValidationResult.ValidationUnavailable(statusCode,
                            "Anthropic key authenticated, but the model request returned 404 — no inference proof");
                    }
                    return ValidationResult.HasHttpError(statusCode, $"Endpoint not found: {TruncateResponse(responseBody)}");

                case HttpStatusCode.Forbidden: // 403 (permission_error)
                    if (string.Equals(errorType, "permission_error", StringComparison.OrdinalIgnoreCase) || bodyLower.Contains("permission_error"))
                    {
                        _logger?.LogInformation("Anthropic 403 permission error: key accepted but operation not permitted");
                        return ValidationResult.ValidationUnavailable(statusCode,
                            "Anthropic key authenticated, but the operation was forbidden (403 permission_error) — no inference proof");
                    }
                    return ValidationResult.HasHttpError(statusCode, errorMessage ?? "Anthropic access forbidden (403 Forbidden)");

                case HttpStatusCode.BadRequest: // 400
                    if (string.Equals(errorType, "authentication_error", StringComparison.OrdinalIgnoreCase) ||
                        bodyLower.Contains("invalid_api_key") ||
                        bodyLower.Contains("authentication_error") ||
                        bodyLower.Contains("unauthorized"))
                    {
                        return ValidationResult.IsUnauthorized(statusCode, errorMessage ?? "Invalid API key (400 auth error)");
                    }

                    // Some API versions report an unknown/retired model as a 400
                    // invalid_request_error instead of a 404. The key itself is still valid.
                    if ((bodyLower.Contains("model") && (bodyLower.Contains("not found") || bodyLower.Contains("not_found") || bodyLower.Contains("does not exist"))) ||
                        string.Equals(errorType, "not_found_error", StringComparison.OrdinalIgnoreCase))
                    {
                        _logger?.LogInformation("Anthropic 400 model-not-found: key accepted but no inference proof");
                        return ValidationResult.ValidationUnavailable(statusCode,
                            "Anthropic key authenticated, but the model request returned 400 model-not-found — no inference proof");
                    }

                    if (ContainsAny(bodyLower, QuotaIndicators) ||
                        bodyLower.Contains("credit balance") ||
                        bodyLower.Contains("credit_balance") ||
                        (errorMessage != null && errorMessage.Contains("credit balance", StringComparison.OrdinalIgnoreCase)))
                    {
                        _logger?.LogInformation("API key is valid but credit balance/quota is depleted (400)");
                        return new ValidationResult
                        {
                            Status = ValidationAttemptStatus.Valid,
                            HttpStatusCode = statusCode,
                            IsQuotaExceeded = true,
                            Detail = errorMessage ?? "Valid key but credit balance is low / quota exhausted"
                        };
                    }

                    // Standard 400 Bad Request (invalid parameter or malformed request)
                    return ValidationResult.HasHttpError(statusCode, errorMessage ?? "Anthropic rejected request (400 Bad Request)");

                case HttpStatusCode.PaymentRequired: // 402
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.Valid,
                        HttpStatusCode = statusCode,
                        IsQuotaExceeded = true,
                        Detail = errorMessage ?? "Valid key but payment required / quota exhausted"
                    };

                case HttpStatusCode.TooManyRequests: // 429 (rate_limit_error)
                    _logger?.LogInformation("API key rate limited by Anthropic (429)");
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.ValidationUnavailable,
                        HttpStatusCode = statusCode,
                        Detail = errorMessage ?? "Anthropic rate limit exceeded (HTTP 429)"
                    };

                case HttpStatusCode.InternalServerError: // 500 (api_error)
                case HttpStatusCode.BadGateway:            // 502
                case HttpStatusCode.ServiceUnavailable:   // 503
                case HttpStatusCode.GatewayTimeout:        // 504
                case (HttpStatusCode)529:                  // 529 (overloaded_error)
                    return new ValidationResult
                    {
                        Status = ValidationAttemptStatus.ValidationUnavailable,
                        HttpStatusCode = statusCode,
                        Detail = $"Anthropic service temporarily unavailable ({(int)statusCode})"
                    };

                default:
                    return ValidationResult.HasHttpError(statusCode,
                        $"API request failed with status {(int)statusCode}. {errorMessage ?? TruncateResponse(responseBody)}");
            }
        }

        protected override bool IsValidKeyFormat(string apiKey)
        {
            if (string.IsNullOrWhiteSpace(apiKey) || apiKey.Length < 20)
                return false;

            if (!apiKey.StartsWith("sk-ant-", StringComparison.Ordinal))
                return false;

            return apiKey.All(c => char.IsLetterOrDigit(c) || c == '-' || c == '_');
        }
    }
}