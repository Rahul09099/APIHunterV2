using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text.Json;
using System.Threading.Tasks;
using Microsoft.Extensions.Logging;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Base;
using UnsecuredAPIKeys.Providers.Common;

namespace UnsecuredAPIKeys.Providers.AI_Providers
{
    /// <summary>
    /// Provider for AWS Bedrock API keys.
    /// Keys are AWS Bedrock bearer tokens (typically "ABSK..." base64), optionally stored
    /// with a legacy "bedrock:" prefix. 
    /// 
    /// Verification strategy:
    ///   POST https://bedrock-runtime.us-east-1.amazonaws.com/model/{modelId}/converse
    ///   with a minimal inference request (1 token) using Claude 3 Haiku.
    /// 
    /// Official docs: https://docs.aws.amazon.com/bedrock/latest/APIReference/API_runtime_Converse.html
    /// API key docs: https://docs.aws.amazon.com/bedrock/latest/userguide/api-keys-use.html
    /// </summary>
    [ApiProvider]
    public class AWSBedrockProvider : BaseApiKeyProvider
    {
        private const string PRIMARY_REGION = "us-east-1";
        private const string BASE_URL = "https://bedrock-runtime.us-east-1.amazonaws.com";
        // Using Claude 3 Haiku as the test model (smallest/cheapest option)
        private const string TEST_MODEL = "anthropic.claude-3-haiku-20240307-v1:0";

        public override string ProviderName => "AWS Bedrock";
        public override ApiTypeEnum ApiType => ApiTypeEnum.AWSBedrock;

        public override IEnumerable<string> RegexPatterns =>
        [
            @"\bbedrock:[A-Za-z0-9_\-\+/=]{20,256}\b",
            @"\bABSK[A-Za-z0-9+/=]{40,}",
            @"AWS_BEARER_TOKEN_BEDROCK\s*=\s*['""]?(bedrock:[A-Za-z0-9_\-\+/=]{20,256}|ABSK[A-Za-z0-9+/=]{40,})['""]?",
            @"BEDROCK_API_KEY\s*=\s*['""]?(bedrock:[A-Za-z0-9_\-\+/=]{20,256}|ABSK[A-Za-z0-9+/=]{40,})['""]?"
        ];

        public AWSBedrockProvider() : base() { }
        public AWSBedrockProvider(ILogger<AWSBedrockProvider>? logger) : base(logger) { }

        protected override async Task<ValidationResult> ValidateKeyWithHttpClientAsync(
            string apiKey, HttpClient httpClient)
        {
            var credential = apiKey.StartsWith("bedrock:", StringComparison.Ordinal)
                ? apiKey["bedrock:".Length..]
                : apiKey;

            // AWS Bedrock uses the Converse API endpoint
            var endpoint = $"{BASE_URL}/model/{TEST_MODEL}/converse";
            
            using var req = new HttpRequestMessage(HttpMethod.Post, endpoint);
            req.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
            req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));

            // Minimal inference request with 1 token to validate the key
            var requestBody = new
            {
                messages = new[]
                {
                    new
                    {
                        role = "user",
                        content = new[] { new { text = "hi" } }
                    }
                },
                inferenceConfig = new { maxTokens = 1 }
            };

            req.Content = new StringContent(
                JsonSerializer.Serialize(requestBody),
                System.Text.Encoding.UTF8,
                "application/json");

            var response = await httpClient.SendAsync(req);
            var body = await response.Content.ReadAsStringAsync();

            _logger?.LogDebug("AWS Bedrock response ({Region}, Model={Model}): Status={Status}, Body={Body}",
                PRIMARY_REGION, TEST_MODEL, response.StatusCode, TruncateResponse(body));

            ValidationResult result;
            var bodyLower = body.ToLowerInvariant();

            if (IsSuccessStatusCode(response.StatusCode))
            {
                result = ValidationResult.Success(response.StatusCode, "Valid AWS Bedrock key");
                
                // Try to extract model info from the response
                try
                {
                    using var doc = JsonDocument.Parse(body);
                    if (doc.RootElement.TryGetProperty("output", out var output))
                    {
                        result.Detail = $"Valid AWS Bedrock key (successfully invoked {TEST_MODEL})";
                        result.AvailableModels = [new ModelInfo { ModelId = TEST_MODEL, DisplayName = "Claude 3 Haiku" }];
                    }
                }
                catch (JsonException ex)
                {
                    _logger?.LogDebug(ex, "AWS Bedrock returned a successful response that could not be parsed as JSON.");
                    result.Detail = "Valid AWS Bedrock key (inference succeeded)";
                }
            }
            else if (response.StatusCode == HttpStatusCode.Unauthorized)
            {
                result = ValidationResult.IsUnauthorized(response.StatusCode, "Invalid AWS Bedrock API key");
            }
            else if (response.StatusCode == HttpStatusCode.Forbidden)
            {
                result = new ValidationResult
                {
                    Status = ValidationAttemptStatus.ValidationUnavailable,
                    HttpStatusCode = response.StatusCode,
                    Detail = "AWS Bedrock access forbidden; key validity could not be determined."
                };
            }
            else if ((int)response.StatusCode == 429)
            {
                result = new ValidationResult
                {
                    Status = ValidationAttemptStatus.ValidationUnavailable,
                    HttpStatusCode = response.StatusCode,
                    Detail = "AWS Bedrock rate limit exceeded (HTTP 429)"
                };
            }
            else if (response.StatusCode == HttpStatusCode.PaymentRequired && ContainsAny(bodyLower, QuotaIndicators))
            {
                result = new ValidationResult
                {
                    Status = ValidationAttemptStatus.Valid,
                    HttpStatusCode = response.StatusCode,
                    IsQuotaExceeded = true,
                    Detail = $"Valid key but billing/quota issue: {TruncateResponse(body)}"
                };
            }
            else
            {
                result = ValidationResult.HasHttpError(response.StatusCode,
                    $"Bedrock request failed ({PRIMARY_REGION}): {TruncateResponse(body)}");
            }

            result.RawResponse = body;
            return result;
        }

        protected override bool IsValidKeyFormat(string apiKey)
        {
            if (string.IsNullOrWhiteSpace(apiKey))
            {
                return false;
            }

            var value = apiKey.StartsWith("bedrock:", StringComparison.Ordinal)
                ? apiKey["bedrock:".Length..]
                : apiKey;

            return value.Length >= 20 && value.Length <= 512 &&
                   value.All(c => char.IsLetterOrDigit(c) || c == '_' || c == '-' || c == '+' || c == '/' || c == '=');
        }
    }
}
