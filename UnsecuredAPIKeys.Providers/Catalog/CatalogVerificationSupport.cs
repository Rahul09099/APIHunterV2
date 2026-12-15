using System.Net;
using System.Text.Json;

namespace UnsecuredAPIKeys.Providers.Catalog;

/// <summary>
/// Shared helpers for catalog verification. Kept internal so the catalog engine
/// stays self-contained and does not change existing provider behavior.
/// </summary>
internal static class CatalogVerificationSupport
{
    private static readonly string[] NonChatMarkers =
    [
        "embed", "embedding", "tts", "text-to-speech", "whisper", "transcri", "speech",
        "rerank", "moderation", "dall-e", "stable-diffusion", "flux", "image", "video",
        "audio", "voice", "sora", "veo", "kling", "runway", "midjourney"
    ];

    /// <summary>True when a model id looks like a text chat model rather than a media/embedding model.</summary>
    public static bool LooksChatCapable(string modelId)
    {
        if (string.IsNullOrWhiteSpace(modelId)) return false;
        var lower = modelId.ToLowerInvariant();
        return !NonChatMarkers.Any(marker => lower.Contains(marker, StringComparison.Ordinal));
    }

    /// <summary>Parses the common <c>{"data":[{"id":"..."}]}</c> model listing shape.</summary>
    public static List<string>? ParseModelIds(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return null;
        try
        {
            using var doc = JsonDocument.Parse(json);
            var root = doc.RootElement;

            JsonElement data;
            if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("data", out var dataProp) && dataProp.ValueKind == JsonValueKind.Array)
            {
                data = dataProp;
            }
            else if (root.ValueKind == JsonValueKind.Object && root.TryGetProperty("models", out var modelsProp) && modelsProp.ValueKind == JsonValueKind.Array)
            {
                data = modelsProp;
            }
            else if (root.ValueKind == JsonValueKind.Array)
            {
                data = root;
            }
            else
            {
                return null;
            }

            var ids = new List<string>();
            foreach (var item in data.EnumerateArray())
            {
                if (item.ValueKind == JsonValueKind.Object &&
                    item.TryGetProperty("id", out var idProp) &&
                    idProp.ValueKind == JsonValueKind.String)
                {
                    var id = idProp.GetString();
                    if (!string.IsNullOrWhiteSpace(id)) ids.Add(id);
                }
            }
            return ids;
        }
        catch (JsonException)
        {
            return null;
        }
    }

    /// <summary>
    /// Detects gateways that answer HTTP 200 with a JSON error object instead of
    /// an inference result. Such a response must never be treated as a valid key.
    /// </summary>
    public static bool LooksLikeErrorBody(string? body)
    {
        if (string.IsNullOrWhiteSpace(body)) return false;
        try
        {
            using var doc = JsonDocument.Parse(body);
            if (doc.RootElement.ValueKind != JsonValueKind.Object) return false;

            if (doc.RootElement.TryGetProperty("choices", out _)) return false;
            if (doc.RootElement.TryGetProperty("content", out _)) return false;

            if (doc.RootElement.TryGetProperty("error", out var error) && error.ValueKind != JsonValueKind.Null)
            {
                return true;
            }

            return false;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    /// <summary>Detects explicit quota/credit exhaustion, not a plain rate limit.</summary>
    public static bool LooksLikeQuota(string? body)
    {
        if (string.IsNullOrWhiteSpace(body)) return false;
        var lower = body.ToLowerInvariant();
        return lower.Contains("insufficient_quota", StringComparison.Ordinal) ||
               lower.Contains("quota exceeded", StringComparison.Ordinal) ||
               lower.Contains("quota_exceeded", StringComparison.Ordinal) ||
               lower.Contains("insufficient quota", StringComparison.Ordinal) ||
               lower.Contains("exceeded your current quota", StringComparison.Ordinal) ||
               lower.Contains("out of credits", StringComparison.Ordinal) ||
               lower.Contains("credit balance", StringComparison.Ordinal) ||
               lower.Contains("insufficient funds", StringComparison.Ordinal) ||
               lower.Contains("billing", StringComparison.Ordinal) ||
               lower.Contains("payment required", StringComparison.Ordinal);
    }

    /// <summary>Copies rate-limit headers into metadata when present.</summary>
    public static void AddRateLimitMetadata(HttpResponseMessage response, Dictionary<string, object> metadata)
    {
        foreach (var header in new[]
                 {
                     "x-ratelimit-limit-requests", "x-ratelimit-remaining-requests",
                     "x-ratelimit-limit-tokens", "x-ratelimit-remaining-tokens",
                     "x-ratelimit-reset-requests", "x-ratelimit-reset-tokens", "retry-after"
                 })
        {
            if (response.Headers.TryGetValues(header, out var values))
            {
                var value = values.FirstOrDefault();
                if (!string.IsNullOrEmpty(value)) metadata[header.Replace('-', '_')] = value;
            }
        }
    }

    /// <summary>Truncates a response body for logs/details.</summary>
    public static string Truncate(string? body, int max = 300)
    {
        if (string.IsNullOrEmpty(body)) return string.Empty;
        return body.Length <= max ? body : body[..max] + "...";
    }

    /// <summary>True when the status code is a success status.</summary>
    public static bool IsSuccess(HttpStatusCode code) => (int)code >= 200 && (int)code < 300;
}
