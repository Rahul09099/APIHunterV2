using System.Security.Cryptography;
using System.Text;
using UnsecuredAPIKeys.Data.Models;

namespace UnsecuredAPIKeys.Providers.Search_Providers;

/// <summary>
/// Shared helpers for the legacy (pre-cutover) ISearchProvider bridges. The durable
/// adapter path validates endpoint-policy configuration; the legacy path only has the
/// non-secret ProviderInstance snapshot to build request URLs from, so every helper
/// here is defensive and falls back to the public default when the snapshot is absent.
/// </summary>
internal static class LegacySearchProviderHelpers
{
    public static string BuildApiBase(
        SearchProviderToken? token,
        string defaultHost,
        string defaultBasePath)
    {
        var instance = token?.ProviderInstance;
        var scheme = string.IsNullOrWhiteSpace(instance?.NormalizedScheme)
            ? "https"
            : instance!.NormalizedScheme;
        var host = string.IsNullOrWhiteSpace(instance?.NormalizedHost)
            ? defaultHost
            : instance!.NormalizedHost;
        var port = instance?.NormalizedPort ?? 0;
        var basePath = string.IsNullOrWhiteSpace(instance?.NormalizedBasePath)
            ? defaultBasePath
            : instance!.NormalizedBasePath;

        var authority = port is > 0 and not 443 and not 80
            ? $"{host}:{port}"
            : host;

        return $"{scheme}://{authority}{basePath.TrimEnd('/')}";
    }

    public static string BuildHostRoot(SearchProviderToken? token, string defaultHost)
    {
        var instance = token?.ProviderInstance;
        var scheme = string.IsNullOrWhiteSpace(instance?.NormalizedScheme)
            ? "https"
            : instance!.NormalizedScheme;
        var host = string.IsNullOrWhiteSpace(instance?.NormalizedHost)
            ? defaultHost
            : instance!.NormalizedHost;
        var port = instance?.NormalizedPort ?? 0;
        var authority = port is > 0 and not 443 and not 80
            ? $"{host}:{port}"
            : host;
        return $"{scheme}://{authority}";
    }

    public static long DeterministicRepoId(string value)
    {
        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(value));
        return BitConverter.ToInt64(hash, 0) & long.MaxValue;
    }

    public static string? TryGetString(this System.Text.Json.JsonElement element, string property)
        => element.ValueKind == System.Text.Json.JsonValueKind.Object &&
           element.TryGetProperty(property, out var value) &&
           value.ValueKind == System.Text.Json.JsonValueKind.String
            ? value.GetString()
            : null;
}
