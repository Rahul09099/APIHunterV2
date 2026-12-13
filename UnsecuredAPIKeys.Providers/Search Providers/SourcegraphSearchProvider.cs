using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using UnsecuredAPIKeys.Data.Models;
using UnsecuredAPIKeys.Providers._Interfaces;

namespace UnsecuredAPIKeys.Providers.Search_Providers;

/// <summary>
/// Legacy (pre-cutover) Sourcegraph code-search bridge used by the production scraper
/// while the durable scheduler flags remain off. Mirrors the supported streaming search
/// API (<c>GET {base}/search/stream?q=&amp;v=V3&amp;display=100&amp;offset=</c>) used by
/// <see cref="SourcegraphSearchProviderAdapter"/> and produces the same RepoReference
/// shape as the GitHub/GitLab legacy providers so the existing content-scanning
/// pipeline can process the matches unchanged.
/// </summary>
public sealed class SourcegraphSearchProvider : ISearchProvider
{
    private const string DefaultHost = "sourcegraph.com";
    private const string DefaultBasePath = "/.api";
    private const int Display = 100;

    private readonly HttpClient _httpClient;

    public string ProviderName => "Sourcegraph";

    public SourcegraphSearchProvider(HttpClient? httpClient = null)
    {
        _httpClient = httpClient ?? new HttpClient();
    }

    public async Task<SearchResponse> SearchAsync(
        SearchQuery query,
        SearchProviderToken? token,
        string? extraQueryParams,
        int startPage = 1)
    {
        ArgumentNullException.ThrowIfNull(query);
        if (string.IsNullOrWhiteSpace(query.Query))
        {
            throw new ArgumentNullException(nameof(query), "A valid search query is required.");
        }

        var apiBase = LegacySearchProviderHelpers.BuildApiBase(token, DefaultHost, DefaultBasePath);
        var hostRoot = LegacySearchProviderHelpers.BuildHostRoot(token, DefaultHost);
        var effectiveQuery = string.IsNullOrWhiteSpace(extraQueryParams)
            ? query.Query
            : $"{query.Query} {extraQueryParams}";
        var offset = Math.Max(0, startPage - 1) * Display;

        var requestUri = $"{apiBase}/search/stream?q={Uri.EscapeDataString(effectiveQuery)}&v=V3&display={Display}&offset={offset}";
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        request.Headers.UserAgent.ParseAdd("UnsecuredAPIKeys-Legacy/1.0");
        request.Headers.Accept.ParseAdd("text/event-stream");
        ApplyCredential(request, token);

        using var response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead);
        if (!response.IsSuccessStatusCode)
        {
            var status = response.StatusCode;
            var body = await ReadBoundedAsync(response.Content, 512);
            var message = $"Sourcegraph search failed with {(int)status} ({status}).";
            if (!string.IsNullOrWhiteSpace(body))
            {
                message += $" Response: {body}";
            }
            throw new HttpRequestException(message, null, status);
        }

        // Sourcegraph's edge can answer 200 with a Cloudflare HTML challenge instead of
        // an event stream. Parsing that as "zero matches" would silently hide blocked
        // searches, so treat any non-SSE payload as an explicit failure.
        var mediaType = response.Content.Headers.ContentType?.MediaType;
        if (!string.Equals(mediaType, "text/event-stream", StringComparison.OrdinalIgnoreCase))
        {
            var body = await ReadBoundedAsync(response.Content, 512);
            throw new HttpRequestException(
                $"Sourcegraph returned '{mediaType ?? "unknown content type"}' instead of an event stream. Response: {body}",
                null,
                HttpStatusCode.Forbidden);
        }

        var results = new List<RepoReference>();
        var hitLimit = false;

        using var stream = await response.Content.ReadAsStreamAsync();
        using var reader = new StreamReader(stream, Encoding.UTF8);
        string? currentEvent = null;
        while (!reader.EndOfStream)
        {
            var line = await reader.ReadLineAsync();
            if (line is null)
            {
                break;
            }

            if (line.StartsWith("event:", StringComparison.OrdinalIgnoreCase))
            {
                currentEvent = line["event:".Length..].Trim();
                continue;
            }

            if (!line.StartsWith("data:", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var payload = line["data:".Length..].Trim();
            if (string.IsNullOrWhiteSpace(payload) || payload == "[DONE]")
            {
                continue;
            }

            using var document = TryParse(payload);
            if (document is null)
            {
                continue;
            }

            var root = document.RootElement;
            var eventName = currentEvent ??
                (root.ValueKind == JsonValueKind.Object
                    ? root.TryGetProperty("type", out var typeProp) ? typeProp.GetString() : null
                    : null);

            if (string.Equals(eventName, "done", StringComparison.OrdinalIgnoreCase))
            {
                break;
            }
            if (string.Equals(eventName, "alert", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(eventName, "progress", StringComparison.OrdinalIgnoreCase))
            {
                currentEvent = null;
                continue;
            }

            foreach (var item in EnumerateMatches(root))
            {
                var repository = item.TryGetString("repository") ?? item.TryGetString("repo");
                var path = item.TryGetString("path") ?? item.TryGetString("file");
                if (string.IsNullOrWhiteSpace(repository) || string.IsNullOrWhiteSpace(path))
                {
                    continue;
                }

                var revision = item.TryGetString("commit") ?? item.TryGetString("rev") ?? "HEAD";
                var snippet = ExtractSnippet(item);
                var parts = repository.Split('/');
                var owner = parts.Length > 1 ? parts[1] : repository;
                var name = parts.Length > 2 ? string.Join('/', parts.Skip(2)) : repository;
                var repoUrl = $"{hostRoot}/{repository.Trim('/')}";
                // Sourcegraph addresses a revision with "@rev" before the API suffix;
                // "/-/raw/{rev}/{path}" 404s. "@HEAD" resolves to the default branch.
                var revisionUrl = $"{repoUrl}@{Uri.EscapeDataString(revision)}";
                var fileUrl = $"{revisionUrl}/-/blob/{path.TrimStart('/')}";
                var rawUrl = $"{revisionUrl}/-/raw/{path.TrimStart('/')}";

                results.Add(new RepoReference
                {
                    SearchQueryId = query.Id,
                    Provider = ProviderName,
                    RepoId = LegacySearchProviderHelpers.DeterministicRepoId(repository),
                    RepoOwner = owner,
                    RepoName = name,
                    RepoURL = repoUrl,
                    RepoDescription = $"Sourcegraph result from {repository}",
                    FilePath = path,
                    FileName = Path.GetFileName(path),
                    FileURL = fileUrl,
                    ApiContentUrl = rawUrl,
                    Branch = revision,
                    CodeContext = snippet,
                    LineNumber = ExtractLineNumber(item),
                    FoundUTC = DateTime.UtcNow
                });

                if (results.Count >= 1000)
                {
                    hitLimit = true;
                    break;
                }
            }

            currentEvent = null;
            if (hitLimit)
            {
                break;
            }
        }

        return new SearchResponse(results, startPage, results.Count, hitLimit);
    }

    private static void ApplyCredential(HttpRequestMessage request, SearchProviderToken? token)
    {
        if (token is null || string.IsNullOrWhiteSpace(token.Token))
        {
            return;
        }

        // Sourcegraph access tokens use the "token" scheme; Bearer is reserved for
        // OAuth tokens. The UI provisions access tokens.
        request.Headers.Authorization = new AuthenticationHeaderValue("token", token.Token);
    }

    private static JsonDocument? TryParse(string payload)
    {
        try
        {
            return JsonDocument.Parse(payload);
        }
        catch (JsonException)
        {
            return null;
        }
    }

    private static IEnumerable<JsonElement> EnumerateMatches(JsonElement root)
    {
        if (root.ValueKind == JsonValueKind.Array)
        {
            return root.EnumerateArray().ToArray();
        }
        if (root.ValueKind == JsonValueKind.Object)
        {
            if (root.TryGetProperty("results", out var results) && results.ValueKind == JsonValueKind.Array)
            {
                return results.EnumerateArray().ToArray();
            }
            if (root.TryGetProperty("repository", out _))
            {
                return new[] { root };
            }
        }
        return Array.Empty<JsonElement>();
    }

    private static string? ExtractSnippet(JsonElement item)
    {
        if (item.TryGetProperty("chunkMatches", out var chunks) && chunks.ValueKind == JsonValueKind.Array)
        {
            var parts = chunks.EnumerateArray()
                .Select(chunk => chunk.TryGetString("content"))
                .Where(content => !string.IsNullOrWhiteSpace(content));
            var joined = string.Join('\n', parts);
            if (!string.IsNullOrWhiteSpace(joined))
            {
                return joined;
            }
        }
        if (item.TryGetProperty("lineMatches", out var lines) && lines.ValueKind == JsonValueKind.Array)
        {
            var first = lines.EnumerateArray().FirstOrDefault();
            if (first.ValueKind == JsonValueKind.Object)
            {
                return first.TryGetString("preview") ?? first.TryGetString("line");
            }
        }
        return item.TryGetString("snippet");
    }

    private static int ExtractLineNumber(JsonElement item)
    {
        if (item.TryGetProperty("lineMatches", out var lines) && lines.ValueKind == JsonValueKind.Array)
        {
            var first = lines.EnumerateArray().FirstOrDefault();
            if (first.ValueKind == JsonValueKind.Object &&
                first.TryGetProperty("lineNumber", out var lineNumber) &&
                lineNumber.TryGetInt32(out var parsed))
            {
                return parsed;
            }
        }
        return 0;
    }

    private static async Task<string?> ReadBoundedAsync(HttpContent content, int maxChars)
    {
        try
        {
            using var stream = await content.ReadAsStreamAsync();
            using var reader = new StreamReader(stream, Encoding.UTF8);
            var buffer = new char[maxChars];
            var read = await reader.ReadBlockAsync(buffer, 0, maxChars);
            return read > 0 ? new string(buffer, 0, read) : null;
        }
        catch
        {
            return null;
        }
    }
}
