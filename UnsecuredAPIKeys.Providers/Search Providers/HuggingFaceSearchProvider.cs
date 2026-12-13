using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using UnsecuredAPIKeys.Data.Models;
using UnsecuredAPIKeys.Providers._Interfaces;

namespace UnsecuredAPIKeys.Providers.Search_Providers;

/// <summary>
/// Legacy (pre-cutover) Hugging Face Hub bridge. The Hub has no code-search endpoint;
/// this bridge enumerates recently modified public/authorized models and datasets that
/// match the query, walks each repository tree through the supported Hub API, and emits
/// the small set of secret-bearing file types the scraper can scan. Content is fetched
/// from the canonical <c>/{repo}/raw/{rev}/{path}</c> endpoint.
/// </summary>
public sealed class HuggingFaceSearchProvider : ISearchProvider
{
    private const string DefaultHost = "huggingface.co";
    private const string DefaultBasePath = "/api";
    private const int RepoPageSize = 20;
    private const int MaxReposPerCollection = 5;
    private const int MaxFilesPerRepo = 8;
    private const long MaxFileSizeBytes = 1024 * 1024;

    private static readonly string[] SecretBearingExtensions =
    [
        ".env", ".json", ".yaml", ".yml", ".py", ".js", ".ts", ".tsx", ".jsx",
        ".toml", ".ini", ".cfg", ".conf", ".properties", ".txt", ".md", ".ipynb",
        ".sh", ".ps1", ".java", ".go", ".rb", ".php", ".cs", ".rs", ".kt"
    ];

    private static readonly HashSet<string> SecretBearingFileNames = new(StringComparer.OrdinalIgnoreCase)
    {
        ".env", ".npmrc", ".pypirc", ".netrc", "credentials", "secrets",
        "config.json", "config.yaml", "config.yml", "settings.py", "app.py",
        "main.py", "docker-compose.yml", "docker-compose.yaml", "id_rsa"
    };

    private readonly HttpClient _httpClient;

    public string ProviderName => "HuggingFace";

    public HuggingFaceSearchProvider(HttpClient? httpClient = null)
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
        var skip = Math.Max(0, startPage - 1) * RepoPageSize;

        var results = new List<RepoReference>();
        foreach (var collection in new[] { "models", "datasets", "spaces" })
        {
            var repos = await SearchRepositoriesAsync(
                apiBase, collection, effectiveQuery, skip, token?.Token);
            var processed = 0;
            foreach (var repo in repos)
            {
                if (processed >= MaxReposPerCollection)
                {
                    break;
                }
                processed++;

                foreach (var file in await ListCandidateFilesAsync(
                    apiBase, collection, repo.Id, repo.Revision, token?.Token))
                {
                    var repoUrl = BuildRepositoryUrl(hostRoot, collection, repo.Id);
                    var rawUrl = BuildRawContentUrl(hostRoot, collection, repo.Id, repo.Revision, file.Path);

                    results.Add(new RepoReference
                    {
                        SearchQueryId = query.Id,
                        Provider = ProviderName,
                        RepoId = LegacySearchProviderHelpers.DeterministicRepoId($"{collection}/{repo.Id}"),
                        RepoOwner = repo.Owner,
                        RepoName = repo.Name,
                        RepoURL = repoUrl,
                        RepoDescription = $"Hugging Face {collection.TrimEnd('s')} {repo.Id}",
                        FilePath = file.Path,
                        FileName = Path.GetFileName(file.Path),
                        FileURL = $"{repoUrl}/blob/{Uri.EscapeDataString(repo.Revision)}/{file.Path.TrimStart('/')}",
                        ApiContentUrl = rawUrl,
                        Branch = repo.Revision,
                        CodeContext = null,
                        FoundUTC = DateTime.UtcNow
                    });

                    if (results.Count >= 100)
                    {
                        return new SearchResponse(results, startPage, results.Count, true);
                    }
                }
            }
        }

        return new SearchResponse(results, startPage, results.Count, false);
    }

    private static string BuildRepositoryUrl(string hostRoot, string collection, string repositoryId) =>
        collection switch
        {
            "datasets" => $"{hostRoot}/datasets/{repositoryId}",
            "spaces" => $"{hostRoot}/spaces/{repositoryId}",
            _ => $"{hostRoot}/{repositoryId}"
        };

    private static string BuildRawContentUrl(
        string hostRoot,
        string collection,
        string repositoryId,
        string revision,
        string path)
    {
        var repoUrl = BuildRepositoryUrl(hostRoot, collection, repositoryId);
        return $"{repoUrl}/raw/{Uri.EscapeDataString(revision)}/{path.TrimStart('/')}";
    }

    private async Task<List<HubRepository>> SearchRepositoriesAsync(
        string apiBase,
        string collection,
        string query,
        int skip,
        string? credential)
    {
        var requestUri = $"{apiBase}/{collection}?search={Uri.EscapeDataString(query)}" +
                         $"&limit={RepoPageSize}&skip={skip}&sort=lastModified&direction=-1";
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        ApplyCredential(request, credential);

        using var response = await _httpClient.SendAsync(request);
        await EnsureSuccessAsync(response, "Hugging Face repository search");

        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
        var repositories = new List<HubRepository>();
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            return repositories;
        }

        foreach (var item in document.RootElement.EnumerateArray())
        {
            var id = item.TryGetString("id");
            if (string.IsNullOrWhiteSpace(id) || !id.Contains('/'))
            {
                continue;
            }

            var slash = id.IndexOf('/');
            repositories.Add(new HubRepository(
                id,
                id[..slash],
                id[(slash + 1)..],
                item.TryGetString("sha") ?? "main"));
        }

        return repositories;
    }

    private async Task<List<HubFile>> ListCandidateFilesAsync(
        string apiBase,
        string collection,
        string repositoryId,
        string revision,
        string? credential)
    {
        var files = new List<HubFile>();
        var requestUri = $"{apiBase}/{collection}/{repositoryId}/tree/{Uri.EscapeDataString(revision)}?recursive=true";
        using var request = new HttpRequestMessage(HttpMethod.Get, requestUri);
        ApplyCredential(request, credential);

        using var response = await _httpClient.SendAsync(request);
        if (response.StatusCode is HttpStatusCode.NotFound or HttpStatusCode.Forbidden)
        {
            return files;
        }
        await EnsureSuccessAsync(response, "Hugging Face repository tree");

        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
        if (document.RootElement.ValueKind != JsonValueKind.Array)
        {
            return files;
        }

        foreach (var item in document.RootElement.EnumerateArray())
        {
            if (item.TryGetString("type") != "file")
            {
                continue;
            }

            var path = item.TryGetString("path");
            if (string.IsNullOrWhiteSpace(path) ||
                !IsSecretBearingPath(path) ||
                IsOversized(item))
            {
                continue;
            }

            files.Add(new HubFile(path));
            if (files.Count >= MaxFilesPerRepo)
            {
                break;
            }
        }

        return files;
    }

    private static bool IsSecretBearingPath(string path)
    {
        var fileName = Path.GetFileName(path);
        if (SecretBearingFileNames.Contains(fileName))
        {
            return true;
        }

        if (fileName.StartsWith(".env", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        var extension = Path.GetExtension(fileName);
        return SecretBearingExtensions.Any(candidate =>
            string.Equals(candidate, extension, StringComparison.OrdinalIgnoreCase));
    }

    private static bool IsOversized(JsonElement item)
    {
        return item.TryGetProperty("size", out var size) &&
               size.TryGetInt64(out var bytes) &&
               bytes > MaxFileSizeBytes;
    }

    private static void ApplyCredential(HttpRequestMessage request, string? credential)
    {
        request.Headers.UserAgent.ParseAdd("UnsecuredAPIKeys-Legacy/1.0");
        request.Headers.Accept.ParseAdd("application/json");
        if (!string.IsNullOrWhiteSpace(credential))
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", credential);
        }
    }

    private static async Task EnsureSuccessAsync(HttpResponseMessage response, string operation)
    {
        if (response.IsSuccessStatusCode)
        {
            return;
        }

        var status = response.StatusCode;
        var body = await ReadBoundedAsync(response.Content, 512);
        var message = $"{operation} failed with {(int)status} ({status}).";
        if (!string.IsNullOrWhiteSpace(body))
        {
            message += $" Response: {body}";
        }
        throw new HttpRequestException(message, null, status);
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

    private readonly record struct HubRepository(string Id, string Owner, string Name, string Revision);
    private readonly record struct HubFile(string Path);
}
