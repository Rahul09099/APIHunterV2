using System.Net;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Json;
using UnsecuredAPIKeys.Data.Models;
using UnsecuredAPIKeys.Providers._Interfaces;

namespace UnsecuredAPIKeys.Providers.Search_Providers;

/// <summary>
/// Legacy (pre-cutover) Azure DevOps Code Search bridge. Azure DevOps has no public
/// anonymous code search: the instance must carry the non-secret Organization/Project
/// settings and the credential must be a PAT. The bridge mirrors the durable adapter's
/// request shape so the production scraper can use it before the scheduler cutover.
/// </summary>
public sealed class AzureDevOpsSearchProvider : ISearchProvider
{
    private const string DefaultHost = "dev.azure.com";
    private const int PageSize = 100;

    private readonly HttpClient _httpClient;

    public string ProviderName => "AzureDevOps";

    public AzureDevOpsSearchProvider(HttpClient? httpClient = null)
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
        if (token is null || string.IsNullOrWhiteSpace(token.Token))
        {
            throw new ArgumentNullException(nameof(token), "A valid Azure DevOps PAT is required.");
        }

        var settings = ParseSettings(token.ProviderInstance?.SettingsJson);
        if (string.IsNullOrWhiteSpace(settings.Organization))
        {
            throw new InvalidOperationException(
                "Azure DevOps scraping requires the provider instance Organization setting.");
        }

        var searchHost = ResolveSearchHost(token);
        var scope = Uri.EscapeDataString(settings.Organization);
        if (!string.IsNullOrWhiteSpace(settings.Project))
        {
            scope += $"/{Uri.EscapeDataString(settings.Project)}";
        }

        var effectiveQuery = string.IsNullOrWhiteSpace(extraQueryParams)
            ? query.Query
            : $"{query.Query} {extraQueryParams}";
        var skip = Math.Max(0, startPage - 1) * PageSize;
        var requestUri = $"{searchHost}/{scope}/_apis/search/codesearchresults?api-version=7.1";
        var payload = JsonSerializer.Serialize(new Dictionary<string, object?>
        {
            ["searchText"] = effectiveQuery,
            ["$skip"] = skip,
            ["$top"] = PageSize
        });

        using var request = new HttpRequestMessage(HttpMethod.Post, requestUri)
        {
            Content = new StringContent(payload, Encoding.UTF8, "application/json")
        };
        ApplyCredential(request, token.Token);

        using var response = await _httpClient.SendAsync(request);
        if (!response.IsSuccessStatusCode)
        {
            var status = response.StatusCode;
            var body = await ReadBoundedAsync(response.Content, 512);
            var message = $"Azure DevOps code search failed with {(int)status} ({status}).";
            if (!string.IsNullOrWhiteSpace(body))
            {
                message += $" Response: {body}";
            }
            throw new HttpRequestException(message, null, status);
        }

        using var document = await JsonDocument.ParseAsync(await response.Content.ReadAsStreamAsync());
        var results = new List<RepoReference>();
        foreach (var item in EnumerateResults(document.RootElement))
        {
            var path = item.TryGetString("path");
            if (string.IsNullOrWhiteSpace(path))
            {
                continue;
            }

            var projectName = settings.Project;
            if (item.TryGetProperty("project", out var project) && project.ValueKind == JsonValueKind.Object)
            {
                projectName = project.TryGetString("name") ?? projectName;
            }

            var repositoryName = item.TryGetString("repository");
            if (item.TryGetProperty("repository", out var repository) && repository.ValueKind == JsonValueKind.Object)
            {
                repositoryName = repository.TryGetString("name") ?? repositoryName;
            }
            if (string.IsNullOrWhiteSpace(projectName) || string.IsNullOrWhiteSpace(repositoryName))
            {
                continue;
            }

            var revision = item.TryGetString("version") ?? item.TryGetString("commitId") ?? "main";
            var hostRoot = LegacySearchProviderHelpers.BuildHostRoot(token, DefaultHost);
            var repoUrl = $"{hostRoot}/{Uri.EscapeDataString(settings.Organization)}/{Uri.EscapeDataString(projectName)}/_git/{Uri.EscapeDataString(repositoryName)}";
            var rawUrl = $"{hostRoot}/{Uri.EscapeDataString(settings.Organization)}/{Uri.EscapeDataString(projectName)}/_apis/git/repositories/{Uri.EscapeDataString(repositoryName)}/items" +
                         $"?path={Uri.EscapeDataString(path)}&download=true&versionDescriptor.version={Uri.EscapeDataString(revision)}&api-version=7.1";
            var snippet = item.TryGetString("content") ?? item.TryGetString("snippet");

            results.Add(new RepoReference
            {
                SearchQueryId = query.Id,
                Provider = ProviderName,
                RepoId = LegacySearchProviderHelpers.DeterministicRepoId(
                    $"{settings.Organization}/{projectName}/{repositoryName}"),
                RepoOwner = projectName,
                RepoName = repositoryName,
                RepoURL = repoUrl,
                RepoDescription = $"Azure DevOps repository {projectName}/{repositoryName}",
                FilePath = path,
                FileName = Path.GetFileName(path),
                FileURL = $"{repoUrl}?path={Uri.EscapeDataString(path)}&version={Uri.EscapeDataString(revision)}",
                ApiContentUrl = rawUrl,
                Branch = revision,
                CodeContext = snippet,
                FoundUTC = DateTime.UtcNow
            });

            if (results.Count >= 1000)
            {
                break;
            }
        }

        return new SearchResponse(results, startPage, results.Count, results.Count >= PageSize);
    }

    private static void ApplyCredential(HttpRequestMessage request, string pat)
    {
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Basic",
            Convert.ToBase64String(Encoding.ASCII.GetBytes($":{pat}")));
        request.Headers.UserAgent.ParseAdd("UnsecuredAPIKeys-Legacy/1.0");
        request.Headers.Accept.ParseAdd("application/json");
    }

    private static string ResolveSearchHost(SearchProviderToken token)
    {
        var host = token.ProviderInstance?.NormalizedHost;
        if (string.IsNullOrWhiteSpace(host) ||
            string.Equals(host, DefaultHost, StringComparison.OrdinalIgnoreCase))
        {
            return "https://almsearch.dev.azure.com";
        }

        return LegacySearchProviderHelpers.BuildHostRoot(token, DefaultHost);
    }

    private static IEnumerable<JsonElement> EnumerateResults(JsonElement root)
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
            if (root.TryGetProperty("value", out var value) && value.ValueKind == JsonValueKind.Array)
            {
                return value.EnumerateArray().ToArray();
            }
        }
        return Array.Empty<JsonElement>();
    }

    private static (string? Organization, string? Project) ParseSettings(string? settingsJson)
    {
        if (string.IsNullOrWhiteSpace(settingsJson))
        {
            return (null, null);
        }

        try
        {
            using var document = JsonDocument.Parse(settingsJson);
            if (document.RootElement.ValueKind != JsonValueKind.Object)
            {
                return (null, null);
            }

            return (
                ReadSetting(document.RootElement, "Organization"),
                ReadSetting(document.RootElement, "Project"));
        }
        catch (JsonException)
        {
            return (null, null);
        }
    }

    private static string? ReadSetting(JsonElement root, string name)
    {
        foreach (var property in root.EnumerateObject())
        {
            if (string.Equals(property.Name, name, StringComparison.OrdinalIgnoreCase) &&
                property.Value.ValueKind == JsonValueKind.String)
            {
                var value = property.Value.GetString();
                return string.IsNullOrWhiteSpace(value) ? null : value.Trim();
            }
        }
        return null;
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
