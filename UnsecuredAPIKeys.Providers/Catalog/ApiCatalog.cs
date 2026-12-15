using UnsecuredAPIKeys.Data.Common;

namespace UnsecuredAPIKeys.Providers.Catalog;

/// <summary>
/// Lookup helpers over the generated <see cref="Providers"/> catalog.
/// </summary>
public static partial class ApiCatalog
{
    private static readonly Dictionary<ApiTypeEnum, CatalogProviderSpec> ByApiType;
    private static readonly Dictionary<string, CatalogProviderSpec> ByCatalogId;
    private static readonly Dictionary<string, ApiTypeEnum> ByEnvVar;
    private static readonly string[] SeedQuerySnapshot;

    static ApiCatalog()
    {
        ByApiType = new Dictionary<ApiTypeEnum, CatalogProviderSpec>();
        ByCatalogId = new Dictionary<string, CatalogProviderSpec>(StringComparer.OrdinalIgnoreCase);
        ByEnvVar = new Dictionary<string, ApiTypeEnum>(StringComparer.OrdinalIgnoreCase);

        foreach (var spec in Providers)
        {
            ByApiType[spec.ApiType] = spec;
            ByCatalogId[spec.CatalogId] = spec;
            foreach (var env in spec.EnvVars)
            {
                ByEnvVar[env] = spec.ApiType;
            }
        }

        SeedQuerySnapshot = Providers
            .SelectMany(spec => spec.EnvVars)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(query => query, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>All generated catalog providers.</summary>
    public static IReadOnlyList<CatalogProviderSpec> All => Providers;

    /// <summary>Distinct env-var names usable as GitHub code-search seed queries.</summary>
    public static IReadOnlyList<string> SeedQueries => SeedQuerySnapshot;

    /// <summary>Resolves a catalog provider by its generated enum value.</summary>
    public static bool TryGetByApiType(ApiTypeEnum apiType, out CatalogProviderSpec spec)
    {
        if (ByApiType.TryGetValue(apiType, out var found))
        {
            spec = found;
            return true;
        }

        spec = null!;
        return false;
    }

    /// <summary>Resolves a catalog provider by its models.dev id.</summary>
    public static bool TryGetByCatalogId(string catalogId, out CatalogProviderSpec spec)
    {
        if (ByCatalogId.TryGetValue(catalogId, out var found))
        {
            spec = found;
            return true;
        }

        spec = null!;
        return false;
    }

    /// <summary>True when the enum value belongs to the generated catalog.</summary>
    public static bool IsCatalogProvider(ApiTypeEnum apiType) => ByApiType.ContainsKey(apiType);

    /// <summary>Display name for a catalog enum value; falls back to the enum name.</summary>
    public static string GetDisplayName(ApiTypeEnum apiType) =>
        ByApiType.TryGetValue(apiType, out var spec) ? spec.ProviderName : apiType.ToString();

    /// <summary>
    /// Resolves an exact env-var name (used as a seed search query) to its catalog provider.
    /// </summary>
    public static bool TryResolveEnvQuery(string query, out ApiTypeEnum apiType) =>
        ByEnvVar.TryGetValue(query.Trim(), out apiType);
}
