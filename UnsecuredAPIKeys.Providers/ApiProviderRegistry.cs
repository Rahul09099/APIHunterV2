using System.Reflection;
using UnsecuredAPIKeys.Data.Common;
using UnsecuredAPIKeys.Providers._Interfaces;
using UnsecuredAPIKeys.Providers.Catalog;

namespace UnsecuredAPIKeys.Providers;

/// <summary>
/// Creates verifier/scraper instances for generated catalog specs.
/// </summary>
public static class CatalogProviderFactory
{
    public static IReadOnlyList<IApiKeyProvider> CreateAll()
    {
        var providers = new List<IApiKeyProvider>(ApiCatalog.All.Count);
        foreach (var spec in ApiCatalog.All)
        {
            providers.Add(Create(spec));
        }
        return providers;
    }

    public static IApiKeyProvider Create(CatalogProviderSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);

        return spec.Protocol switch
        {
            CatalogProtocol.AnthropicCompatible => new AnthropicCompatibleCatalogProvider(spec),
            _ => new OpenAiCompatibleCatalogProvider(spec)
        };
    }
}

/// <summary>
/// Auto-discovers hand-written providers (via <see cref="ApiProviderAttribute"/>)
/// and merges them with the generated models.dev catalog providers.
///
/// Hand-written providers always win on <see cref="IApiKeyProvider.ApiType"/> so a
/// bespoke verifier is never replaced by the generic catalog adapter.
/// </summary>
public static class ApiProviderRegistry
{
    private static readonly Lazy<List<IApiKeyProvider>> _allProviders =
        new(() => Merge(BuildReflectionProviders(null), static _ => true));

    private static readonly Lazy<List<IApiKeyProvider>> _scraperProviders =
        new(() => Merge(BuildReflectionProviders(BotType.Scraper), static spec => spec.ScrapeEnabled));

    private static readonly Lazy<List<IApiKeyProvider>> _verifierProviders =
        new(() => Merge(BuildReflectionProviders(BotType.Verifier), static spec => spec.VerifyEnabled));

    private static List<IApiKeyProvider> BuildReflectionProviders(BotType? botType)
    {
        return [.. typeof(ApiProviderRegistry).Assembly
            .GetTypes()
            .Where(type =>
            {
                var attribute = type.GetCustomAttribute<ApiProviderAttribute>();
                if (attribute is null) return false;

                var enabled = botType switch
                {
                    BotType.Scraper => attribute.ScraperUse,
                    BotType.Verifier => attribute.VerificationUse,
                    _ => true
                };

                return enabled
                       && typeof(IApiKeyProvider).IsAssignableFrom(type)
                       && !type.IsInterface
                       && !type.IsAbstract;
            })
            .Select(type => (IApiKeyProvider)Activator.CreateInstance(type)!)];
    }

    private static List<IApiKeyProvider> Merge(
        List<IApiKeyProvider> reflectionProviders,
        Func<CatalogProviderSpec, bool> catalogFilter)
    {
        var seen = new HashSet<ApiTypeEnum>(reflectionProviders.Select(provider => provider.ApiType));
        var merged = new List<IApiKeyProvider>(reflectionProviders.Count + ApiCatalog.All.Count);

        merged.AddRange(reflectionProviders);

        foreach (var spec in ApiCatalog.All)
        {
            if (!catalogFilter(spec)) continue;
            if (!seen.Add(spec.ApiType)) continue;
            merged.Add(CatalogProviderFactory.Create(spec));
        }

        return merged;
    }

    /// <summary>
    /// Gets all providers (hand-written plus catalog).
    /// </summary>
    public static IReadOnlyList<IApiKeyProvider> Providers => _allProviders.Value;

    /// <summary>
    /// Gets providers that are enabled for scraper use.
    /// </summary>
    public static IReadOnlyList<IApiKeyProvider> ScraperProviders => _scraperProviders.Value;

    /// <summary>
    /// Gets providers that are enabled for verifier use.
    /// </summary>
    public static IReadOnlyList<IApiKeyProvider> VerifierProviders => _verifierProviders.Value;

    /// <summary>
    /// Gets providers for a specific bot type.
    /// </summary>
    public static IReadOnlyList<IApiKeyProvider> GetProvidersForBot(BotType botType)
    {
        return botType switch
        {
            BotType.Scraper => ScraperProviders,
            BotType.Verifier => VerifierProviders,
            _ => Providers
        };
    }
}

/// <summary>
/// Enumeration of bot types for provider filtering.
/// </summary>
public enum BotType
{
    Scraper,
    Verifier
}
