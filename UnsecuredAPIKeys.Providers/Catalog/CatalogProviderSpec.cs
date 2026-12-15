using UnsecuredAPIKeys.Data.Common;

namespace UnsecuredAPIKeys.Providers.Catalog;

/// <summary>
/// Wire protocol used by a catalog provider's inference endpoint.
/// </summary>
public enum CatalogProtocol
{
    /// <summary>OpenAI-compatible <c>/chat/completions</c> and <c>/models</c> endpoints.</summary>
    OpenAiCompatible,

    /// <summary>Anthropic-compatible <c>/messages</c> endpoint (x-api-key auth).</summary>
    AnthropicCompatible
}

/// <summary>
/// One verifiable credential family from the models.dev / OpenCode catalog.
/// Regional and plan variants that share the same API key are collapsed into one
/// spec; <see cref="BaseUrls"/> is tried in order until one proves the key.
/// </summary>
public sealed class CatalogProviderSpec
{
    /// <summary>Stable enum value generated for this credential family.</summary>
    public required ApiTypeEnum ApiType { get; init; }

    /// <summary>Primary models.dev provider id (e.g. "nvidia").</summary>
    public required string CatalogId { get; init; }

    /// <summary>Human-readable provider name (e.g. "Nvidia").</summary>
    public required string ProviderName { get; init; }

    /// <summary>Protocol used by every endpoint in <see cref="BaseUrls"/>.</summary>
    public required CatalogProtocol Protocol { get; init; }

    /// <summary>Environment variables that hold this provider's credential.</summary>
    public required IReadOnlyList<string> EnvVars { get; init; }

    /// <summary>Base URLs tried in order during verification.</summary>
    public required IReadOnlyList<string> BaseUrls { get; init; }

    /// <summary>Distinctive key prefixes, if the provider documents one.</summary>
    public IReadOnlyList<string> KeyPrefixes { get; init; } = [];

    /// <summary>Cheapest known chat-capable model IDs, used for the 1-token proof call.</summary>
    public IReadOnlyList<string> VerificationModels { get; init; } = [];

    /// <summary>Whether the scraper should detect this provider's keys.</summary>
    public bool ScrapeEnabled { get; init; } = true;

    /// <summary>Whether the verifier should prove this provider's keys.</summary>
    public bool VerifyEnabled { get; init; } = true;
}
