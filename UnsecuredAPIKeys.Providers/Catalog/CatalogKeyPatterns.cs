using System.Text.RegularExpressions;

namespace UnsecuredAPIKeys.Providers.Catalog;

/// <summary>
/// Builds scraper regexes for a catalog provider.
///
/// Detection strategy:
///  - A distinctive key prefix (e.g. <c>nvapi-</c>) is a strong, unambiguous signal.
///  - Everything else is anchored on the provider's documented env-var name so a
///    generic <c>sk-</c>-style key is never attributed to hundreds of providers.
///
/// Context patterns always place the captured credential in group 1 so the
/// scraper stores the key, not the surrounding assignment text.
/// </summary>
public static class CatalogKeyPatterns
{
    public static IReadOnlyList<string> Build(CatalogProviderSpec spec)
    {
        ArgumentNullException.ThrowIfNull(spec);

        var patterns = new List<string>();

        foreach (var prefix in spec.KeyPrefixes)
        {
            if (string.IsNullOrWhiteSpace(prefix)) continue;
            var escaped = Regex.Escape(prefix.Trim());
            // A prefix is distinctive enough to stand alone. No capture group is
            // used, so the scraper falls back to match.Value for these patterns.
            patterns.Add($@"\b{escaped}[A-Za-z0-9_\-]{{16,}}");
        }

        foreach (var env in spec.EnvVars)
        {
            if (string.IsNullOrWhiteSpace(env)) continue;
            var escaped = Regex.Escape(env.Trim());
            // Matches dotenv, YAML, JSON, shell and os.environ assignments:
            //   NVIDIA_API_KEY=nvapi-...
            //   NVIDIA_API_KEY: "nvapi-..."
            //   "NVIDIA_API_KEY": "nvapi-..."
            //   os.environ["NVIDIA_API_KEY"] = "nvapi-..."
            // Separators are limited to the same line so a documentation mention
            // ("NVIDIA_API_KEY:") never captures a value from a following line.
            // The final character must be key-like so a trailing sentence period
            // is never captured. Dots inside the key are allowed (Zhipu id.secret).
            patterns.Add(
                $@"(?i)\b{escaped}\b[\]\)""']*[ \t]*[:\-=][ \t]*[""']?(?<key>[A-Za-z0-9_\-\.]{{15,}}[A-Za-z0-9_\-])");
        }

        return patterns;
    }
}
