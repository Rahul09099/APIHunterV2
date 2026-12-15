using System.Text.RegularExpressions;
using UnsecuredAPIKeys.Providers;
using UnsecuredAPIKeys.Providers.Catalog;

// Smoke tests for the generated models.dev catalog.
// Run: dotnet run --project tools/CatalogSmokeTest

var failures = new List<string>();
void Check(bool condition, string message)
{
    if (!condition) failures.Add(message);
}

var specs = ApiCatalog.All;

// --- catalog invariants -----------------------------------------------------
Check(specs.Count >= 250, $"expected at least 250 catalog providers, found {specs.Count}");
Check(specs.Select(s => s.ApiType).Distinct().Count() == specs.Count, "duplicate ApiType values");
Check(
    specs.Select(s => s.CatalogId).Distinct(StringComparer.OrdinalIgnoreCase).Count() == specs.Count,
    "duplicate CatalogId values");
Check(specs.All(s => !string.IsNullOrWhiteSpace(s.ProviderName)), "spec with empty display name");
Check(specs.All(s => s.EnvVars.Count > 0 && s.EnvVars.All(e => !string.IsNullOrWhiteSpace(e))), "spec with empty env var");
Check(specs.All(s => s.BaseUrls.Count > 0), "spec with no base URL");
Check(
    specs.SelectMany(s => s.BaseUrls).All(u => Uri.TryCreate(u, UriKind.Absolute, out var uri) && uri.Scheme == Uri.UriSchemeHttps),
    "spec with a non-absolute or non-HTTPS base URL");
Check(
    specs.SelectMany(s => s.BaseUrls).All(u => !u.Contains("localhost", StringComparison.OrdinalIgnoreCase)
                                                 && !u.Contains("127.0.0.1", StringComparison.Ordinal)
                                                 && !u.Contains("0.0.0.0", StringComparison.Ordinal)),
    "spec with a loopback base URL");

var envOwners = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
foreach (var spec in specs)
{
    foreach (var env in spec.EnvVars)
    {
        Check(
            !envOwners.TryGetValue(env, out var owner),
            $"env var {env} is claimed by both {owner} and {spec.CatalogId}");
        envOwners[env] = spec.CatalogId;
    }
}

var distinctEnvCount = specs.SelectMany(s => s.EnvVars).Distinct(StringComparer.OrdinalIgnoreCase).Count();
Check(ApiCatalog.SeedQueries.Count == distinctEnvCount, "seed query list does not match distinct env vars");
Check(
    ApiCatalog.SeedQueries.Distinct(StringComparer.OrdinalIgnoreCase).Count() == ApiCatalog.SeedQueries.Count,
    "seed query list contains duplicates");

// --- lookups ----------------------------------------------------------------
foreach (var spec in specs)
{
    Check(ApiCatalog.IsCatalogProvider(spec.ApiType), $"{spec.CatalogId}: enum value is not recognized as catalog");
    Check(ApiCatalog.TryGetByApiType(spec.ApiType, out var byType) && byType.CatalogId == spec.CatalogId,
        $"{spec.CatalogId}: lookup by ApiType failed");
    Check(ApiCatalog.TryGetByCatalogId(spec.CatalogId, out var byId) && byId.ApiType == spec.ApiType,
        $"{spec.CatalogId}: lookup by CatalogId failed");
    Check(ApiCatalog.GetDisplayName(spec.ApiType) == spec.ProviderName,
        $"{spec.CatalogId}: display name mismatch");

    foreach (var env in spec.EnvVars)
    {
        Check(ApiCatalog.TryResolveEnvQuery(env, out var resolved) && resolved == spec.ApiType,
            $"{spec.CatalogId}: seed query {env} does not resolve back to the provider");
    }
}

// --- regex compilation and extraction ---------------------------------------
const string sampleValue = "abc123def456ghi789jkl0987654321";
const string dottedValue = "0123456789abcdef.0123456789abcdef";

foreach (var spec in specs)
{
    var provider = CatalogProviderFactory.Create(spec);
    Check(provider.ApiType == spec.ApiType, $"{spec.CatalogId}: factory returned wrong ApiType");
    Check(provider.ProviderName == spec.ProviderName, $"{spec.CatalogId}: factory returned wrong name");

    var patterns = provider.RegexPatterns.ToList();
    Check(patterns.Count > 0, $"{spec.CatalogId}: provider exposes no regex patterns");

    var compiled = new List<Regex>();
    foreach (var pattern in patterns)
    {
        try
        {
            compiled.Add(new Regex(pattern, RegexOptions.Compiled | RegexOptions.IgnoreCase, TimeSpan.FromSeconds(2)));
        }
        catch (Exception ex)
        {
            failures.Add($"{spec.CatalogId}: invalid regex '{pattern}': {ex.Message}");
        }
    }

    if (compiled.Count != patterns.Count)
    {
        continue;
    }

    foreach (var env in spec.EnvVars)
    {
        var samples = new[]
        {
            $"{env}={sampleValue}",
            $"{env} = \"{sampleValue}\"",
            $"\"{env}\": \"{sampleValue}\"",
            $"os.environ[\"{env}\"] = \"{sampleValue}\"",
            $"{env}: {sampleValue}",
            $"  {env}='{sampleValue}'",
            $"export {env}={sampleValue}",
        };

        foreach (var sample in samples)
        {
            var extracted = Extract(compiled, sample);
            if (compiled.Any(r => r.GetGroupNames().Length > 1))
            {
                Check(extracted == sampleValue, $"{spec.CatalogId}: '{sample}' extracted '{extracted ?? "<none>"}'");
            }
            else
            {
                // Prefix-only provider: env assignment samples are not its trigger.
                Check(extracted is null || extracted == sampleValue,
                    $"{spec.CatalogId}: '{sample}' extracted '{extracted}'");
            }
        }

        // A trailing sentence period must not become part of the key.
        var trailingDot = Extract(compiled, $"{env}={sampleValue}.");
        Check(trailingDot is null || trailingDot == sampleValue,
            $"{spec.CatalogId}: trailing punctuation captured as '{trailingDot}'");

        // Documentation mentions must not pull a value from the following line.
        var crossLine = Extract(compiled, $"{env}:\n  {sampleValue}");
        Check(crossLine is null, $"{spec.CatalogId}: cross-line value captured as '{crossLine}'");

        // Zhipu-style keys contain a dot; it must survive extraction.
        var dotted = Extract(compiled, $"{env}={dottedValue}");
        if (spec.EnvVars.Count == 1 && spec.KeyPrefixes.Count == 0)
        {
            Check(dotted == dottedValue, $"{spec.CatalogId}: dotted key extracted as '{dotted ?? "<none>"}'");
        }
    }

    // Prefix-detection providers must still match their prefix outside an assignment.
    foreach (var prefix in spec.KeyPrefixes)
    {
        var prefixed = prefix + sampleValue;
        var extracted = Extract(compiled, $"some text {prefixed} more text");
        Check(extracted == prefixed, $"{spec.CatalogId}: prefix '{prefix}' extracted '{extracted ?? "<none>"}'");
    }
}

if (failures.Count > 0)
{
    Console.Error.WriteLine($"catalog smoke test FAILED with {failures.Count} issue(s):");
    foreach (var failure in failures.Take(50))
    {
        Console.Error.WriteLine("  - " + failure);
    }

    return 1;
}

Console.WriteLine($"catalog smoke test passed: {specs.Count} providers, {distinctEnvCount} env vars, " +
                  $"{specs.Count(s => s.Protocol == CatalogProtocol.AnthropicCompatible)} anthropic-compatible, " +
                  $"{specs.Sum(s => s.BaseUrls.Count)} base URLs.");
return 0;

static string? Extract(List<Regex> patterns, string content)
{
    foreach (var regex in patterns)
    {
        Match match;
        try
        {
            match = regex.Match(content);
        }
        catch (RegexMatchTimeoutException)
        {
            continue;
        }

        if (!match.Success)
        {
            continue;
        }

        var value = match.Groups.Count > 1 ? match.Groups[1].Value : match.Value;
        if (!string.IsNullOrWhiteSpace(value))
        {
            return value.Trim();
        }
    }

    return null;
}
