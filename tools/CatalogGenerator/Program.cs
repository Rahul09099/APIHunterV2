using System.Globalization;
using System.Text;
using System.Text.Json;

// Generates the catalog-driven provider registry from a models.dev api.json snapshot.
//
// Usage: dotnet run --project tools/CatalogGenerator -- <api.json> [repoRoot]
//
// Outputs:
//   UnsecuredAPIKeys.Data/Common/CommonEnums.cs        (catalog enum block between markers)
//   UnsecuredAPIKeys.Providers/Catalog/ApiCatalog.g.cs (provider specs)
//   docs/provider-catalog-report.md                    (included / excluded inventory)

var jsonPath = args.Length > 0
    ? Path.GetFullPath(args[0])
    : Path.Combine(Path.GetTempPath(), "opencode", "models_dev_full.json");
var repoRoot = args.Length > 1 ? Path.GetFullPath(args[1]) : Directory.GetCurrentDirectory();

if (!File.Exists(jsonPath))
{
    Console.Error.WriteLine($"Catalog JSON not found: {jsonPath}");
    return 1;
}

var jsonBytes = File.ReadAllBytes(jsonPath);
using var doc = JsonDocument.Parse(jsonBytes);

// Environment variables already covered by a hand-written provider. A catalog
// group whose every env var is covered is skipped so bespoke verifiers keep owning it.
var coveredEnvVars = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase)
{
    ["OPENAI_API_KEY"] = "OpenAI",
    ["ANTHROPIC_API_KEY"] = "AnthropicClaude",
    ["GOOGLE_API_KEY"] = "GoogleAI",
    ["GOOGLE_GENERATIVE_AI_API_KEY"] = "GoogleAI",
    ["GEMINI_API_KEY"] = "GoogleAI",
    ["COHERE_API_KEY"] = "Cohere",
    ["HF_TOKEN"] = "HuggingFace",
    ["HUGGING_FACE_HUB_TOKEN"] = "HuggingFace",
    ["HUGGINGFACE_API_KEY"] = "HuggingFace",
    ["STABILITY_API_KEY"] = "StabilityAI",
    ["REPLICATE_API_TOKEN"] = "Replicate",
    ["REPLICATE_API_KEY"] = "Replicate",
    ["TOGETHER_API_KEY"] = "TogetherAI",
    ["DEEPSEEK_API_KEY"] = "DeepSeek",
    ["ELEVENLABS_API_KEY"] = "ElevenLabs",
    ["XAI_API_KEY"] = "XAI",
    ["FIREWORKS_API_KEY"] = "FireworksAI",
    ["GROQ_API_KEY"] = "Groq",
    ["MISTRAL_API_KEY"] = "MistralAI",
    ["OPENROUTER_API_KEY"] = "OpenRouter",
    ["PERPLEXITY_API_KEY"] = "Perplexity",
    ["CEREBRAS_API_KEY"] = "Cerebras",
    ["VOYAGE_API_KEY"] = "VoyageAI",
    ["AZURE_API_KEY"] = "AzureOpenAI",
    ["JINA_API_KEY"] = "JinaAI",
    ["UPSTAGE_API_KEY"] = "Upstage",
    ["SARVAM_API_KEY"] = "SarvamAI",
    ["AI21_API_KEY"] = "AI21Labs",
    ["AI21LABS_API_KEY"] = "AI21Labs",
    ["ASSEMBLYAI_API_KEY"] = "AssemblyAI",
    ["ASSEMBLY_AI_API_KEY"] = "AssemblyAI",
    ["DEEPGRAM_API_KEY"] = "Deepgram",
    ["LEONARDO_API_KEY"] = "LeonardoAI",
    ["FAL_KEY"] = "FalAI",
    ["FAL_API_KEY"] = "FalAI",
    ["RUNPOD_API_KEY"] = "RunPod",
    ["TAVILY_API_KEY"] = "Tavily",
    ["AWS_BEARER_TOKEN_BEDROCK"] = "AWSBedrock",
};

// Catalog entries whose SDK has a well-known default endpoint and therefore no
// explicit "api" field in models.dev.
var manualBaseUrls = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
{
    ["vercel"] = ["https://ai-gateway.vercel.sh/v1"],
    ["aihubmix"] = ["https://aihubmix.com/v1"],
    ["deepinfra"] = ["https://api.deepinfra.com/v1/openai"],
    ["venice"] = ["https://api.venice.ai/api/v1"],
};

// Distinctive key prefixes (prefix-based detection is safe for these only).
// Conservative on purpose: only prefixes documented by the provider / observed in
// the wild. Everything else relies on env-var-context detection.
var keyPrefixes = new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
{
    ["nvidia"] = ["nvapi-"],
};

var entries = new List<ProviderEntry>();
foreach (var prop in doc.RootElement.EnumerateObject())
{
    var value = prop.Value;
    var id = value.TryGetProperty("id", out var idProp) ? idProp.GetString() ?? prop.Name : prop.Name;
    var name = value.TryGetProperty("name", out var nameProp) ? nameProp.GetString() ?? id : id;
    var npm = value.TryGetProperty("npm", out var npmProp) ? npmProp.GetString() : null;

    var env = new List<string>();
    if (value.TryGetProperty("env", out var envProp) && envProp.ValueKind == JsonValueKind.Array)
    {
        foreach (var item in envProp.EnumerateArray())
        {
            var envName = item.GetString();
            if (!string.IsNullOrWhiteSpace(envName))
            {
                env.Add(envName.Trim());
            }
        }
    }

    var urls = new List<string>();
    if (value.TryGetProperty("api", out var apiProp) && apiProp.ValueKind == JsonValueKind.String)
    {
        var api = apiProp.GetString();
        if (!string.IsNullOrWhiteSpace(api) && !api.Contains("${", StringComparison.Ordinal))
        {
            urls.Add(api.Trim());
        }
    }

    var models = new List<CatalogModel>();
    if (value.TryGetProperty("models", out var modelsProp) && modelsProp.ValueKind == JsonValueKind.Object)
    {
        foreach (var modelProp in modelsProp.EnumerateObject())
        {
            var m = modelProp.Value;
            var modelId = m.TryGetProperty("id", out var mid) && mid.ValueKind == JsonValueKind.String
                ? mid.GetString() ?? modelProp.Name
                : modelProp.Name;
            var type = m.TryGetProperty("type", out var typeProp) && typeProp.ValueKind == JsonValueKind.String
                ? typeProp.GetString() ?? "text"
                : "text";
            var status = m.TryGetProperty("status", out var statusProp) && statusProp.ValueKind == JsonValueKind.String
                ? statusProp.GetString()
                : null;

            double? cost = null;
            if (m.TryGetProperty("cost", out var costProp) && costProp.ValueKind == JsonValueKind.Object
                && costProp.TryGetProperty("input", out var inputProp))
            {
                if (inputProp.ValueKind == JsonValueKind.Number && inputProp.TryGetDouble(out var d)) cost = d;
                else if (inputProp.ValueKind == JsonValueKind.String && double.TryParse(inputProp.GetString(), NumberStyles.Float, CultureInfo.InvariantCulture, out d)) cost = d;
            }

            long context = 0;
            if (m.TryGetProperty("limit", out var limitProp) && limitProp.ValueKind == JsonValueKind.Object
                && limitProp.TryGetProperty("context", out var ctxProp) && ctxProp.ValueKind == JsonValueKind.Number
                && ctxProp.TryGetInt64(out var ctx))
            {
                context = ctx;
            }

            var inputText = true;
            var outputText = true;
            if (m.TryGetProperty("modalities", out var modProp) && modProp.ValueKind == JsonValueKind.Object)
            {
                if (modProp.TryGetProperty("input", out var inProp) && inProp.ValueKind == JsonValueKind.Array)
                    inputText = inProp.EnumerateArray().Any(e => e.ValueKind == JsonValueKind.String && e.GetString() == "text");
                if (modProp.TryGetProperty("output", out var outProp) && outProp.ValueKind == JsonValueKind.Array)
                    outputText = outProp.EnumerateArray().Any(e => e.ValueKind == JsonValueKind.String && e.GetString() == "text");
            }

            models.Add(new CatalogModel(modelId, type, status, cost, context, inputText, outputText));
        }
    }

    entries.Add(new ProviderEntry(id, name, env, npm ?? string.Empty, urls, models));
}

static string? SkipReason(ProviderEntry groupPrimary, IReadOnlyList<ProviderEntry> group, IReadOnlyDictionary<string, string> covered)
{
    if (group.Count == 0 || group[0].Env.Count == 0) return "no API key env var";

    var envs = group[0].Env;
    foreach (var env in envs)
    {
        if (env.Equals("GITLAB_TOKEN", StringComparison.OrdinalIgnoreCase) ||
            env.Equals("COPILOT_GITHUB_TOKEN", StringComparison.OrdinalIgnoreCase) ||
            env.Equals("LMSTUDIO_API_KEY", StringComparison.OrdinalIgnoreCase) ||
            env.Equals("AICORE_SERVICE_KEY", StringComparison.OrdinalIgnoreCase))
        {
            return "non-key / OAuth / local endpoint";
        }

        if (env.StartsWith("AWS_", StringComparison.OrdinalIgnoreCase)) return "AWS IAM credentials (handled by AWSIAM/AWSBedrock)";
        if (env.StartsWith("AZURE_", StringComparison.OrdinalIgnoreCase)) return "Azure resource/endpoint context required";
        if (env.StartsWith("GOOGLE_VERTEX_", StringComparison.OrdinalIgnoreCase)) return "Vertex service-account credentials";

        if (env.Contains("ACCOUNT_ID", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("RESOURCE_NAME", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("PROJECT_ID", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("GATEWAY_ID", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("SERVICE_KEY", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("APPLICATION_CREDENTIALS", StringComparison.OrdinalIgnoreCase) ||
            env.Contains("SNOWFLAKE_ACCOUNT", StringComparison.OrdinalIgnoreCase) ||
            env.EndsWith("_HOST", StringComparison.OrdinalIgnoreCase) ||
            env.EndsWith("_REGION", StringComparison.OrdinalIgnoreCase) ||
            env.EndsWith("_LOCATION", StringComparison.OrdinalIgnoreCase))
        {
            return "extra account/host/project context required";
        }
    }

    if (envs.All(covered.ContainsKey)) return $"already covered by {covered[envs[0]]}";
    if (covered.ContainsKey(envs[0])) return $"already covered by {covered[envs[0]]}";

    return null;
}

var groups = entries
    .GroupBy(e => string.Join(",", e.Env.OrderBy(x => x, StringComparer.OrdinalIgnoreCase)))
    .ToList();

var plans = new List<GroupPlan>();
var skipped = new List<(string EnvKey, string Ids, string Reason)>();

foreach (var group in groups)
{
    var items = group.ToList();
    var ordered = items
        .OrderBy(EntryPriority)
        .ThenBy(e => e.Id, StringComparer.OrdinalIgnoreCase)
        .ToList();
    var primary = ordered[0];

    var reason = SkipReason(primary, items, coveredEnvVars);
    if (reason is not null)
    {
        skipped.Add((group.Key, string.Join("|", items.Select(e => e.Id)), reason));
        continue;
    }

    var urls = new List<string>();
    foreach (var entry in ordered)
    {
        if (entry.ApiUrls.Count > 0) urls.AddRange(entry.ApiUrls);
        else if (manualBaseUrls.TryGetValue(entry.Id, out var manual)) urls.AddRange(manual);
    }
    urls = urls
        .Where(u => !string.IsNullOrWhiteSpace(u))
        .Select(u => u.TrimEnd('/'))
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .ToList();

    // Verification runs from the deployed server, so a loopback or RFC1918 base
    // URL (local llama.cpp / LM Studio / self-hosted desktop gateways) can never
    // prove a key and must not be advertised as a verifiable provider.
    urls = urls.Where(IsPubliclyRoutable).ToList();

    if (urls.Count == 0)
    {
        skipped.Add((group.Key, string.Join("|", items.Select(e => e.Id)), "no publicly reachable base URL"));
        continue;
    }

    var protocols = items
        .Select(e => e.Npm)
        .Where(n => !string.IsNullOrWhiteSpace(n))
        .ToList();
    var protocol = protocols.Any(n => n.StartsWith("@ai-sdk/anthropic", StringComparison.OrdinalIgnoreCase))
        ? CatalogProtocol.AnthropicCompatible
        : CatalogProtocol.OpenAiCompatible;

    var models = new List<string>();
    foreach (var entry in ordered)
    {
        models.AddRange(PickModels(entry.Models));
    }
    models = models
        .Distinct(StringComparer.OrdinalIgnoreCase)
        .Take(4)
        .ToList();

    var prefixes = new List<string>();
    foreach (var entry in ordered)
    {
        if (keyPrefixes.TryGetValue(entry.Id, out var p)) prefixes.AddRange(p);
    }
    prefixes = prefixes.Distinct(StringComparer.OrdinalIgnoreCase).ToList();

    var displayName = CleanName(primary.Name);
    var catalogId = primary.Id;

    plans.Add(new GroupPlan(
        CatalogId: catalogId,
        ProviderName: displayName,
        Protocol: protocol,
        EnvVars: items[0].Env.Select(e => e.ToUpperInvariant()).Distinct(StringComparer.OrdinalIgnoreCase).ToList(),
        BaseUrls: urls,
        KeyPrefixes: prefixes,
        VerificationModels: models,
        SourceIds: items.Select(e => e.Id).ToList(),
        EnumName: "Catalog" + PascalCase(catalogId)));
}

// Make enum member names unique and derive stable values from the catalog id so
// DB rows do not get remapped when the catalog is refreshed.
var usedEnumNames = new HashSet<string>(StringComparer.Ordinal);
var usedValues = new HashSet<int>();
foreach (var plan in plans.OrderBy(p => p.CatalogId, StringComparer.Ordinal))
{
    var enumName = plan.EnumName;
    var suffix = 2;
    while (!usedEnumNames.Add(enumName))
    {
        enumName = plan.EnumName + "_" + suffix++;
    }
    plan.EnumName = enumName;

    var value = 10_000 + (int)(Fnv1a(plan.CatalogId) % 1_000_000);
    while (!usedValues.Add(value)) value++;
    plan.EnumValue = value;
}

plans = plans.OrderBy(p => p.CatalogId, StringComparer.Ordinal).ToList();

WriteEnumBlock(Path.Combine(repoRoot, "UnsecuredAPIKeys.Data", "Common", "CommonEnums.cs"), plans);
WriteCatalogFile(Path.Combine(repoRoot, "UnsecuredAPIKeys.Providers", "Catalog", "ApiCatalog.g.cs"), plans);
WriteReport(Path.Combine(repoRoot, "docs", "provider-catalog-report.md"), entries, plans, skipped, coveredEnvVars);

Console.WriteLine($"catalog entries: {entries.Count}");
Console.WriteLine($"env groups: {groups.Count}");
Console.WriteLine($"included catalog providers: {plans.Count}");
Console.WriteLine($"skipped groups: {skipped.Count}");
Console.WriteLine($"openai-compatible: {plans.Count(p => p.Protocol == CatalogProtocol.OpenAiCompatible)}");
Console.WriteLine($"anthropic-compatible: {plans.Count(p => p.Protocol == CatalogProtocol.AnthropicCompatible)}");
return 0;

static int EntryPriority(ProviderEntry e)
{
    var penalty = 0;
    var id = e.Id;
    var name = e.Name;

    if (id.Contains("-cn", StringComparison.OrdinalIgnoreCase) || name.Contains("(China)", StringComparison.OrdinalIgnoreCase))
        penalty += 100;
    if (id.Contains("coding-plan", StringComparison.OrdinalIgnoreCase)) penalty += 50;
    if (id.Contains("token-plan", StringComparison.OrdinalIgnoreCase)) penalty += 50;
    if (id.Contains("step-plan", StringComparison.OrdinalIgnoreCase)) penalty += 50;
    if (id.Contains("providers", StringComparison.OrdinalIgnoreCase)) penalty += 20;
    if (id.Contains("-agent", StringComparison.OrdinalIgnoreCase)) penalty += 20;
    if (id.Contains("-go", StringComparison.OrdinalIgnoreCase)) penalty += 10;

    return penalty * 1000 + id.Length;
}

static bool IsPubliclyRoutable(string url)
{
    if (!Uri.TryCreate(url, UriKind.Absolute, out var uri)) return false;
    if (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp) return false;

    var host = uri.Host;
    if (host.Equals("localhost", StringComparison.OrdinalIgnoreCase)) return false;
    if (host.EndsWith(".localhost", StringComparison.OrdinalIgnoreCase)) return false;
    if (host.EndsWith(".local", StringComparison.OrdinalIgnoreCase)) return false;

    if (System.Net.IPAddress.TryParse(host, out var ip))
    {
        if (System.Net.IPAddress.IsLoopback(ip)) return false;
        var bytes = ip.GetAddressBytes();
        if (bytes.Length == 4)
        {
            if (bytes[0] is 0 or 10 or 127) return false;
            if (bytes[0] == 169 && bytes[1] == 254) return false;
            if (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31) return false;
            if (bytes[0] == 192 && bytes[1] == 168) return false;
        }
    }

    return true;
}

static string CleanName(string name)
{
    var idx = name.IndexOf('(');
    if (idx > 0) name = name[..idx];
    return name.Trim();
}

static string PascalCase(string id)
{
    var sb = new StringBuilder();
    foreach (var segment in id.Split(['-', '_', '.', ' '], StringSplitOptions.RemoveEmptyEntries))
    {
        if (segment.Length == 0) continue;
        sb.Append(char.ToUpperInvariant(segment[0]));
        if (segment.Length > 1) sb.Append(segment.AsSpan(1));
    }
    var result = sb.ToString();
    return result.Length == 0 ? "Provider" : result;
}

static string Literal(string value) =>
    "\"" + value.Replace("\\", "\\\\").Replace("\"", "\\\"") + "\"";

static uint Fnv1a(string value)
{
    unchecked
    {
        var hash = 2166136261u;
        foreach (var c in value)
        {
            hash ^= c;
            hash *= 16777619u;
        }
        return hash;
    }
}

static List<string> PickModels(IReadOnlyList<CatalogModel> models)
{
    if (models.Count == 0) return [];

    var unique = models
        .GroupBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
        .Select(g => g.First())
        .ToList();

    var text = unique
        .Where(m => m.Type.Equals("text", StringComparison.OrdinalIgnoreCase) && m.OutputText && m.InputText)
        .ToList();
    if (text.Count == 0) text = unique.Where(m => m.Type.Equals("text", StringComparison.OrdinalIgnoreCase)).ToList();
    if (text.Count == 0) return [];

    var active = text.Where(m => !string.Equals(m.Status, "deprecated", StringComparison.OrdinalIgnoreCase)).ToList();
    var pool = active.Count > 0 ? active : text;

    return pool
        .OrderBy(m => m.Cost ?? double.MaxValue)
        .ThenByDescending(m => m.Context)
        .ThenBy(m => m.Id, StringComparer.OrdinalIgnoreCase)
        .Take(4)
        .Select(m => m.Id)
        .ToList();
}

static void WriteEnumBlock(string path, List<GroupPlan> plans)
{
    const string begin = "// <catalog-enum-begin>";
    const string end = "// <catalog-enum-end>";

    var text = File.ReadAllText(path);
    var newline = text.Contains("\r\n", StringComparison.Ordinal) ? "\r\n" : "\n";
    var startIdx = text.IndexOf(begin, StringComparison.Ordinal);
    var endIdx = text.IndexOf(end, StringComparison.Ordinal);
    if (startIdx < 0 || endIdx < 0 || endIdx < startIdx)
    {
        throw new InvalidOperationException($"Enum markers not found in {path}");
    }

    var lineStart = text.LastIndexOf('\n', startIdx) + 1;
    var indent = text[lineStart..startIdx];
    if (string.IsNullOrWhiteSpace(indent)) indent = "        ";

    var block = new StringBuilder();
    block.Append(begin).Append(newline);
    block.Append(indent).Append("// Generated by tools/CatalogGenerator from the models.dev provider catalog.").Append(newline);
    block.Append(indent).Append("// Values are content-derived; do not renumber or edit by hand.").Append(newline);
    foreach (var plan in plans)
    {
        block.Append(indent).Append(plan.EnumName).Append(" = ").Append(plan.EnumValue).Append(',').Append(newline);
    }
    block.Append(indent).Append(end);

    var updated = text[..startIdx] + block + text[(endIdx + end.Length)..];
    File.WriteAllText(path, updated);
    Console.WriteLine($"wrote enum block ({plans.Count} members): {path}");
}

static void WriteCatalogFile(string path, List<GroupPlan> plans)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);

    var sb = new StringBuilder();
    sb.Append("""
// <auto-generated>
// Generated by tools/CatalogGenerator from models.dev/api.json.
// Do not edit by hand. Re-run:
//   dotnet run --project tools/CatalogGenerator -- <api.json> <repoRoot>
// </auto-generated>
using UnsecuredAPIKeys.Data.Common;

namespace UnsecuredAPIKeys.Providers.Catalog;

public static partial class ApiCatalog
{
    /// <summary>Providers generated from the models.dev / OpenCode catalog.</summary>
    public static readonly IReadOnlyList<CatalogProviderSpec> Providers =
    [

""");

    foreach (var plan in plans)
    {
        sb.Append("        new CatalogProviderSpec\n");
        sb.Append("        {\n");
        sb.Append("            ApiType = ApiTypeEnum.").Append(plan.EnumName).Append(",\n");
        sb.Append("            CatalogId = ").Append(Literal(plan.CatalogId)).Append(",\n");
        sb.Append("            ProviderName = ").Append(Literal(plan.ProviderName)).Append(",\n");
        sb.Append("            Protocol = CatalogProtocol.").Append(plan.Protocol).Append(",\n");
        sb.Append("            EnvVars = [").Append(string.Join(", ", plan.EnvVars.Select(Literal))).Append("],\n");
        sb.Append("            BaseUrls = [").Append(string.Join(", ", plan.BaseUrls.Select(Literal))).Append("],\n");
        if (plan.KeyPrefixes.Count > 0)
        {
            sb.Append("            KeyPrefixes = [").Append(string.Join(", ", plan.KeyPrefixes.Select(Literal))).Append("],\n");
        }
        if (plan.VerificationModels.Count > 0)
        {
            sb.Append("            VerificationModels = [").Append(string.Join(", ", plan.VerificationModels.Select(Literal))).Append("],\n");
        }
        sb.Append("        },\n");
    }

    sb.Append("""
    ];
}

""");

    File.WriteAllText(path, sb.ToString());
    Console.WriteLine($"wrote catalog ({plans.Count} specs): {path}");
}

static void WriteReport(
    string path,
    List<ProviderEntry> entries,
    List<GroupPlan> plans,
    List<(string EnvKey, string Ids, string Reason)> skipped,
    Dictionary<string, string> covered)
{
    Directory.CreateDirectory(Path.GetDirectoryName(path)!);
    var sb = new StringBuilder();
    var includedIds = plans.SelectMany(p => p.SourceIds).ToHashSet(StringComparer.OrdinalIgnoreCase);

    sb.AppendLine("# Provider Catalog Report");
    sb.AppendLine();
    sb.AppendLine("Generated by `tools/CatalogGenerator` from the `models.dev` (`https://models.dev/api.json`) snapshot.");
    sb.AppendLine("Do not edit by hand; refresh the snapshot and re-run the generator.");
    sb.AppendLine();
    sb.AppendLine("## Summary");
    sb.AppendLine();
    sb.AppendLine($"- Catalog entries: **{entries.Count}**");
    sb.AppendLine($"- Catalog providers generated (scraper + verifier): **{plans.Count}**");
    sb.AppendLine($"  - OpenAI-compatible: **{plans.Count(p => p.Protocol == CatalogProtocol.OpenAiCompatible)}**");
    sb.AppendLine($"  - Anthropic-compatible: **{plans.Count(p => p.Protocol == CatalogProtocol.AnthropicCompatible)}**");
    sb.AppendLine($"- Groups excluded from key-only verification: **{skipped.Count}**");
    sb.AppendLine($"- Catalog entries covered by existing bespoke providers: **{entries.Count(e => e.Env.Count > 0 && e.Env.All(covered.ContainsKey))}**");
    sb.AppendLine();
    sb.AppendLine("## Included providers");
    sb.AppendLine();
    sb.AppendLine("| Catalog ID | Enum | Display name | Protocol | Env vars | Base URLs (tried in order) | Verification models | Source catalog IDs |");
    sb.AppendLine("|---|---|---|---|---|---|---|---|");
    foreach (var plan in plans)
    {
        sb.AppendLine("| " + string.Join(" | ", new[]
        {
            plan.CatalogId,
            plan.EnumName,
            plan.ProviderName,
            plan.Protocol.ToString(),
            string.Join(", ", plan.EnvVars),
            string.Join("<br>", plan.BaseUrls),
            string.Join(", ", plan.VerificationModels),
            string.Join(", ", plan.SourceIds),
        }) + " |");
    }
    sb.AppendLine();
    sb.AppendLine("## Excluded groups");
    sb.AppendLine();
    sb.AppendLine("| Env vars | Catalog IDs | Reason |");
    sb.AppendLine("|---|---|---|");
    foreach (var (envKey, ids, reason) in skipped.OrderBy(s => s.EnvKey, StringComparer.OrdinalIgnoreCase))
    {
        sb.AppendLine($"| {envKey.Replace("|", "/")} | {ids.Replace("|", ", ")} | {reason} |");
    }
    sb.AppendLine();
    sb.AppendLine("Excluded entries keep their models in `models.dev`, but they are not key-only verifiable");
    sb.AppendLine("(they need account/host/project IDs or non-API-key credentials), are local runtimes, or are");
    sb.AppendLine("already covered by a hand-written provider with a stronger bespoke verifier.");
    sb.AppendLine();

    File.WriteAllText(path, sb.ToString());
    Console.WriteLine($"wrote report: {path}");
}

sealed record CatalogModel(string Id, string Type, string? Status, double? Cost, long Context, bool InputText, bool OutputText);

sealed record ProviderEntry(string Id, string Name, List<string> Env, string Npm, List<string> ApiUrls, List<CatalogModel> Models);

sealed class GroupPlan
{
    public GroupPlan(string CatalogId, string ProviderName, CatalogProtocol Protocol, List<string> EnvVars,
        List<string> BaseUrls, List<string> KeyPrefixes, List<string> VerificationModels, List<string> SourceIds, string EnumName)
    {
        this.CatalogId = CatalogId;
        this.ProviderName = ProviderName;
        this.Protocol = Protocol;
        this.EnvVars = EnvVars;
        this.BaseUrls = BaseUrls;
        this.KeyPrefixes = KeyPrefixes;
        this.VerificationModels = VerificationModels;
        this.SourceIds = SourceIds;
        this.EnumName = EnumName;
    }

    public string CatalogId { get; }
    public string ProviderName { get; }
    public CatalogProtocol Protocol { get; }
    public List<string> EnvVars { get; }
    public List<string> BaseUrls { get; }
    public List<string> KeyPrefixes { get; }
    public List<string> VerificationModels { get; }
    public List<string> SourceIds { get; }
    public string EnumName { get; set; }
    public int EnumValue { get; set; }
}

enum CatalogProtocol
{
    OpenAiCompatible,
    AnthropicCompatible,
}
