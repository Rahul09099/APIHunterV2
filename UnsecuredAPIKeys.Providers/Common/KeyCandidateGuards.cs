using System.Collections.Concurrent;
using System.Text.RegularExpressions;

namespace UnsecuredAPIKeys.Providers.Common;

/// <summary>
/// Guards that decide whether a regex hit is a real credential candidate.
/// These run both at scrape time (before a row is stored) and at verification
/// time (to retire junk that was stored before the guards existed).
/// </summary>
public static class KeyCandidateGuards
{
    // Provider patterns are fixed, so compile each one once. Verification runs
    // this on every key; recompiling ~680 regexes per key was measurable.
    private static readonly ConcurrentDictionary<string, Regex> RegexCache = new(StringComparer.Ordinal);

    private static Regex GetRegex(string pattern) =>
        RegexCache.GetOrAdd(pattern, static p => new Regex(
            p,
            RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(1)));

    // ENV assignment example, placeholder text, etc. A real key is random;
    // an all-caps *_API_KEY / *_TOKEN literal is documentation, not a secret.
    private static readonly Regex EnvVarName = new(
        @"^[A-Za-z][A-Za-z0-9_]*_(?:API_?KEY|KEY|TOKEN|SECRET|ACCESS_?KEY|SECRET_?KEY|CREDENTIALS?|PASSWORD)$",
        RegexOptions.Compiled | RegexOptions.CultureInvariant | RegexOptions.IgnoreCase,
        TimeSpan.FromSeconds(1));

    private static readonly Regex Placeholder = new(
        @"(?ix)(?:^<[^>]*>$|^\{[^}]*\}$|^\[[^\]]*\]$)" +
        @"|(?:your|replace|change|insert)[_-]?(?:api[_-]?)?(?:key|token|secret|credential)" +
        @"|(?:api[_-]?key|access[_-]?key|auth[_-]?token)[_-]?(?:here|goes[_-]?here)" +
        @"|(?:placeholder|redacted|changeme|change_me|replace_me|dummy|example[_-]?key|sample[_-]?key)" +
        @"|x{8,}",
        RegexOptions.Compiled | RegexOptions.CultureInvariant,
        TimeSpan.FromSeconds(1));

    /// <summary>True when the value is an env-var name, placeholder or obvious filler.</summary>
    public static bool LooksLikeJunk(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
            return true;

        var trimmed = value.Trim();

        if (trimmed.Length < 8)
            return true;

        if (EnvVarName.IsMatch(trimmed))
            return true;

        if (Placeholder.IsMatch(trimmed))
            return true;

        // "aaaaaaaa" / "00000000" style filler.
        var distinct = trimmed.Distinct().Count();
        if (trimmed.Length >= 12 && distinct <= 2)
            return true;

        return false;
    }

    /// <summary>
    /// True when the matched span is only a slice of a longer token
    /// (e.g. the trailing 32 chars of a 64-char key, a git SHA inside a URL,
    /// or the value part of a larger dotted token).
    /// </summary>
    public static bool IsEmbeddedInLargerToken(string content, int index, int length)
    {
        if (string.IsNullOrEmpty(content) || length <= 0 || index < 0 || index + length > content.Length)
            return false;

        if (index > 0 && IsTokenChar(content[index - 1]))
            return true;

        var end = index + length;
        if (end < content.Length)
        {
            var next = content[end];
            if (IsTokenChar(next) || next == '=')
                return true;

            // "abc.def" style: a dot followed by more token characters means the
            // captured value is a prefix of a longer dotted credential.
            if (next == '.' && end + 1 < content.Length && IsTokenChar(content[end + 1]))
                return true;
        }

        return false;
    }

    /// <summary>
    /// True when one of the provider's patterns captures the whole key string.
    /// Fragment matches (partial slices of a longer secret) do not count as
    /// ownership claims, so they can never trigger a verification call.
    /// </summary>
    public static bool ClaimsWholeKey(IEnumerable<string> patterns, string? key)
    {
        if (string.IsNullOrWhiteSpace(key) || key.Length < 8)
            return false;

        foreach (var pattern in patterns)
        {
            try
            {
                var match = GetRegex(pattern).Match(key);
                if (!match.Success)
                    continue;

                var captured = match.Groups.Count > 1 && match.Groups[1].Success
                    ? match.Groups[1].Value
                    : match.Value;

                if (string.Equals(captured, key, StringComparison.Ordinal))
                    return true;
            }
            catch (RegexMatchTimeoutException)
            {
                // Treat an unparseable/slow pattern as "no claim".
            }
            catch (ArgumentException)
            {
                // Treat an invalid pattern as "no claim".
            }
        }

        return false;
    }

    private static bool IsTokenChar(char c) =>
        char.IsLetterOrDigit(c) || c is '_' or '-' or '.' or '+' or '/';
}
