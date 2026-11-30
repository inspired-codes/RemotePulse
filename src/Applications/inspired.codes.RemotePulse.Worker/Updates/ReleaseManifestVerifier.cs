using System.Security.Cryptography;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using InspiredCodes.RemotePulse.Shared.Cryptography;

namespace InspiredCodes.RemotePulse.Worker.Updates;

/// <summary>
/// Outcome of verifying a signed Worker release manifest, signature(s), version ordering, and package zip.
/// </summary>
public sealed record ReleaseVerificationOutcome(
    bool Ok,
    string? Action,
    string? Version,
    string? InstalledVersion,
    string? Sha256,
    string? KeyId,
    string? Reason)
{
    public static ReleaseVerificationOutcome Update(string version, string installedVersion, string sha256, string keyId) =>
        new(Ok: true, Action: "update", Version: version, InstalledVersion: installedVersion, Sha256: sha256, KeyId: keyId, Reason: null);

    public static ReleaseVerificationOutcome UpToDate(string version, string installedVersion, string keyId) =>
        new(Ok: true, Action: "up-to-date", Version: version, InstalledVersion: installedVersion, Sha256: null, KeyId: keyId, Reason: null);

    public static ReleaseVerificationOutcome Fail(string reason) =>
        new(Ok: false, Action: null, Version: null, InstalledVersion: null, Sha256: null, KeyId: null, Reason: reason);
}

/// <summary>
/// Implements Track C release verification (§4.1–§4.3) in strict order:
/// 1. Verify SSHSIG signature(s) over exact manifest bytes before parsing JSON.
/// 2. Parse manifest strictly (size limit 16 KiB, duplicate keys rejected, strict schema).
/// 3. Enforce version monotonicity (newer updates; equal returns up-to-date or repairs with allowSameVersion; lower always refused).
/// 4. Verify downloaded package size and SHA-256 against the signed manifest's artifact entry for this OS.
/// </summary>
public static partial class ReleaseManifestVerifier
{
    public const int MaxManifestBytes = 16 * 1024;
    public const int ExpectedSchemaVersion = 1;
    public const string ExpectedProduct = "remotepulse-worker";

    private static readonly Dictionary<string, string> AllowedArtifactsByOs = new(StringComparer.Ordinal)
    {
        ["windows-x64"] = "RemotePulse-Worker-windows-x64.zip",
        ["linux-x64"] = "RemotePulse-Worker-linux-x64.zip"
    };

    private static readonly JsonSerializerOptions StrictJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow,
        AllowDuplicateProperties = false,
        MaxDepth = 16
    };

    public static ReleaseVerificationOutcome VerifyFiles(
        string manifestPath,
        string signaturePath,
        string? signature2Path,
        string packagePath,
        string osLabel,
        string installedVersion,
        IReadOnlyList<PinnedReleaseKey> pinnedKeys,
        bool allowSameVersion = false,
        string expectedNamespace = SshSigVerifier.DefaultReleaseNamespace)
    {
        if (string.IsNullOrWhiteSpace(osLabel) || !AllowedArtifactsByOs.ContainsKey(osLabel))
            return ReleaseVerificationOutcome.Fail($"Unsupported OS label '{osLabel}'.");

        if (!TryReadBoundedFile(manifestPath, MaxManifestBytes, "manifest", out byte[]? manifestBytes, out string? readErr))
            return ReleaseVerificationOutcome.Fail(readErr!);

        if (!TryReadBoundedFile(signaturePath, SshSigVerifier.MaxSignatureBytes, "signature", out byte[]? sig1Bytes, out readErr))
            return ReleaseVerificationOutcome.Fail(readErr!);

        byte[]? sig2Bytes = null;
        if (!string.IsNullOrWhiteSpace(signature2Path) && File.Exists(signature2Path))
        {
            if (!TryReadBoundedFile(signature2Path, SshSigVerifier.MaxSignatureBytes, "secondary signature", out sig2Bytes, out readErr))
                return ReleaseVerificationOutcome.Fail(readErr!);
        }

        // Step 1: Verify signature BEFORE parsing JSON (fail closed).
        SshSigVerificationResult sigResult = SshSigVerifier.Verify(manifestBytes!, sig1Bytes!, pinnedKeys, expectedNamespace);
        if (!sigResult.IsValid && sig2Bytes is not null)
        {
            sigResult = SshSigVerifier.Verify(manifestBytes!, sig2Bytes, pinnedKeys, expectedNamespace);
        }

        if (!sigResult.IsValid || string.IsNullOrEmpty(sigResult.KeyId))
            return ReleaseVerificationOutcome.Fail($"Signature verification failed: {sigResult.Error}");

        // Step 2: Parse and validate the signed manifest.
        if (!TryParseAndValidateManifest(manifestBytes!, out ParsedManifest? manifest, out string? manifestError))
            return ReleaseVerificationOutcome.Fail($"Invalid release manifest: {manifestError}");

        // Step 3: Version check (signature is already verified before answering 'up-to-date').
        if (!TryParseStrictSemVer(installedVersion, out SemVer installedSemVer))
            return ReleaseVerificationOutcome.Fail($"Installed Worker version '{installedVersion}' is not valid major.minor.patch.");

        int cmp = manifest!.SemVer.CompareTo(installedSemVer);
        if (cmp < 0)
            return ReleaseVerificationOutcome.Fail($"Downgrade refused: manifest version {manifest.Version} is older than installed {installedVersion}.");

        if (cmp == 0 && !allowSameVersion)
            return ReleaseVerificationOutcome.UpToDate(manifest.Version, installedVersion, sigResult.KeyId);

        // Step 4: Verify the downloaded package exists and matches size + SHA-256 in the signed manifest.
        if (!manifest.ArtifactsByOs.TryGetValue(osLabel, out ParsedArtifact? artifact))
            return ReleaseVerificationOutcome.Fail($"Release manifest has no artifact for OS '{osLabel}'.");

        if (string.IsNullOrWhiteSpace(packagePath) || !File.Exists(packagePath))
            return ReleaseVerificationOutcome.Fail($"Package file not found: '{packagePath}'.");

        FileInfo packageInfo = new(packagePath);
        if (packageInfo.Length != artifact.Size)
            return ReleaseVerificationOutcome.Fail($"Package size mismatch for {osLabel}: expected {artifact.Size} bytes, got {packageInfo.Length}.");

        string actualSha256;
        using (FileStream fs = File.OpenRead(packagePath))
        {
            byte[] hash = SHA256.HashData(fs);
            actualSha256 = Convert.ToHexStringLower(hash);
        }

        if (!CryptographicOperations.FixedTimeEquals(
                System.Text.Encoding.ASCII.GetBytes(actualSha256),
                System.Text.Encoding.ASCII.GetBytes(artifact.Sha256)))
        {
            return ReleaseVerificationOutcome.Fail($"Package SHA-256 mismatch for {osLabel}: expected {artifact.Sha256}, got {actualSha256}.");
        }

        return ReleaseVerificationOutcome.Update(manifest.Version, installedVersion, actualSha256, sigResult.KeyId);
    }

    internal static bool TryParseAndValidateManifest(
        byte[] manifestBytes,
        out ParsedManifest? parsed,
        out string? error)
    {
        parsed = null;
        error = null;

        if (manifestBytes.Length == 0 || manifestBytes.Length > MaxManifestBytes)
        {
            error = $"Manifest size must be between 1 and {MaxManifestBytes} bytes.";
            return false;
        }

        // Guard against duplicate keys anywhere in the JSON document (including inside unknown extra objects).
        if (!CheckNoDuplicateJsonKeys(manifestBytes, out error))
            return false;

        RawManifest? raw;
        try
        {
            raw = JsonSerializer.Deserialize<RawManifest>(manifestBytes, StrictJsonOptions);
        }
        catch (JsonException ex)
        {
            error = $"JSON parse error: {ex.Message}";
            return false;
        }

        if (raw is null)
        {
            error = "Manifest JSON deserialized to null.";
            return false;
        }

        if (raw.V != ExpectedSchemaVersion)
        {
            error = $"Unsupported manifest schema version '{raw.V}'; expected {ExpectedSchemaVersion}.";
            return false;
        }

        if (!string.Equals(raw.Product, ExpectedProduct, StringComparison.Ordinal))
        {
            error = $"Unexpected product '{raw.Product}'; expected '{ExpectedProduct}'.";
            return false;
        }

        if (string.IsNullOrEmpty(raw.Version) || !TryParseStrictSemVer(raw.Version, out SemVer semVer))
        {
            error = $"Version '{raw.Version}' must be strict major.minor.patch.";
            return false;
        }

        string expectedTag = $"worker-v{raw.Version}";
        if (!string.Equals(raw.Tag, expectedTag, StringComparison.Ordinal))
        {
            error = $"Tag '{raw.Tag}' does not match expected '{expectedTag}'.";
            return false;
        }

        if (string.IsNullOrEmpty(raw.Commit) || !Hex40Regex().IsMatch(raw.Commit))
        {
            error = "Manifest commit must be a 40-character hex SHA.";
            return false;
        }

        if (string.IsNullOrEmpty(raw.IssuedAt) ||
            !DateTimeOffset.TryParse(raw.IssuedAt, System.Globalization.CultureInfo.InvariantCulture,
                System.Globalization.DateTimeStyles.RoundtripKind, out _))
        {
            error = "Manifest issuedAt must be a valid ISO-8601 timestamp.";
            return false;
        }

        if (raw.Artifacts is null || raw.Artifacts.Count == 0)
        {
            error = "Manifest must list at least one artifact.";
            return false;
        }

        var byOs = new Dictionary<string, ParsedArtifact>(StringComparer.Ordinal);
        foreach (RawArtifact? item in raw.Artifacts)
        {
            if (item is null)
            {
                error = "Manifest contains a null artifact entry.";
                return false;
            }

            if (string.IsNullOrEmpty(item.Os) || !AllowedArtifactsByOs.TryGetValue(item.Os, out string? expectedFile))
            {
                error = $"Unsupported artifact OS '{item.Os}'.";
                return false;
            }

            if (byOs.ContainsKey(item.Os))
            {
                error = $"Duplicate artifact entry for OS '{item.Os}'.";
                return false;
            }

            if (!string.Equals(item.File, expectedFile, StringComparison.Ordinal))
            {
                error = $"Unexpected artifact filename '{item.File}' for '{item.Os}'; expected '{expectedFile}'.";
                return false;
            }

            if (item.Size is null || item.Size <= 0)
            {
                error = $"Artifact size for '{item.Os}' must be a positive integer.";
                return false;
            }

            if (string.IsNullOrEmpty(item.Sha256) || !Hex64Regex().IsMatch(item.Sha256))
            {
                error = $"Artifact sha256 for '{item.Os}' must be a 64-character hex digest.";
                return false;
            }

            byOs[item.Os] = new ParsedArtifact(item.Os, expectedFile, item.Size.Value, item.Sha256.ToLowerInvariant());
        }

        parsed = new ParsedManifest(raw.Version, semVer, raw.Tag!, raw.Commit.ToLowerInvariant(), byOs);
        return true;
    }

    private static bool CheckNoDuplicateJsonKeys(ReadOnlySpan<byte> utf8Json, out string? error)
    {
        error = null;
        try
        {
            var reader = new Utf8JsonReader(utf8Json, new JsonReaderOptions
            {
                AllowTrailingCommas = false,
                CommentHandling = JsonCommentHandling.Disallow,
                MaxDepth = 16
            });

            var objectKeyStack = new Stack<HashSet<string>>();
            while (reader.Read())
            {
                switch (reader.TokenType)
                {
                    case JsonTokenType.StartObject:
                        objectKeyStack.Push(new HashSet<string>(StringComparer.Ordinal));
                        break;
                    case JsonTokenType.EndObject:
                        if (objectKeyStack.Count > 0) objectKeyStack.Pop();
                        break;
                    case JsonTokenType.PropertyName:
                        string name = reader.GetString()!;
                        if (objectKeyStack.Count > 0 && !objectKeyStack.Peek().Add(name))
                        {
                            error = $"Duplicate JSON key '{name}'.";
                            return false;
                        }
                        break;
                }
            }
            return true;
        }
        catch (JsonException ex)
        {
            error = $"JSON parse error: {ex.Message}";
            return false;
        }
    }

    private static bool TryReadBoundedFile(string path, int maxBytes, string label, out byte[]? bytes, out string? error)
    {
        bytes = null;
        error = null;

        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
        {
            error = $"Missing {label} file: '{path}'.";
            return false;
        }

        FileInfo info = new(path);
        if (info.Length == 0)
        {
            error = $"{label} file is empty.";
            return false;
        }

        if (info.Length > maxBytes)
        {
            error = $"{label} file exceeds maximum size of {maxBytes} bytes.";
            return false;
        }

        bytes = File.ReadAllBytes(path);
        if (bytes.Length > maxBytes)
        {
            error = $"{label} file exceeds maximum size of {maxBytes} bytes.";
            bytes = null;
            return false;
        }

        return true;
    }

    internal static bool TryParseStrictSemVer(string? input, out SemVer semVer)
    {
        semVer = default;
        if (string.IsNullOrEmpty(input)) return false;

        Match m = StrictSemVerRegex().Match(input);
        if (!m.Success) return false;

        if (!int.TryParse(m.Groups[1].ValueSpan, out int major) ||
            !int.TryParse(m.Groups[2].ValueSpan, out int minor) ||
            !int.TryParse(m.Groups[3].ValueSpan, out int patch))
        {
            return false;
        }

        semVer = new SemVer(major, minor, patch);
        return true;
    }

    [GeneratedRegex(@"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$")]
    private static partial Regex StrictSemVerRegex();

    [GeneratedRegex(@"^[0-9a-fA-F]{40}$")]
    private static partial Regex Hex40Regex();

    [GeneratedRegex(@"^[0-9a-fA-F]{64}$")]
    private static partial Regex Hex64Regex();

    internal readonly record struct SemVer(int Major, int Minor, int Patch) : IComparable<SemVer>
    {
        public int CompareTo(SemVer other)
        {
            int c = Major.CompareTo(other.Major);
            if (c != 0) return c;
            c = Minor.CompareTo(other.Minor);
            if (c != 0) return c;
            return Patch.CompareTo(other.Patch);
        }
    }

    internal sealed record ParsedArtifact(string Os, string File, long Size, string Sha256);

    internal sealed record ParsedManifest(
        string Version,
        SemVer SemVer,
        string Tag,
        string Commit,
        Dictionary<string, ParsedArtifact> ArtifactsByOs);

    private sealed class RawManifest
    {
        [JsonPropertyName("v")]
        public int? V { get; set; }

        [JsonPropertyName("product")]
        public string? Product { get; set; }

        [JsonPropertyName("version")]
        public string? Version { get; set; }

        [JsonPropertyName("tag")]
        public string? Tag { get; set; }

        [JsonPropertyName("commit")]
        public string? Commit { get; set; }

        [JsonPropertyName("issuedAt")]
        public string? IssuedAt { get; set; }

        [JsonPropertyName("artifacts")]
        public List<RawArtifact?>? Artifacts { get; set; }
    }

    private sealed class RawArtifact
    {
        [JsonPropertyName("os")]
        public string? Os { get; set; }

        [JsonPropertyName("file")]
        public string? File { get; set; }

        [JsonPropertyName("size")]
        public long? Size { get; set; }

        [JsonPropertyName("sha256")]
        public string? Sha256 { get; set; }
    }
}
