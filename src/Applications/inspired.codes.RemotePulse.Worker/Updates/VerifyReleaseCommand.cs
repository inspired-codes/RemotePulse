using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Serialization;
using InspiredCodes.RemotePulse.Shared.Cryptography;

namespace InspiredCodes.RemotePulse.Worker.Updates;

/// <summary>
/// CLI handler for <c>RemotePulse.Worker --verify-release</c>.
/// Writes a single JSON line to stdout and returns 0 only when all checks pass.
/// </summary>
public static class VerifyReleaseCommand
{
    private static readonly JsonSerializerOptions OutputJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping,
        WriteIndented = false
    };

    public static int Run(
        string[] args,
        string installedVersion,
        IReadOnlyList<PinnedReleaseKey> pinnedKeys,
        TextWriter output)
    {
        string? manifestPath = null;
        string? signaturePath = null;
        string? signature2Path = null;
        string? packagePath = null;
        string? osLabel = null;
        bool allowSameVersion = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--manifest" when i + 1 < args.Length:
                    manifestPath = args[++i];
                    break;
                case "--signature" when i + 1 < args.Length:
                    signaturePath = args[++i];
                    break;
                case "--signature2" when i + 1 < args.Length:
                    signature2Path = args[++i];
                    break;
                case "--package" when i + 1 < args.Length:
                    packagePath = args[++i];
                    break;
                case "--os" when i + 1 < args.Length:
                    osLabel = args[++i];
                    break;
                case "--allow-same-version":
                    allowSameVersion = true;
                    break;
                default:
                    return Emit(output, ReleaseVerificationOutcome.Fail($"Unknown or incomplete argument: '{args[i]}'."));
            }
        }

        if (string.IsNullOrWhiteSpace(manifestPath) ||
            string.IsNullOrWhiteSpace(signaturePath) ||
            string.IsNullOrWhiteSpace(packagePath) ||
            string.IsNullOrWhiteSpace(osLabel))
        {
            return Emit(output, ReleaseVerificationOutcome.Fail(
                "Required arguments: --manifest <file> --signature <file> --package <zip> --os <windows-x64|linux-x64> [--signature2 <file>] [--allow-same-version]."));
        }

        ReleaseVerificationOutcome outcome = ReleaseManifestVerifier.VerifyFiles(
            manifestPath,
            signaturePath,
            signature2Path,
            packagePath,
            osLabel,
            installedVersion,
            pinnedKeys,
            allowSameVersion);

        return Emit(output, outcome);
    }

    private static int Emit(TextWriter output, ReleaseVerificationOutcome outcome)
    {
        output.WriteLine(JsonSerializer.Serialize(outcome, OutputJsonOptions));
        return outcome.Ok ? 0 : 1;
    }
}
