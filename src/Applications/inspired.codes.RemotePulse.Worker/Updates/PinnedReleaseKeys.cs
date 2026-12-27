using InspiredCodes.RemotePulse.Shared.Cryptography;

namespace InspiredCodes.RemotePulse.Worker.Updates;

/// <summary>
/// Release-signing public keys pinned directly into the RemotePulse Worker binary.
/// The Worker installs an update only if its manifest is signed by one of them.
/// Self-builders who sign their own Worker releases should replace these keys before building.
/// </summary>
public static class PinnedReleaseKeys
{
    /// <summary>
    /// The primary key lives on a hardware token and signs every normal release (PIN and touch).
    /// The backup key is a passphrase-protected software key kept offline, used only if the token
    /// is lost or broken. Either signature is enough.
    /// </summary>
    public static readonly IReadOnlyList<PinnedReleaseKey> Keys =
    [
        // SHA256:CR/SCV76pLlVDgHXpGUPCvY+74Zl94QYAn2MW4FoqIg
        PinnedReleaseKey.Parse(
            keyId: "primary",
            openSshPublicKeyLine: "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBEIezDZxyzBp1cxfLfx6fqZvuraoQ1INktK5ACUqkrBXqeM/xSYlSkktLlp3JTCVvUTjSeZbzmNOeJViVHgOu9cAAAAXc3NoOnJlbW90ZXB1bHNlLXJlbGVhc2U= remotepulse-release-primary"),

        // SHA256:OP4BdxKNKN8BTR+XmmKTxGIfn3fW3NBGpg8XNVwcjmQ
        PinnedReleaseKey.Parse(
            keyId: "backup",
            openSshPublicKeyLine: "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBJKJ9BTYH2d/fkA0D3v0QSBFpD23B+08VCgTggpay3H2RoGzSi32d+j0fXEb8gLCM9DNZr/RuMbIMjgZM2QRlJg= remotepulse-release-backup"),
    ];
}
