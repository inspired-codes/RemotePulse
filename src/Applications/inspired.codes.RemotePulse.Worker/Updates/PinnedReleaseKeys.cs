using InspiredCodes.RemotePulse.Shared.Cryptography;

namespace InspiredCodes.RemotePulse.Worker.Updates;

/// <summary>
/// Release-signing public keys pinned directly into the RemotePulse Worker binary.
/// Self-builders who sign their own Worker releases should replace these keys before building.
/// </summary>
public static class PinnedReleaseKeys
{
    /// <summary>
    /// Guard flag: release.yml refuses to build a production Worker release while this sentinel is present.
    /// Replaced with the real offline Nitrokey primary key (and later backup key) during the key ceremony.
    /// </summary>
    // PLACEHOLDER_TEST_RELEASE_KEY_DO_NOT_SHIP
    public const bool ContainsPlaceholderTestKey = true;

    /// <summary>
    /// Placeholder test-only public key (no corresponding private key is stored anywhere).
    /// Replaced during the offline key ceremony before any 2.1.0 release is tagged.
    /// </summary>
    public static readonly IReadOnlyList<PinnedReleaseKey> Keys =
    [
        PinnedReleaseKey.Parse(
            keyId: "test",
            openSshPublicKeyLine: "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBMW2f1kIalhu0XD+1iDFs/aSGilllexRmih4LXkUmvpDmh28q1XCCSypJmL+QXZ+XQaDqQdy9CQv0+96jQhQ6rkAAAAXc3NoOnJlbW90ZXB1bHNlLXJlbGVhc2U= placeholder-test-only",
            isPlaceholderTestKey: true)
    ];
}
