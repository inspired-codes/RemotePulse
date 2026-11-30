using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace InspiredCodes.RemotePulse.Shared.Cryptography;

/// <summary>
/// A pinned OpenSSH release-signing public key.
/// </summary>
public sealed record PinnedReleaseKey
{
    public const string SkEcdsaP256KeyType = "sk-ecdsa-sha2-nistp256@openssh.com";
    public const string PlainEcdsaP256KeyType = "ecdsa-sha2-nistp256";
    private const string NistP256CurveName = "nistp256";

    public string KeyId { get; }
    public string KeyType { get; }
    public byte[] PublicKeyBlob { get; }
    public byte[] Qx { get; }
    public byte[] Qy { get; }
    public string? Application { get; }
    public bool IsPlaceholderTestKey { get; }

    private PinnedReleaseKey(
        string keyId,
        string keyType,
        byte[] publicKeyBlob,
        byte[] qx,
        byte[] qy,
        string? application,
        bool isPlaceholderTestKey)
    {
        KeyId = keyId;
        KeyType = keyType;
        PublicKeyBlob = publicKeyBlob;
        Qx = qx;
        Qy = qy;
        Application = application;
        IsPlaceholderTestKey = isPlaceholderTestKey;
    }

    /// <summary>
    /// Parses and validates an OpenSSH public key line (<c>&lt;type&gt; &lt;base64&gt;[ &lt;comment&gt;]</c>).
    /// Supports <c>sk-ecdsa-sha2-nistp256@openssh.com</c> and <c>ecdsa-sha2-nistp256</c>.
    /// </summary>
    public static PinnedReleaseKey Parse(string keyId, string openSshPublicKeyLine, bool isPlaceholderTestKey = false)
    {
        if (string.IsNullOrWhiteSpace(keyId))
            throw new ArgumentException("KeyId must not be empty.", nameof(keyId));
        if (string.IsNullOrWhiteSpace(openSshPublicKeyLine))
            throw new ArgumentException("OpenSSH public key line must not be empty.", nameof(openSshPublicKeyLine));

        string[] parts = openSshPublicKeyLine.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
            throw new FormatException("OpenSSH public key line must contain key type and base64 blob.");

        string declaredType = parts[0];
        if (declaredType != SkEcdsaP256KeyType && declaredType != PlainEcdsaP256KeyType)
            throw new FormatException($"Unsupported OpenSSH key type '{declaredType}'.");

        byte[] blob;
        try
        {
            blob = Convert.FromBase64String(parts[1]);
        }
        catch (FormatException ex)
        {
            throw new FormatException("OpenSSH public key blob is not valid Base64.", ex);
        }

        var reader = new SshWireReader(blob);
        if (!reader.TryReadStringUtf8(out string? blobType) || blobType != declaredType)
            throw new FormatException("OpenSSH public key blob type does not match declared key type.");

        if (!reader.TryReadStringUtf8(out string? curveName) || curveName != NistP256CurveName)
            throw new FormatException($"Unsupported curve '{curveName}'; expected '{NistP256CurveName}'.");

        if (!reader.TryReadStringBytes(out ReadOnlySpan<byte> q) || q.Length != 65 || q[0] != 0x04)
            throw new FormatException("ECDSA P-256 public key point Q must be a 65-byte uncompressed point.");

        string? application = null;
        if (declaredType == SkEcdsaP256KeyType)
        {
            if (!reader.TryReadStringUtf8(out application) || string.IsNullOrEmpty(application))
                throw new FormatException("FIDO2 sk-ecdsa public key must include a non-empty application string.");
        }

        if (reader.Remaining != 0)
            throw new FormatException("OpenSSH public key blob has unexpected trailing bytes.");

        byte[] qx = q.Slice(1, 32).ToArray();
        byte[] qy = q.Slice(33, 32).ToArray();

        // Validate that (Qx, Qy) is a valid NIST P-256 curve point immediately.
        using ECDsa validated = CreateEcdsa(qx, qy);

        return new PinnedReleaseKey(keyId, declaredType, blob, qx, qy, application, isPlaceholderTestKey);
    }

    internal ECDsa CreateEcdsa() => CreateEcdsa(Qx, Qy);

    private static ECDsa CreateEcdsa(byte[] qx, byte[] qy)
    {
        var parameters = new ECParameters
        {
            Curve = ECCurve.NamedCurves.nistP256,
            Q = new ECPoint { X = qx, Y = qy }
        };
        try
        {
            return ECDsa.Create(parameters);
        }
        catch (Exception ex) when (ex is CryptographicException or PlatformNotSupportedException or ArgumentException)
        {
            throw new FormatException("ECDSA P-256 public key point is invalid.", ex);
        }
    }
}

/// <summary>
/// Result of verifying an OpenSSH SSHSIG signature.
/// </summary>
public sealed record SshSigVerificationResult(bool IsValid, string? KeyId, string? Error)
{
    public static SshSigVerificationResult Valid(string keyId) => new(true, keyId, null);
    public static SshSigVerificationResult Fail(string error) => new(false, null, error);
}

/// <summary>
/// Fail-closed verifier for OpenSSH SSHSIG v1 signatures (PROTOCOL.sshsig / PROTOCOL.u2f).
/// Enforces:
/// - Exactly one armored SSH SIGNATURE block, &lt;= 8 KiB, no leading/trailing garbage
/// - SSHSIG magic, version 1, exact namespace, empty reserved, hash algorithm sha512 only
/// - Byte-exact match of the entire OpenSSH public-key wire blob against a pinned key
/// - Strict canonical SSH mpint decoding for ECDSA (r, s)
/// - For sk-ecdsa-sha2-nistp256@openssh.com: both FIDO2 user-present (0x01) and user-verified (0x04) flags
/// </summary>
public static class SshSigVerifier
{
    public const string DefaultReleaseNamespace = "remotepulse-release@inspired.codes";
    public const int MaxSignatureBytes = 8 * 1024;

    private const string ArmorBegin = "-----BEGIN SSH SIGNATURE-----";
    private const string ArmorEnd = "-----END SSH SIGNATURE-----";
    private const string RequiredHashAlgorithm = "sha512";
    private const byte FidoFlagUserPresent = 0x01;
    private const byte FidoFlagUserVerified = 0x04;
    private static readonly byte[] SshSigMagic = "SSHSIG"u8.ToArray();

    /// <summary>
    /// Verifies an armored SSHSIG signature file over <paramref name="message"/> against <paramref name="pinnedKeys"/>.
    /// </summary>
    public static SshSigVerificationResult Verify(
        ReadOnlySpan<byte> message,
        ReadOnlySpan<byte> armoredSignatureBytes,
        IReadOnlyList<PinnedReleaseKey> pinnedKeys,
        string expectedNamespace = DefaultReleaseNamespace)
    {
        if (pinnedKeys is null || pinnedKeys.Count == 0)
            return SshSigVerificationResult.Fail("No pinned release keys configured.");

        if (string.IsNullOrEmpty(expectedNamespace))
            return SshSigVerificationResult.Fail("Expected SSHSIG namespace must not be empty.");

        if (armoredSignatureBytes.IsEmpty)
            return SshSigVerificationResult.Fail("Signature file is empty.");

        if (armoredSignatureBytes.Length > MaxSignatureBytes)
            return SshSigVerificationResult.Fail($"Signature exceeds maximum size of {MaxSignatureBytes} bytes.");

        string armoredText;
        try
        {
            armoredText = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true)
                .GetString(armoredSignatureBytes);
        }
        catch (DecoderFallbackException)
        {
            return SshSigVerificationResult.Fail("Signature file is not valid UTF-8.");
        }

        if (!TryDecodeSingleArmoredBlock(armoredText, out byte[]? sshsigBlob, out string? armorError))
            return SshSigVerificationResult.Fail(armorError!);

        var reader = new SshWireReader(sshsigBlob!);

        if (!reader.TryReadRawBytes(SshSigMagic.Length, out ReadOnlySpan<byte> magic) || !magic.SequenceEqual(SshSigMagic))
            return SshSigVerificationResult.Fail("Invalid SSHSIG magic header.");

        if (!reader.TryReadUInt32(out uint version) || version != 1)
            return SshSigVerificationResult.Fail($"Unsupported SSHSIG version {version}; expected 1.");

        if (!reader.TryReadStringBytes(out ReadOnlySpan<byte> pubKeyBlob))
            return SshSigVerificationResult.Fail("Malformed SSHSIG public key field.");

        if (!reader.TryReadStringUtf8(out string? sigNamespace))
            return SshSigVerificationResult.Fail("Malformed SSHSIG namespace field.");

        if (!reader.TryReadStringBytes(out ReadOnlySpan<byte> reserved))
            return SshSigVerificationResult.Fail("Malformed SSHSIG reserved field.");

        if (!reader.TryReadStringUtf8(out string? hashAlgorithm))
            return SshSigVerificationResult.Fail("Malformed SSHSIG hash algorithm field.");

        if (!reader.TryReadStringBytes(out ReadOnlySpan<byte> innerSignatureBlob))
            return SshSigVerificationResult.Fail("Malformed SSHSIG signature field.");

        if (reader.Remaining != 0)
            return SshSigVerificationResult.Fail("SSHSIG binary payload has trailing bytes.");

        if (!string.Equals(sigNamespace, expectedNamespace, StringComparison.Ordinal))
            return SshSigVerificationResult.Fail($"SSHSIG namespace mismatch (got '{sigNamespace}').");

        if (!reserved.IsEmpty)
            return SshSigVerificationResult.Fail("SSHSIG reserved field must be empty.");

        if (!string.Equals(hashAlgorithm, RequiredHashAlgorithm, StringComparison.Ordinal))
            return SshSigVerificationResult.Fail($"Unsupported SSHSIG hash algorithm '{hashAlgorithm}'; only '{RequiredHashAlgorithm}' is allowed.");

        // Pin check: match the ENTIRE OpenSSH public key wire blob byte-for-byte (binds Q and application).
        PinnedReleaseKey? matchedKey = null;
        foreach (PinnedReleaseKey candidate in pinnedKeys)
        {
            if (candidate.PublicKeyBlob.Length == pubKeyBlob.Length &&
                CryptographicOperations.FixedTimeEquals(candidate.PublicKeyBlob, pubKeyBlob))
            {
                matchedKey = candidate;
                break;
            }
        }

        if (matchedKey is null)
            return SshSigVerificationResult.Fail("Signature public key is not in the pinned key set.");

        // Reconstruct the SSHSIG signed data:
        // "SSHSIG" || string(namespace) || string("") || string("sha512") || string(SHA-512(message))
        byte[] messageHash = SHA512.HashData(message);
        byte[] signedData = BuildSignedData(expectedNamespace, RequiredHashAlgorithm, messageHash);

        return VerifyInnerSignature(matchedKey, signedData, innerSignatureBlob);
    }

    private static SshSigVerificationResult VerifyInnerSignature(
        PinnedReleaseKey pinnedKey,
        byte[] signedData,
        ReadOnlySpan<byte> innerSignatureBlob)
    {
        var sigReader = new SshWireReader(innerSignatureBlob);

        if (!sigReader.TryReadStringUtf8(out string? sigType) ||
            !string.Equals(sigType, pinnedKey.KeyType, StringComparison.Ordinal))
        {
            return SshSigVerificationResult.Fail($"Inner signature type '{sigType}' does not match pinned key type '{pinnedKey.KeyType}'.");
        }

        if (!sigReader.TryReadStringBytes(out ReadOnlySpan<byte> ecdsaBlob))
            return SshSigVerificationResult.Fail("Malformed inner ECDSA signature blob.");

        if (!TryDecodeStrictEcdsaP256Signature(ecdsaBlob, out byte[] p1363Sig, out string? mpintError))
            return SshSigVerificationResult.Fail(mpintError!);

        byte[] dataToVerify;
        if (pinnedKey.KeyType == PinnedReleaseKey.SkEcdsaP256KeyType)
        {
            if (!sigReader.TryReadByte(out byte flags))
                return SshSigVerificationResult.Fail("Missing FIDO2 flags byte in sk-ecdsa signature.");

            if (!sigReader.TryReadUInt32(out uint counter))
                return SshSigVerificationResult.Fail("Missing FIDO2 counter in sk-ecdsa signature.");

            if (sigReader.Remaining != 0)
                return SshSigVerificationResult.Fail("sk-ecdsa signature blob has unexpected trailing bytes.");

            if ((flags & FidoFlagUserPresent) == 0)
                return SshSigVerificationResult.Fail("FIDO2 user-presence (touch, 0x01) flag is not set.");

            if ((flags & FidoFlagUserVerified) == 0)
                return SshSigVerificationResult.Fail("FIDO2 user-verification (PIN, 0x04) flag is not set.");

            // PROTOCOL.u2f: authenticator computes ECDSA-SHA256 over:
            // SHA-256(application) || flags (1) || counter (4 BE) || SHA-256(signed_data)
            byte[] appHash = SHA256.HashData(Encoding.UTF8.GetBytes(pinnedKey.Application!));
            byte[] signedDataHash = SHA256.HashData(signedData);
            dataToVerify = new byte[32 + 1 + 4 + 32];
            appHash.CopyTo(dataToVerify, 0);
            dataToVerify[32] = flags;
            BinaryPrimitives.WriteUInt32BigEndian(dataToVerify.AsSpan(33, 4), counter);
            signedDataHash.CopyTo(dataToVerify, 37);
        }
        else if (pinnedKey.KeyType == PinnedReleaseKey.PlainEcdsaP256KeyType)
        {
            if (sigReader.Remaining != 0)
                return SshSigVerificationResult.Fail("Plain ECDSA signature blob has unexpected trailing bytes.");

            dataToVerify = signedData;
        }
        else
        {
            return SshSigVerificationResult.Fail($"Unsupported key type '{pinnedKey.KeyType}'.");
        }

        using ECDsa ecdsa = pinnedKey.CreateEcdsa();
        bool valid = ecdsa.VerifyData(
            dataToVerify,
            p1363Sig,
            HashAlgorithmName.SHA256,
            DSASignatureFormat.IeeeP1363FixedFieldConcatenation);

        return valid
            ? SshSigVerificationResult.Valid(pinnedKey.KeyId)
            : SshSigVerificationResult.Fail("Cryptographic signature verification failed.");
    }

    private static bool TryDecodeSingleArmoredBlock(string text, out byte[]? decoded, out string? error)
    {
        decoded = null;
        error = null;

        // Normalize CRLF -> LF; reject bare CR.
        if (text.Contains('\r'))
        {
            if (text.Replace("\r\n", "\n", StringComparison.Ordinal).Contains('\r'))
            {
                error = "Signature contains invalid CR line endings.";
                return false;
            }
            text = text.Replace("\r\n", "\n", StringComparison.Ordinal);
        }

        string[] lines = text.Split('\n');
        if (lines.Length < 3 || lines[0] != ArmorBegin)
        {
            error = "Signature must start with '-----BEGIN SSH SIGNATURE-----'.";
            return false;
        }

        int endIndex = -1;
        var base64Builder = new StringBuilder();

        for (int i = 1; i < lines.Length; i++)
        {
            string line = lines[i];
            if (line == ArmorBegin)
            {
                error = "Signature file must contain exactly one armored block.";
                return false;
            }

            if (line == ArmorEnd)
            {
                endIndex = i;
                break;
            }

            if (line.Length == 0 || line.Any(char.IsWhiteSpace))
            {
                error = "Signature Base64 body contains empty or whitespace-padded lines.";
                return false;
            }

            base64Builder.Append(line);
        }

        if (endIndex < 0)
        {
            error = "Missing '-----END SSH SIGNATURE-----' footer.";
            return false;
        }

        // Reject any trailing content after the END line (only trailing empty line from final '\n' is allowed).
        for (int i = endIndex + 1; i < lines.Length; i++)
        {
            if (lines[i].Length != 0)
            {
                error = "Signature file contains unexpected trailing data after the END line.";
                return false;
            }
        }

        if (base64Builder.Length == 0)
        {
            error = "Signature armored block is empty.";
            return false;
        }

        try
        {
            decoded = Convert.FromBase64String(base64Builder.ToString());
            return true;
        }
        catch (FormatException)
        {
            error = "Signature armored block is not valid Base64.";
            return false;
        }
    }

    private static bool TryDecodeStrictEcdsaP256Signature(
        ReadOnlySpan<byte> ecdsaBlob,
        out byte[] p1363Sig,
        out string? error)
    {
        p1363Sig = new byte[64];
        error = null;

        var reader = new SshWireReader(ecdsaBlob);
        if (!reader.TryReadStringBytes(out ReadOnlySpan<byte> rMpint) ||
            !reader.TryReadStringBytes(out ReadOnlySpan<byte> sMpint))
        {
            error = "Malformed ECDSA (r, s) mpint pair.";
            return false;
        }

        if (reader.Remaining != 0)
        {
            error = "ECDSA (r, s) signature blob has trailing bytes.";
            return false;
        }

        if (!TryDecodeStrictPositiveP256Mpint(rMpint, p1363Sig.AsSpan(0, 32), out error))
            return false;

        if (!TryDecodeStrictPositiveP256Mpint(sMpint, p1363Sig.AsSpan(32, 32), out error))
            return false;

        return true;
    }

    private static bool TryDecodeStrictPositiveP256Mpint(
        ReadOnlySpan<byte> mpint,
        Span<byte> destination32,
        out string? error)
    {
        error = null;

        if (mpint.IsEmpty)
        {
            error = "ECDSA mpint must not be zero.";
            return false;
        }

        // Negative mpint in two's complement (RFC 4251 §5).
        if ((mpint[0] & 0x80) != 0)
        {
            error = "ECDSA mpint must not be negative.";
            return false;
        }

        ReadOnlySpan<byte> unsigned;
        if (mpint[0] == 0x00)
        {
            // Leading 0x00 is valid ONLY to keep a positive value with MSB=1 non-negative.
            if (mpint.Length < 2 || (mpint[1] & 0x80) == 0)
            {
                error = "ECDSA mpint is non-minimal (redundant leading zero byte).";
                return false;
            }
            unsigned = mpint.Slice(1);
        }
        else
        {
            unsigned = mpint;
        }

        if (unsigned.Length == 0 || unsigned.Length > 32)
        {
            error = $"ECDSA mpint unsigned length {unsigned.Length} is out of range for P-256.";
            return false;
        }

        destination32.Clear();
        unsigned.CopyTo(destination32.Slice(32 - unsigned.Length));
        return true;
    }

    private static byte[] BuildSignedData(string ns, string hashAlgorithm, byte[] messageHash)
    {
        byte[] nsBytes = Encoding.UTF8.GetBytes(ns);
        byte[] algBytes = Encoding.UTF8.GetBytes(hashAlgorithm);

        int total = SshSigMagic.Length
            + 4 + nsBytes.Length
            + 4 // empty reserved string
            + 4 + algBytes.Length
            + 4 + messageHash.Length;

        byte[] buf = new byte[total];
        int offset = 0;

        SshSigMagic.CopyTo(buf, offset); offset += SshSigMagic.Length;
        WriteSshString(buf, ref offset, nsBytes);
        WriteSshString(buf, ref offset, ReadOnlySpan<byte>.Empty);
        WriteSshString(buf, ref offset, algBytes);
        WriteSshString(buf, ref offset, messageHash);

        return buf;
    }

    private static void WriteSshString(byte[] destination, ref int offset, ReadOnlySpan<byte> value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(destination.AsSpan(offset, 4), (uint)value.Length);
        offset += 4;
        value.CopyTo(destination.AsSpan(offset));
        offset += value.Length;
    }
}

/// <summary>
/// Bounds-checked big-endian reader for SSH binary wire fields (RFC 4251).
/// </summary>
internal ref struct SshWireReader
{
    private readonly ReadOnlySpan<byte> _data;
    private int _offset;

    public SshWireReader(ReadOnlySpan<byte> data)
    {
        _data = data;
        _offset = 0;
    }

    public int Remaining => _data.Length - _offset;

    public bool TryReadByte(out byte value)
    {
        if (Remaining < 1)
        {
            value = 0;
            return false;
        }
        value = _data[_offset++];
        return true;
    }

    public bool TryReadUInt32(out uint value)
    {
        if (Remaining < 4)
        {
            value = 0;
            return false;
        }
        value = BinaryPrimitives.ReadUInt32BigEndian(_data.Slice(_offset, 4));
        _offset += 4;
        return true;
    }

    public bool TryReadRawBytes(int count, out ReadOnlySpan<byte> slice)
    {
        if (count < 0 || Remaining < count)
        {
            slice = default;
            return false;
        }
        slice = _data.Slice(_offset, count);
        _offset += count;
        return true;
    }

    public bool TryReadStringBytes(out ReadOnlySpan<byte> slice)
    {
        if (!TryReadUInt32(out uint length) || length > (uint)Remaining)
        {
            slice = default;
            return false;
        }
        slice = _data.Slice(_offset, (int)length);
        _offset += (int)length;
        return true;
    }

    public bool TryReadStringUtf8(out string? value)
    {
        if (!TryReadStringBytes(out ReadOnlySpan<byte> bytes))
        {
            value = null;
            return false;
        }
        try
        {
            value = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true).GetString(bytes);
            return true;
        }
        catch (DecoderFallbackException)
        {
            value = null;
            return false;
        }
    }
}
