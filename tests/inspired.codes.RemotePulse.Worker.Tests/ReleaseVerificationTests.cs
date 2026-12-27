using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using InspiredCodes.RemotePulse.Shared.Cryptography;
using InspiredCodes.RemotePulse.Worker.Updates;
using Xunit;

namespace InspiredCodes.RemotePulse.Worker.Tests;

public sealed class ReleaseVerificationTests : IDisposable
{
    private readonly string _tempDir;

    public ReleaseVerificationTests()
    {
        _tempDir = Path.Combine(Path.GetTempPath(), $"rp-relverify-{Guid.NewGuid():N}");
        Directory.CreateDirectory(_tempDir);
    }

    public void Dispose()
    {
        try { if (Directory.Exists(_tempDir)) Directory.Delete(_tempDir, recursive: true); } catch { }
    }

    // -------------------------------------------------------------------------
    // 1. Independent SSHSIG vectors from Vectors/sshsig/expected.json (D1)
    // -------------------------------------------------------------------------

    private static string VectorsDir => Path.Combine(AppContext.BaseDirectory, "Vectors", "sshsig");

    public static TheoryData<string, string, string, string, string> SshSigVectorCases()
    {
        var data = new TheoryData<string, string, string, string, string>();
        string expectedPath = Path.Combine(VectorsDir, "expected.json");
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(expectedPath));
        foreach (JsonElement item in doc.RootElement.GetProperty("vectors").EnumerateArray())
        {
            data.Add(
                item.GetProperty("sig").GetString()!,
                item.GetProperty("pin").GetString()!,
                item.GetProperty("message").GetString()!,
                item.GetProperty("worker").GetString()!,
                item.GetProperty("why").GetString()!);
        }
        return data;
    }

    [Theory]
    [MemberData(nameof(SshSigVectorCases))]
    public void SshSigVerifier_IndependentVectors_MatchExpectedVerdict(
        string sigFile,
        string pinName,
        string messageFile,
        string expectedWorkerVerdict,
        string why)
    {
        string pubLine = File.ReadAllText(Path.Combine(VectorsDir, $"{pinName}.pub"));
        PinnedReleaseKey pinned = PinnedReleaseKey.Parse(pinName, pubLine);
        byte[] message = File.ReadAllBytes(Path.Combine(VectorsDir, messageFile));
        byte[] sigBytes = File.ReadAllBytes(Path.Combine(VectorsDir, sigFile));

        SshSigVerificationResult result = SshSigVerifier.Verify(message, sigBytes, [pinned]);

        if (expectedWorkerVerdict == "ok")
        {
            Assert.True(result.IsValid, $"Expected OK for {sigFile} ({why}), got error: {result.Error}");
            Assert.Equal(pinName, result.KeyId);
        }
        else
        {
            Assert.False(result.IsValid, $"Expected REJECT for {sigFile} ({why}), but it passed!");
            Assert.Null(result.KeyId);
        }
    }

    // -------------------------------------------------------------------------
    // 2. Additional negative SSHSIG cases (spec §9)
    // -------------------------------------------------------------------------

    [Fact]
    public void SshSigVerifier_RejectsSingleFlippedByteInSignatureAndManifest()
    {
        using var signer = TestSigner.CreateSk();
        byte[] manifest = Encoding.UTF8.GetBytes("{\"hello\":\"world\"}");
        byte[] sig = signer.Sign(manifest);

        Assert.True(SshSigVerifier.Verify(manifest, sig, [signer.PinnedKey]).IsValid);

        // Flip 1 byte in manifest
        byte[] tamperedManifest = (byte[])manifest.Clone();
        tamperedManifest[0] ^= 0x01;
        Assert.False(SshSigVerifier.Verify(tamperedManifest, sig, [signer.PinnedKey]).IsValid);

        // Flip 1 byte in decoded SSHSIG binary (signature area near the end)
        byte[] raw = DecodeArmor(sig);
        raw[^1] ^= 0x01;
        Assert.False(SshSigVerifier.Verify(manifest, EncodeArmor(raw), [signer.PinnedKey]).IsValid);
    }

    [Fact]
    public void SshSigVerifier_RejectsNonEmptyReservedField()
    {
        using var signer = TestSigner.CreateSk();
        byte[] manifest = Encoding.UTF8.GetBytes("test");
        byte[] sig = signer.Sign(manifest, reserved: "extra"u8.ToArray());

        SshSigVerificationResult res = SshSigVerifier.Verify(manifest, sig, [signer.PinnedKey]);
        Assert.False(res.IsValid);
        Assert.Contains("reserved", res.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SshSigVerifier_RejectsOversizedSignatureFile()
    {
        using var signer = TestSigner.CreateSk();
        byte[] manifest = Encoding.UTF8.GetBytes("test");
        byte[] oversized = new byte[SshSigVerifier.MaxSignatureBytes + 1];
        Array.Fill(oversized, (byte)'A');

        SshSigVerificationResult res = SshSigVerifier.Verify(manifest, oversized, [signer.PinnedKey]);
        Assert.False(res.IsValid);
        Assert.Contains("maximum size", res.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void SshSigVerifier_RejectsTrailingBinaryBytesInSshSigAndInnerSig()
    {
        using var signer = TestSigner.CreateSk();
        byte[] manifest = Encoding.UTF8.GetBytes("test");
        byte[] raw = DecodeArmor(signer.Sign(manifest));
        byte[] withTrailing = [.. raw, 0x00];

        SshSigVerificationResult res = SshSigVerifier.Verify(manifest, EncodeArmor(withTrailing), [signer.PinnedKey]);
        Assert.False(res.IsValid);
        Assert.Contains("trailing", res.Error, StringComparison.OrdinalIgnoreCase);
    }

    [Theory]
    [InlineData("negative")]
    [InlineData("zero-empty")]
    [InlineData("zero-single")]
    [InlineData("nonminimal")]
    [InlineData("overlong-33")]
    public void SshSigVerifier_RejectsMalformedMpints(string kind)
    {
        using var signer = TestSigner.CreateSk();
        byte[] manifest = Encoding.UTF8.GetBytes("test");
        byte[] sig = signer.Sign(manifest, mangleR: r => kind switch
        {
            "negative" => [0x80, .. r[1..]],
            "zero-empty" => [],
            "zero-single" => [0x00],
            "nonminimal" => [0x00, 0x01, .. r[1..]],
            "overlong-33" => [0x01, .. r],
            _ => r
        });

        SshSigVerificationResult res = SshSigVerifier.Verify(manifest, sig, [signer.PinnedKey]);
        Assert.False(res.IsValid, $"Expected malformed mpint '{kind}' to be rejected.");
    }

    [Fact]
    public void SshSigVerifier_PlainEcdsaP256_ValidAndNegative()
    {
        using var signer = TestSigner.CreatePlain("backup");
        byte[] manifest = Encoding.UTF8.GetBytes("{\"v\":1}");
        byte[] sig = signer.Sign(manifest);

        SshSigVerificationResult ok = SshSigVerifier.Verify(manifest, sig, [signer.PinnedKey]);
        Assert.True(ok.IsValid, ok.Error);
        Assert.Equal("backup", ok.KeyId);

        // Wrong namespace rejected
        byte[] badNs = signer.Sign(manifest, ns: "other");
        Assert.False(SshSigVerifier.Verify(manifest, badNs, [signer.PinnedKey]).IsValid);
    }

    /// <summary>
    /// Changing a pinned key by accident would lock every installed Worker out of later updates,
    /// so the exact fingerprints (as shown by <c>ssh-keygen -l</c>) are fixed here. Change them only
    /// for a planned key rotation, or in a self-built Worker that pins its own keys.
    /// </summary>
    [Fact]
    public void PinnedReleaseKeys_AreExactlyTheReleaseKeys()
    {
        (string, string, string?, string)[] actual = PinnedReleaseKeys.Keys
            .Select(k => (k.KeyId, k.KeyType, k.Application,
                "SHA256:" + Convert.ToBase64String(SHA256.HashData(k.PublicKeyBlob)).TrimEnd('=')))
            .ToArray();

        Assert.Equal(
        [
            ("primary", PinnedReleaseKey.SkEcdsaP256KeyType, "ssh:remotepulse-release",
                "SHA256:CR/SCV76pLlVDgHXpGUPCvY+74Zl94QYAn2MW4FoqIg"),
            ("backup", PinnedReleaseKey.PlainEcdsaP256KeyType, null,
                "SHA256:OP4BdxKNKN8BTR+XmmKTxGIfn3fW3NBGpg8XNVwcjmQ"),
        ], actual);
        Assert.DoesNotContain(PinnedReleaseKeys.Keys, k => k.IsPlaceholderTestKey);
    }

    // -------------------------------------------------------------------------
    // 3. Manifest, rotation (.sig + .sig2), versions, and package checks
    // -------------------------------------------------------------------------

    [Fact]
    public void VerifyFiles_AcceptsPrimaryOrSecondarySignature_RejectsWhenNeitherPinned()
    {
        using var primary = TestSigner.CreateSk("primary");
        using var backup = TestSigner.CreatePlain("backup");
        using var unpinned = TestSigner.CreateSk("attacker");

        (string manifestPath, string pkgPath, string pkgSha) = WriteSignedFixture("2.1.0");
        byte[] manifestBytes = File.ReadAllBytes(manifestPath);

        string sigPrimary = WriteFile("primary.sig", primary.Sign(manifestBytes));
        string sigBackup = WriteFile("backup.sig", backup.Sign(manifestBytes));
        string sigAttacker = WriteFile("attacker.sig", unpinned.Sign(manifestBytes));

        IReadOnlyList<PinnedReleaseKey> pins = [primary.PinnedKey, backup.PinnedKey];

        // Primary valid, no sig2
        ReleaseVerificationOutcome r1 = ReleaseManifestVerifier.VerifyFiles(
            manifestPath, sigPrimary, null, pkgPath, "linux-x64", "2.0.2", pins);
        Assert.True(r1.Ok, r1.Reason);
        Assert.Equal("update", r1.Action);
        Assert.Equal("2.1.0", r1.Version);
        Assert.Equal(pkgSha, r1.Sha256);
        Assert.Equal("primary", r1.KeyId);

        // Rotation: sig1 is from unpinned/old key, sig2 is from backup -> ACCEPT
        ReleaseVerificationOutcome r2 = ReleaseManifestVerifier.VerifyFiles(
            manifestPath, sigAttacker, sigBackup, pkgPath, "linux-x64", "2.0.2", pins);
        Assert.True(r2.Ok, r2.Reason);
        Assert.Equal("update", r2.Action);
        Assert.Equal("backup", r2.KeyId);

        // Neither sig1 nor sig2 pinned -> REJECT
        ReleaseVerificationOutcome r3 = ReleaseManifestVerifier.VerifyFiles(
            manifestPath, sigAttacker, sigAttacker, pkgPath, "linux-x64", "2.0.2", pins);
        Assert.False(r3.Ok);
    }

    [Fact]
    public void VerifyFiles_VersionRules_MonotonicSemVerAndRepair()
    {
        using var primary = TestSigner.CreateSk("primary");
        IReadOnlyList<PinnedReleaseKey> pins = [primary.PinnedKey];

        // 2.10.0 > 2.9.0 (numeric semver, not lexicographical)
        (string m210, string pkg210, _) = WriteSignedFixture("2.10.0");
        string s210 = WriteFile("210.sig", primary.Sign(File.ReadAllBytes(m210)));
        ReleaseVerificationOutcome upgrade = ReleaseManifestVerifier.VerifyFiles(
            m210, s210, null, pkg210, "linux-x64", "2.9.0", pins);
        Assert.True(upgrade.Ok, upgrade.Reason);
        Assert.Equal("update", upgrade.Action);

        // Equal without allowSameVersion -> up-to-date (exit 0 only when signature valid!)
        ReleaseVerificationOutcome same = ReleaseManifestVerifier.VerifyFiles(
            m210, s210, null, pkg210, "linux-x64", "2.10.0", pins, allowSameVersion: false);
        Assert.True(same.Ok, same.Reason);
        Assert.Equal("up-to-date", same.Action);
        Assert.Equal("primary", same.KeyId);

        // Equal with BAD signature MUST NOT return up-to-date (verify before parse/compare!)
        string badSig = WriteFile("bad.sig", Encoding.UTF8.GetBytes("not a sig"));
        ReleaseVerificationOutcome badSame = ReleaseManifestVerifier.VerifyFiles(
            m210, badSig, null, pkg210, "linux-x64", "2.10.0", pins, allowSameVersion: false);
        Assert.False(badSame.Ok);

        // Equal WITH allowSameVersion -> update (repair)
        ReleaseVerificationOutcome repair = ReleaseManifestVerifier.VerifyFiles(
            m210, s210, null, pkg210, "linux-x64", "2.10.0", pins, allowSameVersion: true);
        Assert.True(repair.Ok, repair.Reason);
        Assert.Equal("update", repair.Action);

        // Lower version -> ALWAYS refused, even with allowSameVersion=true
        ReleaseVerificationOutcome downgrade = ReleaseManifestVerifier.VerifyFiles(
            m210, s210, null, pkg210, "linux-x64", "2.11.0", pins, allowSameVersion: true);
        Assert.False(downgrade.Ok);
        Assert.Contains("Downgrade refused", downgrade.Reason, StringComparison.OrdinalIgnoreCase);

        // Unreadable installed version -> refused
        ReleaseVerificationOutcome badInstalled = ReleaseManifestVerifier.VerifyFiles(
            m210, s210, null, pkg210, "linux-x64", "not-a-version", pins);
        Assert.False(badInstalled.Ok);
    }

    [Theory]
    [InlineData("bad-v")]
    [InlineData("bad-product")]
    [InlineData("tag-mismatch")]
    [InlineData("dup-top-key")]
    [InlineData("dup-nested-key")]
    [InlineData("dup-os")]
    [InlineData("missing-os")]
    [InlineData("odd-filename")]
    [InlineData("bad-semver")]
    [InlineData("bad-commit")]
    public void VerifyFiles_RejectsMalformedSignedManifests(string scenario)
    {
        using var primary = TestSigner.CreateSk("primary");
        byte[] pkgBytes = Encoding.UTF8.GetBytes("fake-zip-content");
        string pkgPath = WriteFile($"pkg-{scenario}.zip", pkgBytes);
        string sha = Convert.ToHexStringLower(SHA256.HashData(pkgBytes));

        string json = scenario switch
        {
            "bad-v" => BuildManifestJson(v: 2, sha: sha, size: pkgBytes.Length),
            "bad-product" => BuildManifestJson(product: "other-product", sha: sha, size: pkgBytes.Length),
            "tag-mismatch" => BuildManifestJson(tag: "worker-v9.9.9", sha: sha, size: pkgBytes.Length),
            "dup-top-key" => $$"""{"v":1,"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}"}]}""",
            "dup-nested-key" => $$"""{"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}","sha256":"{{sha}}"}]}""",
            "dup-os" => $$"""{"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}"},{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}"}]}""",
            "missing-os" => $$"""{"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"windows-x64","file":"RemotePulse-Worker-windows-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}"}]}""",
            "odd-filename" => $$"""{"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"linux-x64","file":"../evil.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}"}]}""",
            "bad-semver" => BuildManifestJson(version: "02.1.0", tag: "worker-v02.1.0", sha: sha, size: pkgBytes.Length),
            "bad-commit" => BuildManifestJson(commit: "not-a-sha", sha: sha, size: pkgBytes.Length),
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };

        byte[] manifestBytes = Encoding.UTF8.GetBytes(json);
        string mPath = WriteFile($"m-{scenario}.json", manifestBytes);
        string sPath = WriteFile($"m-{scenario}.sig", primary.Sign(manifestBytes));

        ReleaseVerificationOutcome res = ReleaseManifestVerifier.VerifyFiles(
            mPath, sPath, null, pkgPath, "linux-x64", "2.0.2", [primary.PinnedKey]);
        Assert.False(res.Ok, $"Expected manifest scenario '{scenario}' to fail.");
    }

    [Fact]
    public void VerifyFiles_IgnoresUnknownExtraFieldsAndRejectsWrongPackageSizeOrHash()
    {
        using var primary = TestSigner.CreateSk("primary");
        byte[] pkgBytes = Encoding.UTF8.GetBytes("real-package-bytes-12345");
        string pkgPath = WriteFile("good.zip", pkgBytes);
        string sha = Convert.ToHexStringLower(SHA256.HashData(pkgBytes));

        string jsonWithExtra = $$"""{"v":1,"product":"remotepulse-worker","version":"2.1.0","tag":"worker-v2.1.0","commit":"0123456789abcdef0123456789abcdef01234567","issuedAt":"2026-12-01T12:00:00Z","extraField":"allowed","artifacts":[{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{pkgBytes.Length}},"sha256":"{{sha}}","futureNote":"ok"}]}""";
        byte[] manifestBytes = Encoding.UTF8.GetBytes(jsonWithExtra);
        string mPath = WriteFile("extra.json", manifestBytes);
        string sPath = WriteFile("extra.sig", primary.Sign(manifestBytes));

        ReleaseVerificationOutcome ok = ReleaseManifestVerifier.VerifyFiles(
            mPath, sPath, null, pkgPath, "linux-x64", "2.0.2", [primary.PinnedKey]);
        Assert.True(ok.Ok, ok.Reason);

        // Wrong size
        string wrongSizePkg = WriteFile("wrong-size.zip", Encoding.UTF8.GetBytes("short"));
        ReleaseVerificationOutcome badSize = ReleaseManifestVerifier.VerifyFiles(
            mPath, sPath, null, wrongSizePkg, "linux-x64", "2.0.2", [primary.PinnedKey]);
        Assert.False(badSize.Ok);
        Assert.Contains("size", badSize.Reason, StringComparison.OrdinalIgnoreCase);

        // Same size, wrong hash
        byte[] sameLen = (byte[])pkgBytes.Clone();
        sameLen[0] ^= 0xFF;
        string wrongHashPkg = WriteFile("wrong-hash.zip", sameLen);
        ReleaseVerificationOutcome badHash = ReleaseManifestVerifier.VerifyFiles(
            mPath, sPath, null, wrongHashPkg, "linux-x64", "2.0.2", [primary.PinnedKey]);
        Assert.False(badHash.Ok);
        Assert.Contains("SHA-256", badHash.Reason, StringComparison.OrdinalIgnoreCase);
    }

    // -------------------------------------------------------------------------
    // 4. CLI exit codes & JSON output (spec §4.4 / §9)
    // -------------------------------------------------------------------------

    [Fact]
    public async Task ProgramMain_UnknownArgument_ReturnsNonZero()
    {
        int rc = await Program.Main(["--totally-unknown-flag"]);
        Assert.NotEqual(0, rc);
    }

    [Fact]
    public void VerifyReleaseCommand_PrintsSingleJsonLineAndMatchesExitCode()
    {
        using var primary = TestSigner.CreateSk("primary");
        (string manifestPath, string pkgPath, string pkgSha) = WriteSignedFixture("2.1.0");
        string sigPath = WriteFile("cli.sig", primary.Sign(File.ReadAllBytes(manifestPath)));

        // Valid update -> exit 0 + single JSON line
        var okOut = new StringWriter();
        int rcOk = VerifyReleaseCommand.Run(
            ["--manifest", manifestPath, "--signature", sigPath, "--package", pkgPath, "--os", "linux-x64"],
            "2.0.2",
            [primary.PinnedKey],
            okOut);
        Assert.Equal(0, rcOk);
        string[] okLines = okOut.ToString().Trim().Split('\n');
        Assert.Single(okLines);
        using (JsonDocument doc = JsonDocument.Parse(okLines[0]))
        {
            Assert.True(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.Equal("update", doc.RootElement.GetProperty("action").GetString());
            Assert.Equal("2.1.0", doc.RootElement.GetProperty("version").GetString());
            Assert.Equal(pkgSha, doc.RootElement.GetProperty("sha256").GetString());
            Assert.Equal("primary", doc.RootElement.GetProperty("keyId").GetString());
        }

        // Failure -> non-zero + single JSON line with ok:false
        var failOut = new StringWriter();
        int rcFail = VerifyReleaseCommand.Run(
            ["--manifest", manifestPath, "--signature", sigPath, "--package", pkgPath, "--os", "linux-x64"],
            "2.2.0",
            [primary.PinnedKey],
            failOut);
        Assert.NotEqual(0, rcFail);
        string[] failLines = failOut.ToString().Trim().Split('\n');
        Assert.Single(failLines);
        using (JsonDocument doc = JsonDocument.Parse(failLines[0]))
        {
            Assert.False(doc.RootElement.GetProperty("ok").GetBoolean());
            Assert.False(string.IsNullOrWhiteSpace(doc.RootElement.GetProperty("reason").GetString()));
        }

        // Missing args -> non-zero
        var badArgsOut = new StringWriter();
        Assert.NotEqual(0, VerifyReleaseCommand.Run(["--manifest", manifestPath], "2.0.2", [primary.PinnedKey], badArgsOut));
    }

    // -------------------------------------------------------------------------
    // Helpers
    // -------------------------------------------------------------------------

    private (string ManifestPath, string PackagePath, string PackageSha256) WriteSignedFixture(string version)
    {
        byte[] pkgBytes = Encoding.UTF8.GetBytes($"package-payload-for-{version}");
        string pkgPath = WriteFile($"RemotePulse-Worker-linux-x64-{version}.zip", pkgBytes);
        string sha = Convert.ToHexStringLower(SHA256.HashData(pkgBytes));
        string json = BuildManifestJson(version: version, tag: $"worker-v{version}", sha: sha, size: pkgBytes.Length);
        string manifestPath = WriteFile($"worker-release-{version}.json", Encoding.UTF8.GetBytes(json));
        return (manifestPath, pkgPath, sha);
    }

    private static string BuildManifestJson(
        int v = 1,
        string product = "remotepulse-worker",
        string version = "2.1.0",
        string tag = "worker-v2.1.0",
        string commit = "0123456789abcdef0123456789abcdef01234567",
        string sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
        int size = 16)
    {
        return $$"""{"v":{{v}},"product":"{{product}}","version":"{{version}}","tag":"{{tag}}","commit":"{{commit}}","issuedAt":"2026-12-01T12:00:00Z","artifacts":[{"os":"linux-x64","file":"RemotePulse-Worker-linux-x64.zip","size":{{size}},"sha256":"{{sha}}"}]}""";
    }

    private string WriteFile(string name, byte[] bytes)
    {
        string path = Path.Combine(_tempDir, name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    private static byte[] DecodeArmor(byte[] armored)
    {
        string[] lines = Encoding.UTF8.GetString(armored).Replace("\r\n", "\n").Split('\n', StringSplitOptions.RemoveEmptyEntries);
        return Convert.FromBase64String(string.Concat(lines[1..^1]));
    }

    private static byte[] EncodeArmor(byte[] raw)
    {
        string b64 = Convert.ToBase64String(raw);
        var sb = new StringBuilder("-----BEGIN SSH SIGNATURE-----\n");
        for (int i = 0; i < b64.Length; i += 70)
            sb.Append(b64.AsSpan(i, Math.Min(70, b64.Length - i))).Append('\n');
        sb.Append("-----END SSH SIGNATURE-----\n");
        return Encoding.UTF8.GetBytes(sb.ToString());
    }

    private sealed class TestSigner : IDisposable
    {
        private readonly ECDsa _ecdsa;
        private readonly bool _isSk;
        private readonly string _application;
        private readonly byte[] _pubBlob;
        public PinnedReleaseKey PinnedKey { get; }

        private TestSigner(string keyId, bool isSk, string application)
        {
            _ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            _isSk = isSk;
            _application = application;

            ECParameters p = _ecdsa.ExportParameters(false);
            byte[] q = [0x04, .. p.Q.X!, .. p.Q.Y!];
            string keyType = isSk ? PinnedReleaseKey.SkEcdsaP256KeyType : PinnedReleaseKey.PlainEcdsaP256KeyType;
            _pubBlob = isSk
                ? Cat(S(keyType), S("nistp256"), Str(q), S(application))
                : Cat(S(keyType), S("nistp256"), Str(q));
            string pubLine = $"{keyType} {Convert.ToBase64String(_pubBlob)} {keyId}@test";
            PinnedKey = PinnedReleaseKey.Parse(keyId, pubLine);
        }

        public static TestSigner CreateSk(string keyId = "primary", string app = "ssh:remotepulse-release") => new(keyId, true, app);
        public static TestSigner CreatePlain(string keyId = "backup") => new(keyId, false, "");

        public byte[] Sign(
            byte[] message,
            string ns = SshSigVerifier.DefaultReleaseNamespace,
            string hashAlg = "sha512",
            byte[]? reserved = null,
            byte flags = 0x05,
            Func<byte[], byte[]>? mangleR = null)
        {
            reserved ??= [];
            byte[] h = hashAlg == "sha512" ? SHA512.HashData(message) : SHA256.HashData(message);
            byte[] toSign = Cat("SSHSIG"u8.ToArray(), S(ns), Str(reserved), S(hashAlg), Str(h));

            byte[] sig;
            if (_isSk)
            {
                byte[] authData = Cat(SHA256.HashData(Encoding.UTF8.GetBytes(_application)), [flags], U32(1), SHA256.HashData(toSign));
                sig = _ecdsa.SignData(authData, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }
            else
            {
                sig = _ecdsa.SignData(toSign, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
            }

            byte[] r = sig[..32], s = sig[32..];
            byte[] rM = mangleR is null ? Mpint(r) : mangleR(r);
            byte[] ecdsaSig = Cat(Str(rM), Str(Mpint(s)));
            byte[] sigBlob = _isSk
                ? Cat(S(PinnedReleaseKey.SkEcdsaP256KeyType), Str(ecdsaSig), [flags], U32(1))
                : Cat(S(PinnedReleaseKey.PlainEcdsaP256KeyType), Str(ecdsaSig));
            byte[] sshsig = Cat("SSHSIG"u8.ToArray(), U32(1), Str(_pubBlob), S(ns), Str(reserved), S(hashAlg), Str(sigBlob));
            return EncodeArmor(sshsig);
        }

        public void Dispose() => _ecdsa.Dispose();

        private static byte[] Cat(params byte[][] parts) => parts.SelectMany(x => x).ToArray();
        private static byte[] U32(uint v) { byte[] b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, v); return b; }
        private static byte[] Str(byte[] b) => Cat(U32((uint)b.Length), b);
        private static byte[] S(string s) => Str(Encoding.UTF8.GetBytes(s));
        private static byte[] Mpint(byte[] unsigned)
        {
            int i = 0;
            while (i < unsigned.Length && unsigned[i] == 0) i++;
            byte[] v = unsigned[i..];
            return v.Length > 0 && (v[0] & 0x80) != 0 ? [0x00, .. v] : v;
        }
    }
}
