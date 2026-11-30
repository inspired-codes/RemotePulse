// Synthesizes SSHSIG signatures of type sk-ecdsa-sha2-nistp256@openssh.com with a SOFTWARE P-256
// key, exactly as a FIDO2 authenticator + OpenSSH would produce them (PROTOCOL.u2f, PROTOCOL.sshsig).
// Test vectors only: the private key is generated here and never used for anything else.
// Usage: dotnet run SkVectors.cs -- <message-file> <out-dir>
using System.Security.Cryptography;
using System.Text;

string msgPath = args[0], outDir = args[1];
byte[] message = File.ReadAllBytes(msgPath);
const string Ns = "remotepulse-release@inspired.codes";
const string App = "ssh:remotepulse-release";
const string SkType = "sk-ecdsa-sha2-nistp256@openssh.com";

using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
ECParameters p = key.ExportParameters(false);
byte[] q = [0x04, .. p.Q.X!, .. p.Q.Y!];
byte[] pub = Cat(S(SkType), S("nistp256"), Str(q), S(App));
File.WriteAllText(Path.Combine(outDir, "sk.pub"), $"{SkType} {Convert.ToBase64String(pub)} test-sk@vectors\n");

// Same Q, different application: must NOT match a pin on the real application.
byte[] pubOtherApp = Cat(S(SkType), S("nistp256"), Str(q), S("ssh:other"));

void Emit(string name, byte flags, string ns = Ns, string hashAlg = "sha512", byte[]? pubBlob = null,
          Func<byte[], byte[]>? mangleR = null, byte[]? signedMessage = null)
{
    pubBlob ??= pub;
    byte[] h = hashAlg == "sha512" ? SHA512.HashData(message) : SHA256.HashData(message);
    byte[] toSign = Cat(Encoding.ASCII.GetBytes("SSHSIG"), S(ns), S(""), S(hashAlg), Str(h));
    uint counter = 42;
    byte[] appForSig = Encoding.UTF8.GetBytes(App);
    byte[] authData = Cat(SHA256.HashData(appForSig), [flags], U32(counter), SHA256.HashData(signedMessage ?? toSign));
    byte[] sig = key.SignData(authData, HashAlgorithmName.SHA256, DSASignatureFormat.IeeeP1363FixedFieldConcatenation);
    byte[] r = sig[..32], s = sig[32..];
    byte[] rM = mangleR is null ? Mpint(r) : mangleR(r);
    byte[] ecdsaSig = Cat(Str(rM), Str(Mpint(s)));
    byte[] sigBlob = Cat(S(SkType), Str(ecdsaSig), [flags], U32(counter));
    byte[] sshsig = Cat(Encoding.ASCII.GetBytes("SSHSIG"), U32(1), Str(pubBlob), S(ns), S(""), S(hashAlg), Str(sigBlob));
    string b64 = Convert.ToBase64String(sshsig);
    var sb = new StringBuilder("-----BEGIN SSH SIGNATURE-----\n");
    for (int i = 0; i < b64.Length; i += 70) sb.Append(b64.AsSpan(i, Math.Min(70, b64.Length - i))).Append('\n');
    sb.Append("-----END SSH SIGNATURE-----\n");
    File.WriteAllText(Path.Combine(outDir, name + ".sig"), sb.ToString());
}

Emit("sk-valid-up-uv", 0x05);
Emit("sk-bad-no-uv", 0x01);
Emit("sk-bad-no-up", 0x04);
Emit("sk-bad-namespace", 0x05, ns: "file");
Emit("sk-bad-hash-sha256", 0x05, hashAlg: "sha256");
Emit("sk-bad-other-application", 0x05, pubBlob: pubOtherApp);
// r with a redundant leading zero byte: still the same integer, but not a minimal mpint.
Emit("sk-bad-nonminimal-mpint", 0x05, mangleR: r => [0x00, .. Mpint(r)]);
// Signature over a different message.
Emit("sk-bad-wrong-message", 0x05, signedMessage: Encoding.ASCII.GetBytes("not the manifest"));

static byte[] Cat(params byte[][] parts) => parts.SelectMany(x => x).ToArray();
static byte[] U32(uint v) => [(byte)(v >> 24), (byte)(v >> 16), (byte)(v >> 8), (byte)v];
static byte[] Str(byte[] b) => Cat(U32((uint)b.Length), b);
static byte[] S(string s) => Str(Encoding.UTF8.GetBytes(s));
static byte[] Mpint(byte[] unsignedBigEndian)
{
    int i = 0;
    while (i < unsignedBigEndian.Length && unsignedBigEndian[i] == 0) i++;
    byte[] v = unsignedBigEndian[i..];
    return v.Length > 0 && (v[0] & 0x80) != 0 ? [0x00, .. v] : v;
}
