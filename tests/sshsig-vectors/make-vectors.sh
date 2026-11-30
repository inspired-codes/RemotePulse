#!/usr/bin/env bash
# Regenerates the SSHSIG test vectors for signed Worker updates in
# tests/inspired.codes.RemotePulse.Worker.Tests/Vectors/sshsig/ and cross-checks each one
# with stock OpenSSH (ssh-keygen -Y verify).
#
# - plain-*: real ssh-keygen output, software ecdsa-sha2-nistp256 keys.
# - sk-*:    sk-ecdsa-sha2-nistp256@openssh.com signatures synthesized by SkVectors.cs
#            with a software P-256 key, laid out as a FIDO2 token + OpenSSH would produce
#            them (PROTOCOL.u2f, PROTOCOL.sshsig). A real-token vector is added after the
#            feasibility test on the release token.
# All keys here are throwaway test keys. Private keys are deleted after signing.
# Regenerating produces new keys and signatures (ECDSA is randomized); commit the whole set.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="$HERE/../inspired.codes.RemotePulse.Worker.Tests/Vectors/sshsig"
NS="remotepulse-release@inspired.codes"
WORK="$(mktemp -d)"; trap 'rm -rf "$WORK"' EXIT
rm -rf "$OUT"; mkdir -p "$OUT"

cat > "$OUT/worker-release.json" <<'JSON'
{ "v": 1,
  "product": "remotepulse-worker",
  "version": "2.1.0",
  "tag": "worker-v2.1.0",
  "commit": "0123456789abcdef0123456789abcdef01234567",
  "issuedAt": "2026-12-01T12:00:00Z",
  "artifacts": [
    { "os": "windows-x64", "file": "RemotePulse-Worker-windows-x64.zip", "size": 1024, "sha256": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
    { "os": "linux-x64",   "file": "RemotePulse-Worker-linux-x64.zip",   "size": 2048, "sha256": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb" } ] }
JSON
M="$OUT/worker-release.json"

sign_plain() { # <key> <namespace> <out> [extra ssh-keygen args]
    local key=$1 ns=$2 out=$3; shift 3
    cp "$M" "$WORK/m"; ssh-keygen -q -Y sign -f "$WORK/$key" -n "$ns" "$@" "$WORK/m"; mv "$WORK/m.sig" "$OUT/$out"
}
ssh-keygen -q -t ecdsa -b 256 -N '' -C test-plain@vectors    -f "$WORK/plain"
ssh-keygen -q -t ecdsa -b 256 -N '' -C test-unpinned@vectors -f "$WORK/unpinned"
cp "$WORK/plain.pub" "$OUT/plain.pub"; cp "$WORK/unpinned.pub" "$OUT/unpinned.pub"
sign_plain plain    "$NS"  plain-valid.sig
sign_plain plain    file   plain-bad-namespace.sig
sign_plain plain    "$NS"  plain-bad-hash-sha256.sig -O hashalg=sha256
sign_plain unpinned "$NS"  plain-bad-unpinned-key.sig

(cd "$HERE" && dotnet run SkVectors.cs -- "$M" "$OUT")

# Real-token vector: signed on the release token (Nitrokey 3A Mini) during the feasibility
# test, with a throwaway non-resident key (application ssh:remotepulse-release-test).
# It can't be regenerated, so it lives in real-token/ and is copied in unchanged.
cp "$HERE/real-token/real-token.pub" "$HERE/real-token/real-token.sig" "$HERE/real-token/real-token-manifest.json" "$OUT/"
sed 's/0\.0\.1/0.0.2/g' "$OUT/real-token-manifest.json" > "$OUT/real-token-manifest-tampered.json"

# Structural negatives built from valid files.
cat "$OUT/plain-valid.sig" "$OUT/sk-valid-up-uv.sig" > "$OUT/bad-two-blocks.sig"
{ cat "$OUT/plain-valid.sig"; echo "trailing"; } > "$OUT/bad-trailing-text.sig"
sed 's/2\.1\.0/2.1.1/g' "$M" > "$OUT/worker-release-tampered.json"

# Cross-check with stock OpenSSH. It doesn't enforce the FIDO flags or our hash/mpint policy,
# so "ssh-keygen" below records what OpenSSH says, and "worker" what our verifier must say.
echo "plain $(cut -d' ' -f1,2 "$OUT/plain.pub")" > "$WORK/allowed-plain"
echo "sk $(cut -d' ' -f1,2 "$OUT/sk.pub")"       > "$WORK/allowed-sk"
echo "real-token $(cut -d' ' -f1,2 "$OUT/real-token.pub")" > "$WORK/allowed-real-token"
check() { # <file> <principal> <sig> <message>
    if ssh-keygen -Y verify -f "$WORK/allowed-$2" -I "$2" -n "$NS" -s "$OUT/$3" < "$OUT/$4" >/dev/null 2>&1; then echo ok; else echo reject; fi
}
fail=0
while IFS='|' read -r sig pin msg expect_ssh expect_worker why; do
    [ -z "$sig" ] && continue
    got=$(check x "$pin" "$sig" "$msg")
    [ "$got" = "$expect_ssh" ] || { echo "MISMATCH $sig: ssh-keygen says $got, expected $expect_ssh" >&2; fail=1; }
    printf '%-28s ssh-keygen=%-6s worker=%-6s %s\n' "$sig" "$got" "$expect_worker" "$why"
done < <(sed -n 's/^  *{ *"sig": *"\([^"]*\)", *"pin": *"\([^"]*\)", *"message": *"\([^"]*\)", *"sshKeygen": *"\([^"]*\)", *"worker": *"\([^"]*\)", *"why": *"\([^"]*\)".*/\1|\2|\3|\4|\5|\6/p' "$HERE/expected.json")
cp "$HERE/expected.json" "$OUT/expected.json"
exit $fail
