using System;
using System.IO;
using System.Linq;
using System.Management.Automation.Language;
using System.Threading.Tasks;
using Xunit;
using InspiredCodes.RemotePulse.Shared.Contracts;

namespace InspiredCodes.Client.PowerShellEngine.Tests;

/// <summary>
/// The App's predefined "Update Worker" script (src/Applications/.../App/Scripts). It is sent as
/// text and only ever parsed on the target machine, so a syntax slip would surface as a failed
/// update on a customer's PC - these tests catch it at build time instead.
/// </summary>
public class WorkerSelfUpdateScriptTests
{
    private static readonly string ScriptPath = Path.Combine(AppContext.BaseDirectory, "Update-RemotePulseWorker.ps1");

    [Fact]
    public void Script_AndTheRunnerItWritesOut_ParseWithoutErrors()
    {
        ScriptBlockAst ast = Parser.ParseFile(ScriptPath, out _, out ParseError[] errors);
        Assert.Empty(errors);

        // The detached runner is a single-quoted here-string written to disk at run time, so the
        // parse above sees it as plain text. Parse it on its own as well.
        var runner = ast.FindAll(node => node is StringConstantExpressionAst { StringConstantType: StringConstantType.SingleQuotedHereString }, true)
            .Cast<StringConstantExpressionAst>()
            .Single();
        Parser.ParseInput(runner.Value, out _, out ParseError[] runnerErrors);
        Assert.Empty(runnerErrors);
        Assert.Contains("Installer.ps1", runner.Value);
    }

    [Fact]
    public async Task Engine_ReportsFailure_WhenANativeCommandExitsNonZero_EvenWithStderrDiscarded()
    {
        // Why the next test exists. Found on the first live update (Bombus, 2026-10-20): the
        // update was scheduled fine, but "systemctl is-active" (exit 3) had already flagged
        // the result as failed.
        string script = OperatingSystem.IsWindows() ? "& cmd.exe /c exit 3 2>$null; 'after'" : "& sh -c 'exit 3' 2>$null; 'after'";

        PowerShellResult result = await new PowerShellEngine("TEST-DEVICE").ExecuteScriptAsync(script, ExecutionMode.RunWithHighestLocalPrivileges);

        Assert.Contains("after", result.Output);
        Assert.False(result.Success);
    }

    [Fact]
    public void Script_InProcessPart_OnlyRunsSystemctlCommandsThatExitZeroOnTheHappyPath()
    {
        ScriptBlockAst ast = Parser.ParseFile(ScriptPath, out _, out _);

        // The detached runner is a here-string, so these are only the commands the Worker itself
        // runs - the ones whose exit codes decide whether the App shows success.
        var systemctlCalls = ast.FindAll(node => node is CommandAst c && c.GetCommandName() == "systemctl", true)
            .Cast<CommandAst>()
            .ToList();

        Assert.NotEmpty(systemctlCalls);
        foreach (CommandAst call in systemctlCalls)
        {
            string verb = call.CommandElements[1].Extent.Text;
            if (verb == "reset-failed")
            {
                // Exits 1 when there's nothing to reset, so only for a unit known to be failed.
                Ast? node = call.Parent;
                while (node is not null and not IfStatementAst) node = node.Parent;
                var guard = Assert.IsType<IfStatementAst>(node);
                Assert.Contains("\"failed\"", guard.Clauses[0].Item1.Extent.Text);
            }
            else
            {
                Assert.Equal("show", verb);
            }
        }
    }

    [Fact]
    public async Task Script_RefusesToRunWithoutSystemOrRootRights()
    {
        // Run elevated, the script would go on to schedule a real update of this machine's
        // Worker (Bombus has one), so only the refusal path is exercised here.
        if (Environment.IsPrivilegedProcess)
        {
            Assert.Skip("Running as root/Administrator - the script would schedule a real update.");
        }

        var engine = new PowerShellEngine("TEST-DEVICE");
        PowerShellResult result = await engine.ExecuteScriptAsync(
            await File.ReadAllTextAsync(ScriptPath, TestContext.Current.CancellationToken),
            ExecutionMode.RunWithHighestLocalPrivileges);

        Assert.False(result.Success);
        Assert.Contains("must be sent with ExecutionMode RunWithHighestLocalPrivileges", result.CombinedOutput);
    }

    [Fact]
    public void Script_UsesOnPcVersionCheck_RequiresSignedVerificationFrom210_AndDropsLegacyPins()
    {
        string outer = File.ReadAllText(ScriptPath);
        ScriptBlockAst ast = Parser.ParseFile(ScriptPath, out _, out ParseError[] errors);
        Assert.Empty(errors);

        string runner = ast.FindAll(node => node is StringConstantExpressionAst { StringConstantType: StringConstantType.SingleQuotedHereString }, true)
            .Cast<StringConstantExpressionAst>()
            .Single()
            .Value;

        // Unused compiled-in SHA pins and blind fallback were removed per Track C spec.
        Assert.DoesNotContain("ExpectedWindowsSha256", outer);
        Assert.DoesNotContain("ExpectedLinuxSha256", outer);
        Assert.DoesNotContain("updating without a version check", outer);

        // Signed verification boundary: >= 2.1.0 checked on disk, --verify-release invoked with JSON + local hash check.
        Assert.Contains("[version]\"2.1.0\"", outer);
        Assert.Contains("worker-release.json", outer);
        Assert.Contains("[version]\"2.1.0\"", runner);
        Assert.Contains("--verify-release", runner);
        Assert.Contains("worker-release.json.sig", runner);
        Assert.Contains("worker-release.json.sig2", runner);
        Assert.Contains("Assert-AdminOwnedNonLink", runner);
        Assert.Contains("$verdict.ok -ne $true", runner);
        Assert.Contains("Get-FileHash", runner);
    }

    [Fact]
    public void GetWorkerScript_ParsesCleanly_AndIntegratesInstalledVerifier()
    {
        string getWorkerPath = Path.GetFullPath(Path.Combine(
            AppContext.BaseDirectory, "..", "..", "..", "..", "..",
            "src", "Applications", "inspired.codes.RemotePulse.App", "wwwroot", "get-worker.ps1"));
        Assert.True(File.Exists(getWorkerPath), $"Expected get-worker.ps1 at {getWorkerPath}");

        Parser.ParseFile(getWorkerPath, out _, out ParseError[] errors);
        Assert.Empty(errors);

        string text = File.ReadAllText(getWorkerPath);
        Assert.Contains("--verify-release", text);
        Assert.Contains("worker-release.json.sig", text);
        Assert.Contains("[version]\"2.1.0\"", text);
        Assert.Contains("$verdict.ok -ne $true", text);
    }

    [Fact]
    public async Task CallerVerdictCheck_RefusesSimulatedOldWorkerExitZero()
    {
        // Spec §4.4 / §9: a pre-2.1.0 Worker prints "Unknown argument: --verify-release" and exits 0.
        // The caller's JSON verdict check MUST fail closed on that output even with exit code 0.
        string checkSnippet = """
            $vExit = 0
            $vOutText = "Unknown argument: --verify-release"
            $vLines = @($vOutText -split '\r?\n' | Where-Object { $_.Trim().Length -gt 0 })
            if ($vExit -ne 0 -or $vLines.Count -ne 1) { throw "bad exit" }
            $verdict = try { $vLines[0] | ConvertFrom-Json } catch { throw "Verifier output is not valid JSON" }
            if ($verdict.ok -ne $true) { throw "rejected" }
            "ACCEPTED"
            """;

        var engine = new PowerShellEngine("TEST-DEVICE");
        PowerShellResult result = await engine.ExecuteScriptAsync(checkSnippet, ExecutionMode.RunAsCurrentUser);

        Assert.False(result.Success);
        Assert.DoesNotContain("ACCEPTED", result.Output);
        Assert.Contains("not valid JSON", result.CombinedOutput);
    }

    [Fact]
    public void ShippedPowerShellScripts_NeverUseControlFlowKeywordsAsBareCommandNames()
    {
        // Catches the PowerShell footgun `Join-Path $x (if (...) { ... })` where (...) parses
        // `if` as a CommandAst rather than a subexpression `$(if ...)`, passing AST parse but
        // throwing CommandNotFoundException at runtime.
        string[] keywords = ["if", "elseif", "else", "foreach", "for", "while", "do", "switch", "try", "trap"];
        string repoRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, "..", "..", "..", "..", ".."));

        string[] scriptPaths =
        [
            Path.Combine(repoRoot, "src", "Applications", "inspired.codes.RemotePulse.App", "Scripts", "Update-RemotePulseWorker.ps1"),
            Path.Combine(repoRoot, "src", "Applications", "inspired.codes.RemotePulse.App", "wwwroot", "get-worker.ps1"),
            Path.Combine(repoRoot, "src", "Applications", "inspired.codes.RemotePulse.Worker", "distribution", "Installer.ps1"),
            Path.Combine(repoRoot, "src", "Applications", "inspired.codes.RemotePulse.Worker", "distribution", "Uninstaller.ps1"),
            Path.Combine(repoRoot, "deploy", "Package-WorkerRelease.ps1")
        ];

        var violations = new System.Collections.Generic.List<string>();

        void CheckAst(string label, ScriptBlockAst ast)
        {
            foreach (CommandAst cmd in ast.FindAll(n => n is CommandAst, true).Cast<CommandAst>())
            {
                string? name = cmd.GetCommandName();
                if (name is not null && keywords.Contains(name, StringComparer.OrdinalIgnoreCase))
                {
                    violations.Add($"{label}:{cmd.Extent.StartLineNumber}: '{name}' parsed as command in `{cmd.Extent.Text}`");
                }
            }
        }

        foreach (string path in scriptPaths)
        {
            Assert.True(File.Exists(path), $"Expected script at {path}");
            ScriptBlockAst ast = Parser.ParseFile(path, out _, out ParseError[] errors);
            Assert.Empty(errors);
            CheckAst(Path.GetRelativePath(repoRoot, path), ast);

            if (path.EndsWith("Update-RemotePulseWorker.ps1", StringComparison.Ordinal))
            {
                string runner = ast.FindAll(n => n is StringConstantExpressionAst { StringConstantType: StringConstantType.SingleQuotedHereString }, true)
                    .Cast<StringConstantExpressionAst>()
                    .Single()
                    .Value;
                ScriptBlockAst runnerAst = Parser.ParseInput(runner, out _, out ParseError[] runnerErrors);
                Assert.Empty(runnerErrors);
                CheckAst("Invoke-SelfUpdate.ps1 (runner here-string)", runnerAst);
            }
        }

        Assert.Empty(violations);
    }
}
