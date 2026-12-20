using System;
using System.Collections.Generic;
using System.IO;
using CertificatiWeb;

// Exercise the real provisioning transaction with simulated Apache and ACME commands.
internal static class TestKeepOpenProvisioning
{
    private const string Primary = "site.example.test";
    private const string Alias = "www.site.example.test";
    private const string Original = "Listen 80\r\nListen 443\r\n# Existing sites\r\n";

    public static int Main(string[] args)
    {
        ApachePortPolicy.Save("ApacheFixture", true);
        RunCase(args[0], "success", true, false);
        RunCase(args[0], "existing-http", true, true);
        RunCase(args[0], "failed-challenge", false, false);
        RunCase(args[0], "blocked-dns", false, false, true);
        Console.WriteLine("Keep-open provisioning: 4 passed (new HTTP, existing HTTP, rollback, DNS abort).");
        return 0;
    }

    private static void RunCase(string certificate, string name, bool success, bool existing, bool badDns = false)
    {
        string folder = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, name);
        Directory.CreateDirectory(folder);
        var domains = new List<string> { Primary, Alias };
        string configuration = Original + (existing ? VirtualHosts.BuildHttp(domains, folder, "existing") : "");
        var request = new ProvisioningRequest
        {
            Apache = new ApacheInstance(0, Path.Combine(folder, "httpd.exe"), "ApacheFixture"),
            Domains = domains, SiteFolder = folder, CertificateFolder = Path.Combine(folder, "certs"),
            VirtualHostsFile = Path.Combine(folder, "vhosts.conf"), Le64Executable = Path.Combine(folder, "le64.exe"),
            OpenSslExecutable = Path.Combine(folder, "openssl.exe")
        };
        File.WriteAllText(request.VirtualHostsFile, configuration);
        foreach (string tool in new[] { request.Apache.ExecutablePath, request.Le64Executable, request.OpenSslExecutable })
            File.WriteAllText(tool, "");

        string loaded = configuration;
        int reloads = 0;
        bool probed = false;
        bool dnsChecked = false;
        var provisioner = new SiteProvisioner((tool, arguments, timeout) =>
        {
            string content = File.ReadAllText(request.VirtualHostsFile);
            Assert(content.StartsWith(configuration, StringComparison.Ordinal), "Original configuration changed");
            if (tool == request.Apache.ExecutablePath)
            {
                if (arguments.Contains("DUMP_INCLUDES"))
                    return new CommandResult(0, " (*) " + request.VirtualHostsFile, "");
                Assert(dnsChecked && !badDns, "Apache action ran before successful DNS check");
                if (arguments.Contains("\"restart\"")) { loaded = content; reloads++; }
                return new CommandResult(0, "", "");
            }
            if (tool == request.Le64Executable)
            {
                Assert(probed && !loaded.Contains("<VirtualHost *:443>"), "ACME order");
                if (!success) return new CommandResult(1, "", "Simulated ACME failure");
                string identifier = InputParser.Identifier(Primary);
                File.Copy(certificate, Path.Combine(folder, "certificate_" + identifier + ".crt"));
                File.WriteAllText(Path.Combine(folder, identifier + ".key"), "fixture");
                return new CommandResult(100, "", "");
            }
            return new CommandResult(0, "fixture-public-key", "");
        }, (names, directory) =>
        {
            Assert(loaded.Contains("<VirtualHost *:80>") &&
                loaded.Contains("ServerName " + Primary) && loaded.Contains("ServerAlias " + Alias), "HTTP must be loaded first");
            Assert(reloads == (existing ? 0 : 1), "HTTP reload count");
            probed = true;
        }, (names, report) =>
        {
            dnsChecked = true;
            Assert(loaded == configuration && reloads == 0, "DNS must run before HTTP activation");
            if (badDns) throw new InvalidOperationException("Simulated DNS mismatch");
        });

        OperationResult result = provisioner.Configure(request, null);
        if (badDns)
        {
            Assert(dnsChecked && !probed && !result.Success && result.Message.Contains("Simulated DNS mismatch") &&
                reloads == 0 && File.ReadAllText(request.VirtualHostsFile) == configuration, "DNS must block before changes");
            return;
        }
        Assert(probed && result.Success == success, result.Message);
        Assert(reloads == (existing ? 1 : 2), "Final reload count");
        if (success)
            Assert(loaded.Contains("<VirtualHost *:443>") && loaded.IndexOf("<VirtualHost *:80>", StringComparison.Ordinal) ==
                loaded.LastIndexOf("<VirtualHost *:80>", StringComparison.Ordinal), "Expected one HTTP and one HTTPS block");
        else
            Assert(result.Message.Contains("codice 1") && loaded == configuration &&
                File.ReadAllText(request.VirtualHostsFile) == configuration, "Rollback after ACME failure");
    }

    private static void Assert(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
