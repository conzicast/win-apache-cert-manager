using System;
using System.IO;
using System.Linq;
using System.Net;
using CertificatiWeb;

internal static class TestPublicDnsPreflight
{
    private const string Empty = "{\"Status\":0}";
    private const string Ipv4 = "{\"Status\":0,\"Answer\":[{\"type\":5,\"data\":\"origin.example.test.\"},{\"type\":1,\"data\":\"192.0.2.1\"}]}";
    private const string Ipv6 = "{\"Status\":0,\"Answer\":[{\"type\":28,\"data\":\"2001:db8::1\"}]}";

    public static void Main(string[] args)
    {
        int queries = 0;
        var domains = new[] { "site.example.test", "www.site.example.test" };
        PublicDnsPreflight.Check(domains, message => { }, (endpoint, domain, type) =>
        {
            queries++;
            return type == 1 ? Ipv4 : Empty;
        });
        if (queries != 8) throw new InvalidOperationException("Expected A and AAAA on both providers for both names");
        if (!PublicDnsPreflight.ReadAddresses(Ipv4, 1).SequenceEqual(new[] { "192.0.2.1" }))
            throw new InvalidOperationException("Expected the address following the CNAME");
        PublicDnsPreflight.Check(domains, message => { }, (endpoint, domain, type) => type == 1 ? Ipv4 : Ipv6);
        ExpectFailure(domains, (endpoint, domain, type) => type == 1 ? Ipv4 :
            (endpoint.Contains("google") ? Ipv6 : Empty), "discordanti");
        ExpectFailure(domains, (endpoint, domain, type) => Empty, "Nessun indirizzo");
        ExpectFailure(domains, (endpoint, domain, type) => "{\"Status\":2}", "stato DNS 2");
        ExpectFailure(domains, (endpoint, domain, type) => "{\"TC\":true,\"Status\":0}", "incompleta");
        ExpectFailure(domains, (endpoint, domain, type) => { throw new WebException("timeout fixture"); }, "Google");
        Console.WriteLine("Public DNS: 8 passed (names, CNAME, dual-stack, mismatch, empty, SERVFAIL, truncated, unavailable).");
        if (args.Length != 0) PublicDnsPreflight.Check(args, Console.WriteLine);
    }

    private static void ExpectFailure(string[] domains, Func<string, string, int, string> query, string expected)
    {
        try { PublicDnsPreflight.Check(domains, message => { }, query); }
        catch (InvalidOperationException failure)
        {
            if (failure.Message.Contains(expected)) return;
            throw;
        }
        throw new InvalidOperationException("Expected failure: " + expected);
    }
}
