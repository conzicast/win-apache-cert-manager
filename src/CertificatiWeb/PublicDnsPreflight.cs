using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Json;
using System.Text;

namespace CertificatiWeb
{
    // Compare public DNS answers before HTTP-01 changes any server state.
    internal static class PublicDnsPreflight
    {
        private const int TimeoutMilliseconds = 5000;
        private const int MaxResponseBytes = 65536;
        private const int A = 1;
        private const int Aaaa = 28;
        private const string Google = "https://dns.google/resolve";
        private const string Cloudflare = "https://cloudflare-dns.com/dns-query";

        public static void Check(IEnumerable<string> domains, Action<string> report)
        {
            // Older .NET Framework hosts can default to TLS versions that DoH servers reject.
            if (ServicePointManager.SecurityProtocol != 0)
                ServicePointManager.SecurityProtocol |= SecurityProtocolType.Tls12;
            Check(domains, report, Download);
        }

        internal static void Check(IEnumerable<string> domains, Action<string> report, Func<string, string, int, string> query)
        {
            foreach (string domain in domains)
            {
                string[] google4 = Resolve(query, "Google", Google, domain, A);
                string[] google6 = Resolve(query, "Google", Google, domain, Aaaa);
                string[] cloudflare4 = Resolve(query, "Cloudflare", Cloudflare, domain, A);
                string[] cloudflare6 = Resolve(query, "Cloudflare", Cloudflare, domain, Aaaa);
                string summary = domain + " | Google: " + Describe(google4, google6) +
                    " | Cloudflare: " + Describe(cloudflare4, cloudflare6);
                report(summary);

                if (!google4.SequenceEqual(cloudflare4) || !google6.SequenceEqual(cloudflare6))
                    throw new InvalidOperationException("DNS pubblici discordanti. " + summary +
                        ". Controllare i record A/AAAA e riprovare quando le risposte coincidono.");
                if (google4.Length == 0 && google6.Length == 0)
                    throw new InvalidOperationException("Nessun indirizzo A o AAAA pubblico per " + domain + ".");
                if (google6.Length > 0)
                    report(domain + ": IPv6 presente. Anche gli indirizzi AAAA devono poter servire la challenge HTTP-01.");
            }
        }

        private static string[] Resolve(Func<string, string, int, string> query, string provider, string endpoint, string domain, int type)
        {
            string record = type == A ? "A" : "AAAA";
            try { return ReadAddresses(query(endpoint, domain, type), type); }
            catch (Exception error)
            {
                if (!(error is WebException || error is IOException || error is InvalidDataException || error is SerializationException ||
                    error is System.Xml.XmlException || error is System.Security.SecurityException)) throw;
                var webError = error as WebException;
                if (webError != null && webError.Response != null) webError.Response.Close();
                throw new InvalidOperationException("Verifica DNS non riuscita per " + domain + " (" + provider +
                    ", " + record + "): " + error.Message, error);
            }
        }

        private static string Download(string endpoint, string domain, int type)
        {
            HttpWebRequest request = (HttpWebRequest)WebRequest.Create(endpoint + "?name=" +
                Uri.EscapeDataString(domain) + "&type=" + (type == A ? "A" : "AAAA"));
            request.Accept = "application/dns-json";
            request.AllowAutoRedirect = false;
            request.Timeout = TimeoutMilliseconds;
            request.ReadWriteTimeout = TimeoutMilliseconds;
            using (HttpWebResponse response = (HttpWebResponse)request.GetResponse())
            using (Stream stream = response.GetResponseStream())
            using (MemoryStream body = new MemoryStream())
            {
                if (response.StatusCode != HttpStatusCode.OK || stream == null)
                    throw new IOException("Risposta HTTPS inattesa: " + (int)response.StatusCode);
                byte[] buffer = new byte[4096];
                int count;
                while ((count = stream.Read(buffer, 0, buffer.Length)) > 0)
                {
                    if (body.Length + count > MaxResponseBytes) throw new IOException("Risposta DNS troppo grande.");
                    body.Write(buffer, 0, count);
                }
                return Encoding.UTF8.GetString(body.ToArray());
            }
        }

        internal static string[] ReadAddresses(string json, int type)
        {
            DnsReply reply;
            using (MemoryStream stream = new MemoryStream(Encoding.UTF8.GetBytes(json)))
                reply = (DnsReply)new DataContractJsonSerializer(typeof(DnsReply)).ReadObject(stream);
            if (reply == null || reply.Truncated) throw new InvalidDataException("Risposta DNS incompleta.");
            if (reply.Status == 3) return new string[0]; // NXDOMAIN
            if (reply.Status != 0) throw new InvalidDataException("Il resolver ha restituito lo stato DNS " + reply.Status + ".");
            HashSet<string> addresses = new HashSet<string>(StringComparer.Ordinal);
            foreach (DnsAnswer answer in reply.Answers ?? new DnsAnswer[0])
            {
                if (answer == null || answer.Type != type) continue;
                IPAddress address;
                if (!IPAddress.TryParse(answer.Data, out address) ||
                    address.AddressFamily != (type == A ? AddressFamily.InterNetwork : AddressFamily.InterNetworkV6))
                    throw new InvalidDataException("Indirizzo DNS non valido.");
                addresses.Add(address.ToString());
            }
            return addresses.OrderBy(value => value, StringComparer.Ordinal).ToArray();
        }

        private static string Describe(string[] ipv4, string[] ipv6)
        {
            return "A " + (ipv4.Length == 0 ? "assente" : string.Join(", ", ipv4)) +
                "; AAAA " + (ipv6.Length == 0 ? "assente" : string.Join(", ", ipv6));
        }

        [DataContract]
        private sealed class DnsReply
        {
            [DataMember(IsRequired = true)] public int Status { get; set; }
            [DataMember(Name = "TC")] public bool Truncated { get; set; }
            [DataMember(Name = "Answer")] public DnsAnswer[] Answers { get; set; }
        }

        [DataContract]
        private sealed class DnsAnswer
        {
            [DataMember(Name = "type", IsRequired = true)] public int Type { get; set; }
            [DataMember(Name = "data", IsRequired = true)] public string Data { get; set; }
        }
    }
}
