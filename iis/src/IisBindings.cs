using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using CertificatiWeb;

namespace IisCertificati
{
    internal sealed class IisBinding
    {
        public long SiteId;
        public string SiteName;
        public string Information;
        public string Host;
        public int Port;
        public int Flags;
        public byte[] Hash;
        public string Store;
        public string Id { get { return SiteId.ToString(CultureInfo.InvariantCulture) + "/" + SiteName + "/" + Information; } }
        public bool Supported { get { return (Flags & 3) == 1 && InputParser.ValidDomain(Host); } }
    }

    internal sealed class IisCertificateDetails
    {
        public readonly DateTime Expiration;
        public readonly string Domains;

        public IisCertificateDetails(X509Certificate2 certificate)
        {
            Expiration = certificate.NotAfter;
            List<string> names = CertificateInspector.ReadDnsNames(certificate);
            if (names.Count == 0)
            {
                string name = certificate.GetNameInfo(X509NameType.DnsName, false);
                if (!string.IsNullOrWhiteSpace(name)) names.Add(name);
            }
            Domains = string.Join(", ", names.Distinct(StringComparer.OrdinalIgnoreCase));
        }

        public string Remaining(DateTime nowUtc)
        {
            TimeSpan timeLeft = Expiration.ToUniversalTime() - nowUtc;
            if (timeLeft <= TimeSpan.Zero) return "0 (scaduto)";
            return timeLeft.Days == 0 ? "0 (< 24 ore)" : timeLeft.Days.ToString(CultureInfo.InvariantCulture);
        }
    }

    internal sealed class IisSite
    {
        public readonly long Id;
        public readonly string Name;

        public IisSite(long id, string name) { Id = id; Name = name; }
        public override string ToString() { return Name; }
    }

    // Load the server's own IIS administration assembly. The executable can be built without IIS.
    internal static class IisBindings
    {
        internal static string Http80BackupFolder
        {
            get { return Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "backups"); }
        }

        private static IDisposable OpenManager()
        {
            string path = Path.Combine(Environment.SystemDirectory, @"inetsrv\Microsoft.Web.Administration.dll");
            if (!File.Exists(path))
                throw new InvalidOperationException("Installare IIS e gli strumenti di gestione IIS sul server.");
            return (IDisposable)Activator.CreateInstance(
                Assembly.LoadFrom(path).GetType("Microsoft.Web.Administration.ServerManager", true));
        }

        private static IisBinding Describe(dynamic site, dynamic binding)
        {
            string information = binding.BindingInformation;
            IisBinding result = new IisBinding
            {
                SiteId = site.Id, SiteName = site.Name, Information = information,
                Host = information.Substring(information.LastIndexOf(':') + 1),
                Port = ReadPort(information), Flags = (int)binding.SslFlags
            };
            if ((result.Flags & 2) == 0)
            {
                result.Hash = binding.CertificateHash;
                result.Store = binding.CertificateStoreName;
            }
            return result;
        }

        internal static int ReadPort(string information)
        {
            int last = information.LastIndexOf(':');
            int middle = last > 0 ? information.LastIndexOf(':', last - 1) : -1;
            int port;
            if (middle < 0 || !int.TryParse(information.Substring(middle + 1, last - middle - 1), out port))
                throw new InvalidOperationException("Binding IIS non riconosciuto: " + information);
            return port;
        }

        public static List<IisSite> Sites()
        {
            using (IDisposable manager = OpenManager())
            {
                List<IisSite> sites = new List<IisSite>();
                foreach (dynamic site in ((dynamic)manager).Sites)
                    sites.Add(new IisSite((long)site.Id, (string)site.Name));
                return sites.OrderBy(site => site.Name, StringComparer.CurrentCultureIgnoreCase).ToList();
            }
        }

        public static List<IisBinding> Http80()
        {
            using (IDisposable manager = OpenManager()) return Http80(manager);
        }

        private static List<IisBinding> Http80(IDisposable manager)
        {
            List<IisBinding> result = new List<IisBinding>();
            foreach (dynamic site in ((dynamic)manager).Sites)
                foreach (dynamic binding in site.Bindings)
                    if (IsHttp80((string)binding.Protocol, (string)binding.BindingInformation))
                        result.Add(new IisBinding { SiteId = site.Id, SiteName = site.Name, Information = binding.BindingInformation });
            return result;
        }

        internal static bool IsHttp80(string protocol, string information)
        {
            return string.Equals(protocol, "http", StringComparison.OrdinalIgnoreCase) && ReadPort(information) == 80;
        }

        public static string DisableHttp80(List<IisBinding> confirmed)
        {
            using (IDisposable manager = OpenManager())
            {
                List<IisBinding> current = Http80(manager);
                HashSet<string> expected = new HashSet<string>(confirmed.Select(item => item.Id), StringComparer.OrdinalIgnoreCase);
                if (!expected.SetEquals(current.Select(item => item.Id)))
                    throw new InvalidOperationException("I binding HTTP sono cambiati. Riaprire il riepilogo.");
                if (current.Count == 0) return null;

                string folder = Http80BackupFolder;
                Directory.CreateDirectory(folder);
                string path = Path.Combine(folder, "IIS-http80-" + DateTime.Now.ToString("yyyyMMdd-HHmmss-fff") + ".xml");
                new XDocument(new XElement("iisHttpBindings", current.Select(item => new XElement("binding",
                    new XAttribute("siteId", item.SiteId), new XAttribute("site", item.SiteName),
                    new XAttribute("protocol", "http"), new XAttribute("information", item.Information))))).Save(path);
                ApplicationLog.Write("IIS porta 80", "Backup: " + path);

                foreach (dynamic site in ((dynamic)manager).Sites)
                    for (int index = (int)site.Bindings.Count - 1; index >= 0; index--)
                    {
                        dynamic binding = site.Bindings[index];
                        if (IsHttp80((string)binding.Protocol, (string)binding.BindingInformation))
                            site.Bindings.RemoveAt(index);
                    }
                ((dynamic)manager).CommitChanges();
                if (Http80().Count != 0)
                    throw new InvalidOperationException("IIS non ha confermato la rimozione. Backup: " + path);
                return path;
            }
        }

        internal static List<IisBinding> ReadHttp80Backup(string path)
        {
            XElement root = XDocument.Load(path).Root;
            if (root == null || root.Name != "iisHttpBindings")
                throw new InvalidDataException("Il file selezionato non è un backup dei binding HTTP IIS.");

            List<IisBinding> bindings = new List<IisBinding>();
            foreach (XElement element in root.Elements("binding"))
            {
                long id;
                string name = (string)element.Attribute("site");
                string information = (string)element.Attribute("information");
                if (!long.TryParse((string)element.Attribute("siteId"), out id) || id <= 0 ||
                    string.IsNullOrWhiteSpace(name) || string.IsNullOrWhiteSpace(information) ||
                    information.Any(char.IsWhiteSpace) || !IsHttp80((string)element.Attribute("protocol"), information))
                    throw new InvalidDataException("Il backup contiene un binding HTTP non valido.");
                bindings.Add(new IisBinding { SiteId = id, SiteName = name, Information = information });
            }
            if (bindings.Count == 0 || bindings.Select(item => item.Information).Distinct(StringComparer.OrdinalIgnoreCase).Count() != bindings.Count)
                throw new InvalidDataException("Il backup è vuoto o contiene binding duplicati.");
            return bindings;
        }

        internal static int RestoreHttp80(List<IisBinding> requested)
        {
            using (IDisposable manager = OpenManager())
            {
                List<IisBinding> current = Http80(manager);
                var additions = new List<IisBinding>();
                foreach (IisBinding entry in requested)
                {
                    if (current.Any(item => SameHttpBinding(item, entry))) continue;
                    if (current.Any(item => string.Equals(item.Information, entry.Information, StringComparison.OrdinalIgnoreCase)))
                        throw new InvalidOperationException("Binding già assegnato a un altro sito: " + entry.Information);
                    additions.Add(entry);
                }

                if (additions.Count == 0) return 0;
                // Stage all changes in one ServerManager before saving the IIS configuration.
                foreach (IisBinding entry in additions)
                {
                    bool found = false;
                    foreach (dynamic site in ((dynamic)manager).Sites)
                    {
                        if ((long)site.Id != entry.SiteId ||
                            !string.Equals((string)site.Name, entry.SiteName, StringComparison.OrdinalIgnoreCase)) continue;
                        site.Bindings.Add(entry.Information, "http");
                        found = true;
                        break;
                    }
                    if (!found) throw new InvalidOperationException("Sito originale assente o rinominato: " + entry.SiteName);
                }

                ((dynamic)manager).CommitChanges();
                List<IisBinding> restored = Http80();
                if (requested.Any(entry => !restored.Any(item => SameHttpBinding(item, entry))))
                    throw new InvalidOperationException("IIS non ha confermato tutti i binding. Controllare la configurazione in Gestione IIS.");
                return additions.Count;
            }
        }

        private static bool SameHttpBinding(IisBinding first, IisBinding second)
        {
            return first.SiteId == second.SiteId &&
                string.Equals(first.SiteName, second.SiteName, StringComparison.OrdinalIgnoreCase) &&
                string.Equals(first.Information, second.Information, StringComparison.OrdinalIgnoreCase);
        }

        public static IisBinding ValidateNewHttps(IisSite site, string host)
        {
            if (!InputParser.ValidDomain(host) || host.IndexOf('.') < 0)
                throw new InvalidOperationException("Inserire un dominio DNS pubblico, senza wildcard.");
            if (!Sites().Any(item => item.Id == site.Id && string.Equals(item.Name, site.Name, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("Il sito IIS selezionato non esiste più.");
            if (List().Any(item => item.Port == 443 && string.Equals(item.Host, host, StringComparison.OrdinalIgnoreCase)))
                throw new InvalidOperationException("Esiste già un binding HTTPS per questo dominio sulla porta 443.");
            return new IisBinding { SiteId = site.Id, SiteName = site.Name, Host = host, Port = 443, Flags = 1,
                Information = "*:443:" + host };
        }

        public static void AddHttps(IisBinding target, byte[] hash, string store)
        {
            ValidateNewHttps(new IisSite(target.SiteId, target.SiteName), target.Host);
            using (IDisposable manager = OpenManager())
            {
                foreach (dynamic site in ((dynamic)manager).Sites)
                {
                    if ((long)site.Id != target.SiteId ||
                        !string.Equals((string)site.Name, target.SiteName, StringComparison.OrdinalIgnoreCase)) continue;
                    Type flagsType = manager.GetType().Assembly.GetType("Microsoft.Web.Administration.SslFlags", true);
                    dynamic sni = Enum.ToObject(flagsType, 1);
                    site.Bindings.Add(target.Information, hash, store, sni);
                    ((dynamic)manager).CommitChanges();
                    if (!SameCertificate(Resolve(target.Id), hash, store))
                        throw new InvalidOperationException("IIS non ha confermato il nuovo binding HTTPS. Verificarlo in Gestione IIS.");
                    return;
                }
            }
            throw new InvalidOperationException("Sito IIS non trovato durante il salvataggio.");
        }
        public static List<IisBinding> List()
        {
            using (IDisposable manager = OpenManager())
            {
                List<IisBinding> result = new List<IisBinding>();
                foreach (dynamic site in ((dynamic)manager).Sites)
                    foreach (dynamic binding in site.Bindings)
                        if (string.Equals((string)binding.Protocol, "https", StringComparison.OrdinalIgnoreCase))
                            result.Add(Describe(site, binding));
                return result;
            }
        }

        public static IisBinding Resolve(string id)
        {
            return Select(List(), id);
        }

        internal static IisBinding Select(List<IisBinding> bindings, string id)
        {
            IisBinding selected = bindings.SingleOrDefault(item => item.Id.Equals(id, StringComparison.OrdinalIgnoreCase));
            if (selected == null || !selected.Supported)
                throw new InvalidOperationException("Binding assente o non supportato. È necessario un binding HTTPS SNI con nome host.");
            if (bindings.Count(item => item.Port == selected.Port && (item.Flags & 1) == 1 &&
                item.Host.Equals(selected.Host, StringComparison.OrdinalIgnoreCase)) != 1)
                throw new InvalidOperationException("Il nome host e la porta SNI sono condivisi da più binding.");
            return selected;
        }

        public static DateTime ReadExpiration(IisBinding binding)
        {
            return ReadCertificate(binding, certificate => certificate.NotAfter);
        }

        public static IisCertificateDetails ReadDetails(IisBinding binding)
        {
            return ReadCertificate(binding, certificate => new IisCertificateDetails(certificate));
        }

        private static T ReadCertificate<T>(IisBinding binding, Func<X509Certificate2, T> read)
        {
            if (binding.Hash == null || binding.Hash.Length == 0 || string.IsNullOrEmpty(binding.Store))
                throw new InvalidOperationException("Il binding non ha un certificato associato.");
            using (X509Store store = new X509Store(binding.Store, StoreLocation.LocalMachine))
            {
                store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                X509Certificate2Collection certificates = store.Certificates;
                string thumbprint = BitConverter.ToString(binding.Hash).Replace("-", "");
                try
                {
                    foreach (X509Certificate2 certificate in certificates)
                        if (string.Equals(certificate.Thumbprint, thumbprint, StringComparison.OrdinalIgnoreCase))
                            return read(certificate);
                    throw new InvalidOperationException("Certificato assente dall'archivio Windows.");
                }
                finally { foreach (X509Certificate2 certificate in certificates) certificate.Dispose(); }
            }
        }

        public static void Update(IisBinding previous, byte[] hash, string store)
        {
            IisBinding current = Resolve(previous.Id);
            if (!SameCertificate(current, previous.Hash, previous.Store) || current.Flags != previous.Flags ||
                !string.Equals(current.SiteName, previous.SiteName, StringComparison.OrdinalIgnoreCase))
                throw new InvalidOperationException("Il binding è cambiato durante il rinnovo.");

            try
            {
                SetCertificate(current, hash, store);
                if (!SameCertificate(Resolve(current.Id), hash, store))
                    throw new InvalidOperationException("IIS non ha confermato il nuovo certificato.");
            }
            catch (Exception failure)
            {
                try
                {
                    IisBinding actual = Resolve(current.Id);
                    if (SameCertificate(actual, hash, store))
                        SetCertificate(actual, previous.Hash, previous.Store);
                    else if (!SameCertificate(actual, previous.Hash, previous.Store))
                        throw new InvalidOperationException("Il binding è stato modificato da un'altra operazione.");
                    if (!SameCertificate(Resolve(current.Id), previous.Hash, previous.Store))
                        throw new InvalidOperationException("Certificato precedente non confermato.");
                }
                catch (Exception rollback)
                {
                    throw new InvalidOperationException(failure.Message + " Ripristino: " + rollback.Message, failure);
                }
                throw;
            }
        }

        private static void SetCertificate(IisBinding target, byte[] hash, string store)
        {
            using (IDisposable manager = OpenManager())
            {
                foreach (dynamic site in ((dynamic)manager).Sites)
                {
                    if ((long)site.Id != target.SiteId) continue;
                    foreach (dynamic binding in site.Bindings)
                    {
                        if (!string.Equals((string)binding.Protocol, "https", StringComparison.OrdinalIgnoreCase) ||
                            !string.Equals((string)binding.BindingInformation, target.Information, StringComparison.OrdinalIgnoreCase)) continue;
                        if (!SameCertificate(Describe(site, binding), target.Hash, target.Store))
                            throw new InvalidOperationException("Il binding è cambiato prima del salvataggio.");
                        binding.CertificateStoreName = store;
                        binding.CertificateHash = hash;
                        ((dynamic)manager).CommitChanges();
                        return;
                    }
                }
                throw new InvalidOperationException("Binding IIS non trovato durante il salvataggio.");
            }
        }

        private static bool SameCertificate(IisBinding binding, byte[] hash, string store)
        {
            return binding.Hash != null && hash != null && binding.Hash.SequenceEqual(hash) &&
                string.Equals(binding.Store, store, StringComparison.OrdinalIgnoreCase);
        }
    }
}
