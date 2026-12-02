using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Threading;
using System.Threading.Tasks;
using System.Xml.Linq;
using CertificatiWeb;

namespace IisCertificati
{
    internal sealed class IisProfiles
    {
        private static readonly string FileName = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "GestioneCertificatiIIS.profiles.xml");
        public string Le64 = @"C:\server\ssl-le64\le64.exe";
        public string OpenSsl = @"C:\server\ssl-le64\openssl.exe";
        public readonly HashSet<string> Bindings = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        public static IisProfiles Load()
        {
            IisProfiles settings = new IisProfiles();
            if (!File.Exists(FileName)) return settings;
            XElement root = XDocument.Load(FileName).Root;
            if (root == null || root.Name != "iisRenewalProfiles")
                throw new InvalidDataException("Formato dei profili IIS non valido.");
            settings.Le64 = (string)root.Element("le64") ?? settings.Le64;
            settings.OpenSsl = (string)root.Element("openssl") ?? settings.OpenSsl;
            foreach (XElement item in root.Elements("binding"))
            {
                string id = (string)item.Attribute("id");
                if (string.IsNullOrWhiteSpace(id)) throw new InvalidDataException("Profilo IIS senza identificativo.");
                settings.Bindings.Add(id);
            }
            return settings;
        }

        public void Save()
        {
            string temporary = FileName + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                new XDocument(new XElement("iisRenewalProfiles", new XElement("le64", Le64),
                    new XElement("openssl", OpenSsl), Bindings.OrderBy(item => item).Select(item =>
                        new XElement("binding", new XAttribute("id", item))))).Save(temporary);
                if (File.Exists(FileName)) File.Replace(temporary, FileName, null);
                else File.Move(temporary, FileName);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }

        public void ValidateTools()
        {
            RequestValidator.FileExists(Le64, "Client ACME le64.exe");
            RequestValidator.FileExists(OpenSsl, "OpenSSL");
            if (!Path.IsPathRooted(Le64) || !Path.IsPathRooted(OpenSsl))
                throw new InvalidOperationException("Usare percorsi completi per le64 e OpenSSL.");
        }
    }

    internal static class IisRenewal
    {
        internal const int RenewalDays = 20;
        private const int IssueCode = 100;
        private const int AcmePort = 80;
        private const int AcmeTimeout = 900000;

        public static bool Run()
        {
            try
            {
                return Exclusive(() =>
                {
                    IisProfiles settings = IisProfiles.Load();
                    if (settings.Bindings.Count == 0) throw new InvalidOperationException("Nessun binding IIS selezionato.");
                    settings.ValidateTools();
                    bool ok = true;
                    foreach (string id in settings.Bindings.OrderBy(item => item))
                    {
                        try { Renew(settings, IisBindings.Resolve(id)); }
                        catch (Exception exception)
                        {
                            ok = false;
                            ApplicationLog.Write("IIS rinnovi", id + ": " + exception.Message);
                        }
                    }
                    return ok;
                });
            }
            catch (Exception exception)
            {
                ApplicationLog.Write("IIS rinnovi", exception.Message);
                return false;
            }
        }

        internal static T Exclusive<T>(Func<T> action)
        {
            using (Mutex gate = new Mutex(false, @"Global\2LAB.GestioneCertificatiIIS"))
            {
                bool acquired = false;
                try
                {
                    try { acquired = gate.WaitOne(0); }
                    catch (AbandonedMutexException) { acquired = true; }
                    if (!acquired) throw new InvalidOperationException("Rinnovo o salvataggio IIS già in corso.");
                    return action();
                }
                finally { if (acquired) gate.ReleaseMutex(); }
            }
        }

        internal static bool IsDue(DateTime expiryUtc, DateTime nowUtc)
        {
            return expiryUtc <= nowUtc.AddDays(RenewalDays);
        }

        public static void Create(IisSite site, string host, string le64, string openssl)
        {
            Exclusive(() =>
            {
                IisProfiles settings = IisProfiles.Load();
                settings.Le64 = le64;
                settings.OpenSsl = openssl;
                settings.ValidateTools();
                IisBinding binding = IisBindings.ValidateNewHttps(site, host);
                ObtainAndInstall(settings, binding, null);
                settings.Bindings.Add(binding.Id);
                try { settings.Save(); }
                catch (Exception exception)
                {
                    throw new InvalidOperationException("HTTPS creato. Per attivare i rinnovi selezionare il nuovo binding e salvare. " +
                        exception.Message, exception);
                }
                ApplicationLog.Write("IIS emissione", host + ": HTTPS configurato e rinnovo registrato.");
                return true;
            });
        }

        private static void Renew(IisProfiles settings, IisBinding binding)
        {
            DateTime oldExpiry = IisBindings.ReadExpiration(binding).ToUniversalTime();
            if (!IsDue(oldExpiry, DateTime.UtcNow))
            {
                ApplicationLog.Write("IIS rinnovi", binding.Host + ": rinnovo non ancora necessario.");
                return;
            }

            ObtainAndInstall(settings, binding, oldExpiry);
            ApplicationLog.Write("IIS rinnovi", binding.Host + ": binding HTTPS aggiornato. Scadenza " +
                IisBindings.ReadExpiration(IisBindings.Resolve(binding.Id)).ToString("dd/MM/yyyy HH:mm"));
        }

        private static void ObtainAndInstall(IisProfiles settings, IisBinding binding, DateTime? oldExpiry)
        {
            if (IisBindings.Http80().Count > 0)
                throw new InvalidOperationException("IIS ha binding HTTP sulla porta 80. Usare Disattiva porta 80 dopo aver controllato i siti coinvolti.");
            if (ChallengeListener.IsListening(AcmePort))
                throw new InvalidOperationException("TCP 80 è già in ascolto. Verificare gli altri servizi del server.");
            string state = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "acme-iis");
            Directory.CreateDirectory(state);
            string folder = Path.Combine(state, binding.Host.ToLowerInvariant());
            Directory.CreateDirectory(folder);
            string certificate = Path.Combine(folder, "certificate.crt");
            string key = Path.Combine(folder, "certificate.key");
            if (!File.Exists(certificate) || !File.Exists(key) || IsDue(ReadExpiryUtc(certificate), DateTime.UtcNow))
                Issue(settings, binding.Host, state, folder, certificate, key);

            CertificateInspector.ValidateDomainsAndDates(certificate, new[] { binding.Host });
            if (oldExpiry.HasValue && ReadExpiryUtc(certificate) <= oldExpiry.Value)
                throw new InvalidOperationException("Il nuovo certificato non estende la validità del binding.");
            IisCertificateInstaller.Install(settings.OpenSsl, certificate, key, folder, (hash, store) =>
            {
                if (oldExpiry.HasValue) IisBindings.Update(binding, hash, store);
                else IisBindings.AddHttps(binding, hash, store);
            });
        }

        private static DateTime ReadExpiryUtc(string path)
        {
            using (X509Certificate2 certificate = new X509Certificate2(path))
                return certificate.NotAfter.ToUniversalTime();
        }

        private static void Issue(IisProfiles settings, string host, string state, string folder, string certificate, string key)
        {
            // Only ACME tokens are written to the served folder. Keys and CSRs stay outside it.
            string tokens = Path.Combine(folder, "challenge-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(tokens);
            try
            {
                string[] arguments = { "--key", Path.Combine(state, "account.key"), "--csr", Path.Combine(folder, "request.csr"),
                    "--csr-key", key, "--crt", certificate, "--domains", host, "--generate-missing", "--live", "--unlink",
                    "--path", Paths.Apache(tokens), "--issue-code", IssueCode.ToString() };
                CommandResult result;
                using (new ChallengeListener(host, tokens, AcmePort))
                {
                    ApplicationLog.Write("IIS challenge", host + ": porta 80 aperta.");
                    result = ProcessRunner.Run(settings.Le64, CommandLine.Join(arguments), AcmeTimeout);
                }
                ApplicationLog.Write("IIS challenge", host + ": porta 80 chiusa. Codice le64: " + result.ExitCode);
                if (result.ExitCode != IssueCode)
                    throw new InvalidOperationException("le64 non ha emesso il certificato (" + result.ExitCode + "): " + result.Combined.Trim());
            }
            finally
            {
                // A failed client may leave tokens. Remove files from this unique directory only.
                try
                {
                    foreach (string file in Directory.GetFiles(tokens)) File.Delete(file);
                    Directory.Delete(tokens);
                }
                catch (IOException exception) { ApplicationLog.Write("IIS challenge", exception.Message); }
                catch (UnauthorizedAccessException exception) { ApplicationLog.Write("IIS challenge", exception.Message); }
            }
        }
    }

    internal static class IisCertificateInstaller
    {
        private const string Store = "My";

        public static void Install(string openssl, string certificate, string key, string workFolder, Action<byte[], string> applyBinding)
        {
            string pfx = Path.Combine(workFolder, Guid.NewGuid().ToString("N") + ".pfx");
            string password = Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N");
            X509Certificate2Collection imported = new X509Certificate2Collection();
            try
            {
                ExportPfx(openssl, certificate, key, pfx, password);
                // Verify the chain before persisting a machine key or changing IIS.
                imported.Import(pfx, password, X509KeyStorageFlags.EphemeralKeySet);
                byte[] leafHash;
                using (X509Certificate2 expected = new X509Certificate2(certificate)) leafHash = expected.GetCertHash();
                X509Certificate2 leaf = FindLeaf(imported, leafHash);
                InstallIntermediates(leaf, imported);
                using (X509Certificate2 persisted = new X509Certificate2(pfx, password,
                    X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet))
                using (X509Store personal = new X509Store(StoreName.My, StoreLocation.LocalMachine))
                {
                    if (!persisted.HasPrivateKey || !persisted.GetCertHash().SequenceEqual(leafHash))
                        throw new InvalidOperationException("Il pacchetto contiene un certificato o una chiave inattesi.");
                    personal.Open(OpenFlags.ReadWrite);
                    personal.Add(persisted);
                }
                applyBinding(leafHash, Store);
            }
            finally
            {
                foreach (X509Certificate2 item in imported) item.Dispose();
                try { if (File.Exists(pfx)) File.Delete(pfx); }
                catch (IOException exception) { ApplicationLog.Write("IIS PFX", exception.Message); }
                catch (UnauthorizedAccessException exception) { ApplicationLog.Write("IIS PFX", exception.Message); }
            }
        }

        private static X509Certificate2 FindLeaf(X509Certificate2Collection certificates, byte[] hash)
        {
            X509Certificate2 leaf = certificates.Cast<X509Certificate2>().FirstOrDefault(item =>
                item.HasPrivateKey && item.GetCertHash().SequenceEqual(hash));
            if (leaf == null) throw new InvalidOperationException("Chiave privata associata al certificato non trovata.");
            return leaf;
        }

        private static void InstallIntermediates(X509Certificate2 leaf, X509Certificate2Collection included)
        {
            using (X509Chain chain = new X509Chain(true))
            {
                chain.ChainPolicy.ExtraStore.AddRange(included);
                chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                chain.ChainPolicy.UrlRetrievalTimeout = TimeSpan.FromSeconds(15);
                chain.ChainPolicy.ApplicationPolicy.Add(new System.Security.Cryptography.Oid("1.3.6.1.5.5.7.3.1"));
                if (!chain.Build(leaf))
                    throw new InvalidOperationException("Catena TLS non attendibile: " +
                        string.Join(", ", chain.ChainStatus.Select(status => status.Status.ToString()).ToArray()));
                if (chain.ChainElements.Count <= 2) return;
                using (X509Store ca = new X509Store(StoreName.CertificateAuthority, StoreLocation.LocalMachine))
                {
                    ca.Open(OpenFlags.ReadWrite);
                    for (int index = 1; index < chain.ChainElements.Count - 1; index++)
                        ca.Add(chain.ChainElements[index].Certificate);
                }
            }
        }

        private static void ExportPfx(string openssl, string certificate, string key, string pfx, string password)
        {
            ProcessStartInfo info = new ProcessStartInfo
            {
                FileName = openssl,
                Arguments = CommandLine.Join(new[] { "pkcs12", "-export", "-in", certificate, "-inkey", key,
                    "-out", pfx, "-passout", "env:IIS_CERT_PFX_PASSWORD", "-keypbe", "PBE-SHA1-3DES",
                    "-certpbe", "PBE-SHA1-3DES", "-macalg", "sha1" }),
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true,
                WorkingDirectory = Path.GetDirectoryName(openssl)
            };
            info.EnvironmentVariables["IIS_CERT_PFX_PASSWORD"] = password;
            using (Process process = Process.Start(info))
            {
                Task<string> output = process.StandardOutput.ReadToEndAsync();
                Task<string> error = process.StandardError.ReadToEndAsync();
                if (!process.WaitForExit(60000))
                {
                    if (!process.HasExited) process.Kill();
                    throw new TimeoutException("OpenSSL: creazione del PFX scaduta.");
                }
                Task.WaitAll(output, error);
                if (process.ExitCode != 0)
                    throw new InvalidOperationException("OpenSSL: " + (output.Result + error.Result).Trim());
            }
        }
    }
}
