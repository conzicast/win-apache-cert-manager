using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Xml.Linq;

namespace CertificatiWeb
{
    internal static class ApachePortPolicy
    {
        private static readonly string SettingsPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory,
            "GestioneCertificati.apache.xml");

        public static bool KeepOpen(string service)
        {
            XElement setting = FindService(Load(), service);
            return setting != null && (bool)setting.Attribute("keepPort80Open");
        }

        public static void Save(string service, bool keepOpen)
        {
            XElement settings = Load();
            XElement previous = FindService(settings, service);
            if (previous != null) previous.Remove();
            settings.Add(new XElement("service", new XAttribute("name", service), new XAttribute("keepPort80Open", keepOpen)));
            string temporary = SettingsPath + "." + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                settings.Save(temporary);
                if (File.Exists(SettingsPath)) File.Replace(temporary, SettingsPath, null);
                else File.Move(temporary, SettingsPath);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }

        private static XElement FindService(XElement settings, string service)
        {
            return settings.Elements("service").SingleOrDefault(item =>
                string.Equals((string)item.Attribute("name"), service, StringComparison.OrdinalIgnoreCase));
        }

        private static XElement Load()
        {
            // A missing file keeps the previous behavior. An unreadable file blocks the operation.
            XElement settings;
            try { settings = XElement.Load(SettingsPath); }
            catch (FileNotFoundException) { return new XElement("apachePortPolicy"); }
            if (settings.Name != "apachePortPolicy") throw new InvalidDataException("Formato delle impostazioni Apache non valido.");
            return settings;
        }
    }

    // The persistent configuration stays closed. Apache gets the challenge
    // listener through service startup arguments for one service run only.
    internal sealed class ApachePort80
    {
        private const string LockName = @"Global\2LAB.GestioneCertificati.Port80";
        private const string Listener = "Listen 80";
        private const string DisabledPrefix = "# GestioneCertificati: ";
        private static readonly TimeSpan ServiceTimeout = TimeSpan.FromSeconds(45);
        private static readonly Encoding ByteEncoding = Encoding.GetEncoding(28591);
        private readonly ProvisioningRequest request;
        private readonly Func<string, string, CommandResult> run;

        public ApachePort80(ProvisioningRequest request, Func<string, string, CommandResult> run)
        {
            if (string.IsNullOrWhiteSpace(request.Apache.ServiceName))
                throw new InvalidOperationException("La gestione della porta 80 richiede Apache installato come servizio Windows.");
            this.request = request;
            this.run = run;
        }

        public static T Exclusive<T>(Func<T> action, int waitMilliseconds = 0)
        {
            using (Mutex gate = new Mutex(false, LockName))
            {
                bool acquired = false;
                try
                {
                    try { acquired = gate.WaitOne(waitMilliseconds); }
                    catch (AbandonedMutexException) { acquired = true; }
                    if (!acquired) throw new InvalidOperationException("Operazione Apache già in corso.");
                    return action();
                }
                finally { if (acquired) gate.ReleaseMutex(); }
            }
        }

        public void EnsureClosed()
        {
            string vhosts = Path.GetFullPath(request.VirtualHostsFile);
            List<string> files = IncludedFiles();
            if (!files.Contains(vhosts, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("Il file VirtualHost non è incluso dal servizio Apache selezionato.");

            Dictionary<string, string> originals = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            Dictionary<string, string> updated = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            bool hasHttps = false;
            foreach (string file in files)
            {
                string original = ByteEncoding.GetString(File.ReadAllBytes(file));
                string closed = DisableListeners(original, ref hasHttps);
                originals.Add(file, original);
                if (closed != original) updated.Add(file, closed);
            }
            if (!hasHttps)
                updated[vhosts] = (updated.ContainsKey(vhosts) ? updated[vhosts] : originals[vhosts])
                    + Environment.NewLine + "Listen 443 https" + Environment.NewLine;

            List<string> backups = new List<string>();
            try
            {
                foreach (KeyValuePair<string, string> change in updated)
                {
                    string backup = change.Key + ".gc-port80-" + Guid.NewGuid().ToString("N") + ".bak";
                    Replace(change.Key, change.Value, backup);
                    backups.Add(change.Key);
                }
                ApacheCommands.Test(request, run);
            }
            catch
            {
                foreach (string file in backups) Replace(file, originals[file], null);
                throw;
            }

            if (updated.Count != 0 || IsListening()) RestartService(null);
            if (IsListening())
                throw new InvalidOperationException("TCP 80 ancora in ascolto. Verificare eventuali altri processi o direttive Apache.");
        }

        public List<string> FindDomainsNeedingHttp(bool keepOpen)
        {
            List<string> files = IncludedFiles();
            if (!files.Contains(Path.GetFullPath(request.VirtualHostsFile), StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("Il file VirtualHost non è incluso dal servizio Apache selezionato.");
            List<string> missingHttp = new List<string>(request.Domains);
            foreach (string file in files)
            {
                string content = File.ReadAllText(file);
                foreach (string domain in request.Domains)
                {
                    if (VirtualHosts.ContainsDomain(content, domain, keepOpen))
                        throw new InvalidOperationException("Dominio già presente nei VirtualHost: " + domain);
                    if (keepOpen && VirtualHosts.ContainsDomain(content, domain))
                        missingHttp.Remove(domain);
                }
            }
            return missingHttp;
        }

        public static void CheckExistingHttp(IEnumerable<string> domains, string challengeFolder)
        {
            if (!IsListening())
                throw new InvalidOperationException("TCP 80 non è in ascolto. Usare Abilita porta 80 prima della challenge.");

            string token = "gc-preflight-" + Guid.NewGuid().ToString("N");
            string path = Path.Combine(challengeFolder, token);
            File.WriteAllText(path, token, Encoding.ASCII);
            try
            {
                foreach (string domain in domains)
                {
                    if (!ServesProbe(domain, token))
                        throw new InvalidOperationException("Il sito " + domain + " non serve il file di prova HTTP-01. " +
                            "Verificare il VirtualHost HTTP, la cartella del sito e le eccezioni ai redirect per /.well-known/acme-challenge/.");
                }
            }
            finally { File.Delete(path); }
        }

        private static bool ServesProbe(string domain, string token)
        {
            HttpWebRequest probe = (HttpWebRequest)WebRequest.Create("http://" + domain + "/.well-known/acme-challenge/" + token);
            probe.Proxy = null;
            probe.AllowAutoRedirect = false;
            probe.Timeout = 5000;
            probe.ReadWriteTimeout = 5000;
            try
            {
                using (HttpWebResponse response = (HttpWebResponse)probe.GetResponse())
                using (Stream stream = response.GetResponseStream())
                {
                    if (response.StatusCode != HttpStatusCode.OK || stream == null) return false;
                    byte[] expected = Encoding.ASCII.GetBytes(token);
                    foreach (byte value in expected)
                        if (stream.ReadByte() != value) return false;
                    return stream.ReadByte() == -1;
                }
            }
            catch (WebException exception)
            {
                if (exception.Response != null) exception.Response.Close();
                return false;
            }
            catch (IOException) { return false; }
        }

        internal sealed class OpenPlan
        {
            public readonly Dictionary<string, string> Originals = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public readonly Dictionary<string, string> Changes = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
            public readonly List<string> Preview = new List<string>();
        }

        public OpenPlan PlanOpen()
        {
            string vhosts = Path.GetFullPath(request.VirtualHostsFile);
            List<string> files = IncludedFiles();
            if (!files.Contains(vhosts, StringComparer.OrdinalIgnoreCase))
                throw new InvalidOperationException("Il file VirtualHost non è incluso dal servizio Apache selezionato.");
            OpenPlan plan = new OpenPlan();
            bool alreadyConfigured = false;
            foreach (string file in files)
            {
                string original = ByteEncoding.GetString(File.ReadAllBytes(file));
                plan.Originals.Add(file, original);
                bool hasHttps = false;
                alreadyConfigured |= DisableListeners(original, ref hasHttps) != original;
                string opened = RestoreListeners(original, line => plan.Preview.Add(file + "  →  " + line.Trim()));
                if (opened != original) plan.Changes.Add(file, opened);
            }
            if (alreadyConfigured || IsListening())
                throw new InvalidOperationException("Una direttiva Listen 80 è già presente o la porta TCP 80 è occupata. Controllare il servizio selezionato.");
            if (plan.Changes.Count == 0)
            {
                plan.Changes.Add(vhosts, plan.Originals[vhosts] + Environment.NewLine + Listener + Environment.NewLine);
                plan.Preview.Add(vhosts + "  →  " + Listener + " (tutti gli indirizzi)");
            }
            return plan;
        }

        public void Enable(OpenPlan confirmed)
        {
            OpenPlan current = PlanOpen();
            if (current.Originals.Count != confirmed.Originals.Count || current.Originals.Any(item =>
            {
                string original;
                return !confirmed.Originals.TryGetValue(item.Key, out original) || item.Value != original;
            }))
                throw new InvalidOperationException("La configurazione è cambiata. Riaprire l'anteprima.");

            List<string> changed = new List<string>();
            bool restartAttempted = false;
            try
            {
                foreach (KeyValuePair<string, string> item in current.Changes)
                {
                    string backup = item.Key + ".gc-port80-" + Guid.NewGuid().ToString("N") + ".bak";
                    Replace(item.Key, item.Value, backup);
                    changed.Add(item.Key);
                    ApplicationLog.Write("Porta 80", "Backup: " + backup);
                }
                ApacheCommands.Test(request, run);
                restartAttempted = true;
                RestartService(null);
                for (int attempt = 0; attempt < 20 && !IsListening(); attempt++) Thread.Sleep(100);
                if (!IsListening()) throw new InvalidOperationException("Apache non risulta in ascolto su TCP 80.");
            }
            catch (Exception failure)
            {
                try
                {
                    foreach (string file in changed) Replace(file, current.Originals[file], null);
                    if (restartAttempted)
                    {
                        ApacheCommands.Test(request, run);
                        RestartService(null);
                    }
                }
                catch (Exception rollback)
                {
                    throw new InvalidOperationException(failure.Message + " Ripristino incompleto: " + rollback.Message, failure);
                }
                throw;
            }
        }

        public T DuringChallenge<T>(string temporaryVhost, Func<T> challenge)
        {
            string include = null;
            try
            {
                List<string> flags = new List<string> { "-c", Listener };
                if (!string.IsNullOrEmpty(temporaryVhost))
                {
                    include = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(request.VirtualHostsFile)),
                        ".gc-challenge-" + Guid.NewGuid().ToString("N") + ".tmp");
                    File.WriteAllText(include, temporaryVhost, new UTF8Encoding(false));
                    flags.AddRange(new[] { "-c", "Include \"" + Paths.Apache(include) + "\"" });
                }
                // Validate the actual launch in Apache before touching the service.
                Check(new[] { "-t" }.Concat(flags));
                using (ChallengeGuard guard = new ChallengeGuard(request.Apache.ServiceName))
                {
                    try
                    {
                        RestartService(flags.ToArray());
                        if (!IsListening()) throw new InvalidOperationException("Apache non è in ascolto sulla porta 80.");
                        return challenge();
                    }
                    finally
                    {
                        try
                        {
                            RestartService(null);
                            if (IsListening()) throw new InvalidOperationException("TCP 80 ancora in ascolto dopo la challenge.");
                            guard.Complete();
                        }
                        catch
                        {
                            guard.RequestRecovery();
                            throw;
                        }
                    }
                }
            }
            finally { if (include != null && File.Exists(include)) File.Delete(include); }
        }

        internal static bool IsListening()
        {
            return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(endpoint => endpoint.Port == 80);
        }

        private void RestartService(string[] flags)
        {
            RestartService(request.Apache.ServiceName, flags);
        }

        internal static void RestartService(string name, string[] flags)
        {
            using (ServiceController service = new ServiceController(name))
            {
                if (service.Status == ServiceControllerStatus.StartPending)
                    service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
                if (service.Status != ServiceControllerStatus.Stopped && service.Status != ServiceControllerStatus.StopPending)
                {
                    if (service.DependentServices.Any(item => item.Status != ServiceControllerStatus.Stopped))
                        throw new InvalidOperationException("Arrestare prima i servizi che dipendono da Apache.");
                    service.Stop();
                }
                service.WaitForStatus(ServiceControllerStatus.Stopped, ServiceTimeout);
                service.Start(flags ?? new string[0]);
                service.WaitForStatus(ServiceControllerStatus.Running, ServiceTimeout);
            }
        }

        private List<string> IncludedFiles()
        {
            string result = Check(new[] { "-t", "-D", "DUMP_INCLUDES" });
            List<string> files = Regex.Matches(result, @"(?m)^[ \t]+\((?:\*|\d+)\)[ \t]+([^\r\n]+)")
                .Cast<Match>().Select(match => Path.GetFullPath(match.Groups[1].Value.Trim()))
                .Distinct(StringComparer.OrdinalIgnoreCase).ToList();
            if (files.Count == 0) throw new InvalidOperationException("Apache non ha restituito l'elenco dei file di configurazione attivi.");
            return files;
        }

        private string Check(IEnumerable<string> arguments)
        {
            CommandResult result = run(request.Apache.ExecutablePath,
                CommandLine.Join(new[] { "-n", request.Apache.ServiceName }.Concat(arguments)));
            if (result.ExitCode != 0) throw new InvalidOperationException("Verifica configurazione Apache fallita: " + result.Combined.Trim());
            return result.Combined;
        }

        internal static string DisableListeners(string content, ref bool hasHttps)
        {
            bool foundHttps = hasHttps;
            string result = Regex.Replace(content, @"(?im)^(?<bom>\xEF\xBB\xBF)?(?<line>[ \t]*Listen[ \t]+[^\r\n]*)", match =>
            {
                string line = match.Groups["line"].Value;
                int port = ReadListenPort(line);
                if (port == 443) foundHttps = true;
                return port == 80 ? match.Groups["bom"].Value + DisabledPrefix + line : match.Value;
            });
            hasHttps = foundHttps;
            return result;
        }

        internal static string RestoreListeners(string content, Action<string> restored)
        {
            return Regex.Replace(content, @"(?im)^(?<bom>\xEF\xBB\xBF)?" + Regex.Escape(DisabledPrefix) +
                @"(?<line>[ \t]*Listen[ \t]+[^\r\n]*)", match =>
            {
                string line = match.Groups["line"].Value;
                if (ReadListenPort(line) != 80) return match.Value;
                restored(line);
                return match.Groups["bom"].Value + line;
            });
        }

        private static int ReadListenPort(string line)
        {
            Match endpoint = Regex.Match(line, @"(?i)^\s*Listen\s+""?(?:[^\s""]+:)?(?<port>[0-9]+)""?(?=\s|$)");
            int port;
            if (line.TrimEnd().EndsWith("\\", StringComparison.Ordinal) || !endpoint.Success ||
                !int.TryParse(endpoint.Groups["port"].Value, out port))
                throw new InvalidOperationException("Direttiva Listen non riconosciuta: " + line.Trim());
            return port;
        }

        private static void Replace(string file, string contents, string backup)
        {
            string temporary = file + ".gc-" + Guid.NewGuid().ToString("N") + ".tmp";
            try
            {
                File.WriteAllText(temporary, contents, ByteEncoding);
                File.Replace(temporary, file, backup);
            }
            finally { if (File.Exists(temporary)) File.Delete(temporary); }
        }
    }

    // A separate process restores the normal service if the GUI or batch is killed.
    internal sealed class ChallengeGuard : IDisposable
    {
        private readonly EventWaitHandle ready;
        private readonly EventWaitHandle complete;
        private readonly EventWaitHandle recover;

        public ChallengeGuard(string service)
        {
            string name = @"Local\GC-" + Guid.NewGuid().ToString("N");
            ready = new EventWaitHandle(false, EventResetMode.ManualReset, name + "-ready");
            complete = new EventWaitHandle(false, EventResetMode.ManualReset, name + "-complete");
            recover = new EventWaitHandle(false, EventResetMode.ManualReset, name + "-recover");
            try
            {
                using (Process parent = Process.GetCurrentProcess())
                using (Process child = Process.Start(new ProcessStartInfo
                {
                    FileName = parent.MainModule.FileName,
                    Arguments = CommandLine.Join(new[] { "--challenge-guard", parent.Id.ToString(), name, service }),
                    UseShellExecute = false,
                    CreateNoWindow = true
                }))
                {
                    if (child == null || !ready.WaitOne(TimeSpan.FromSeconds(10)))
                        throw new InvalidOperationException("Impossibile avviare il controllo di chiusura della porta 80.");
                }
            }
            catch { Dispose(); throw; }
        }

        public void Complete() { complete.Set(); }
        public void RequestRecovery() { recover.Set(); }
        public void Dispose() { ready.Dispose(); complete.Dispose(); recover.Dispose(); }

        public static int Watch(string[] args)
        {
            try
            {
                using (Process parent = Process.GetProcessById(int.Parse(args[1])))
                using (EventWaitHandle ready = EventWaitHandle.OpenExisting(args[2] + "-ready"))
                using (EventWaitHandle complete = EventWaitHandle.OpenExisting(args[2] + "-complete"))
                using (EventWaitHandle recover = EventWaitHandle.OpenExisting(args[2] + "-recover"))
                {
                    // Pin the parent handle before allowing the temporary startup.
                    GC.KeepAlive(parent.Handle);
                    ready.Set();
                    WaitHandle[] signals = { complete, recover };
                    while (true)
                    {
                        int signal = WaitHandle.WaitAny(signals, 250);
                        if (signal == 0) return 0;
                        if (signal == 1 || parent.HasExited)
                        {
                            return ApachePort80.Exclusive(() =>
                            {
                                using (ServiceController service = new ServiceController(args[3]))
                                {
                                    if (service.Status != ServiceControllerStatus.Running || ApachePort80.IsListening())
                                        ApachePort80.RestartService(args[3], null);
                                }
                                return ApachePort80.IsListening() ? 1 : 0;
                            }, 45000);
                        }
                    }
                }
            }
            catch { return 1; }
        }
    }
}
