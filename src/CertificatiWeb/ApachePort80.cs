using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace CertificatiWeb
{
    // The persistent configuration stays closed. Apache gets the challenge
    // listener through service startup arguments for one service run only.
    internal sealed class ApachePort80
    {
        private const string LockName = @"Global\2LAB.GestioneCertificati.Port80";
        private const string Listener = "Listen 80";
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
                Match endpoint = Regex.Match(line, @"(?i)^\s*Listen\s+""?(?:[^\s""]+:)?(?<port>[0-9]+)""?(?=\s|$)");
                int port;
                if (line.TrimEnd().EndsWith("\\", StringComparison.Ordinal) || !endpoint.Success ||
                    !int.TryParse(endpoint.Groups["port"].Value, out port))
                    throw new InvalidOperationException("Direttiva Listen non riconosciuta: " + line.Trim());
                if (port == 443) foundHttps = true;
                return port == 80 ? match.Groups["bom"].Value + "# GestioneCertificati: " + line : match.Value;
            });
            hasHttps = foundHttps;
            return result;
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
