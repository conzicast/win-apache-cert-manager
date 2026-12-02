using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;

namespace IisCertificati
{
    // HTTP.sys unregisters the temporary URL when this process exits.
    internal sealed class ChallengeListener : IDisposable
    {
        internal const string Route = "/.well-known/acme-challenge/";
        private static readonly Regex Token = new Regex(@"\A[A-Za-z0-9_-]{1,256}\z");
        private readonly HttpListener listener = new HttpListener();
        private readonly Task worker;
        private readonly string host;
        private readonly string directory;
        private readonly int port;

        public ChallengeListener(string host, string directory, int port)
        {
            this.host = host;
            this.directory = directory;
            this.port = port;
            if (IsListening(port))
                throw new InvalidOperationException("TCP " + port + " già in ascolto. Verificare i binding HTTP IIS e gli altri servizi.");

            try
            {
                listener.Prefixes.Add("http://" + host + ":" + port + Route);
                listener.Start();
                worker = Serve();
            }
            catch { listener.Close(); throw; }
        }

        internal static bool IsListening(int port)
        {
            return IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(endpoint => endpoint.Port == port);
        }

        internal static bool WaitUntilFree(int port)
        {
            for (int attempt = 0; attempt < 20 && IsListening(port); attempt++) Thread.Sleep(100);
            return !IsListening(port);
        }

        internal static string TokenFromPath(string rawUrl)
        {
            if (rawUrl == null || !rawUrl.StartsWith(Route, StringComparison.Ordinal)) return null;
            string value = rawUrl.Substring(Route.Length);
            return Token.IsMatch(value) ? value : null;
        }

        private async Task Serve()
        {
            while (listener.IsListening)
            {
                HttpListenerContext context;
                try { context = await listener.GetContextAsync().ConfigureAwait(false); }
                catch (ObjectDisposedException) { return; }
                catch (HttpListenerException) { if (!listener.IsListening) return; throw; }

                try { Reply(context); }
                catch (IOException) { }
                catch (HttpListenerException) { }
                catch (ObjectDisposedException) { }
                finally { context.Response.Close(); }
            }
        }

        private void Reply(HttpListenerContext context)
        {
            context.Response.StatusCode = 404;
            string token = TokenFromPath(context.Request.RawUrl);
            if (token == null || context.Request.HttpMethod != "GET" ||
                !string.Equals(context.Request.Url.Host, host, StringComparison.OrdinalIgnoreCase)) return;
            string path = Path.Combine(directory, token);
            FileInfo file = new FileInfo(path);
            if (!file.Exists || file.Length == 0 || file.Length > 4096 ||
                (file.Attributes & FileAttributes.ReparsePoint) != 0) return;
            byte[] data = File.ReadAllBytes(path);
            if (data.Length > 4096) return;
            context.Response.StatusCode = 200;
            context.Response.ContentType = "text/plain";
            context.Response.ContentLength64 = data.Length;
            context.Response.OutputStream.Write(data, 0, data.Length);
        }

        public void Dispose()
        {
            listener.Close();
            if (!WaitUntilFree(port))
                throw new InvalidOperationException("TCP " + port + " risulta ancora in ascolto dopo la challenge.");
            if (!worker.Wait(TimeSpan.FromSeconds(2)))
                throw new TimeoutException("Arresto del listener challenge non confermato.");
        }
    }
}
