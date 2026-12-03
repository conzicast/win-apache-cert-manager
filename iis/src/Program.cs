using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using CertificatiWeb;

namespace IisCertificati
{
    internal static class Program
    {
        internal const string Version = "1.1.1";

        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length != 0)
                return args.Length == 1 && args[0] == "--renew-all" && IisRenewal.Run() ? 0 : 1;
            ApplicationLog.Write("IIS", "Avvio " + Version);
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new IisForm());
            return 0;
        }
    }

    internal sealed class IisForm : Form
    {
        private readonly TextBox le64;
        private readonly TextBox openssl;
        private readonly DataGridView table;
        private readonly Label status;
        private readonly Button save;
        private bool issuing;

        public IisForm()
        {
            Text = "Gestione Certificati IIS — " + Program.Version;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(950, 515);
            MinimumSize = new Size(890, 440);

            le64 = AddPath("Client ACME le64.exe", 14);
            openssl = AddPath("Eseguibile OpenSSL", 50);
            table = CreateTable();
            Controls.Add(table);

            save = new Button { Location = new Point(14, 444), Size = new Size(150, 34),
                Anchor = AnchorStyles.Left | AnchorStyles.Bottom, Text = "Salva selezione" };
            save.Click += delegate { SaveProfiles(); };
            Controls.Add(save);
            Button refresh = new Button { Location = new Point(174, 444), Size = new Size(165, 34),
                Anchor = AnchorStyles.Left | AnchorStyles.Bottom, Text = "Ricarica da IIS" };
            refresh.Click += delegate { LoadProfiles(); };
            Controls.Add(refresh);

            Button create = new Button { Location = new Point(349, 444), Size = new Size(165, 34),
                Anchor = AnchorStyles.Left | AnchorStyles.Bottom, Text = "Crea certificato HTTPS" };
            create.Click += async delegate { await CreateCertificate(); };
            Controls.Add(create);

            Button closePort = new Button { Location = new Point(524, 444), Size = new Size(165, 34),
                Anchor = AnchorStyles.Left | AnchorStyles.Bottom, Text = "Disattiva porta 80" };
            closePort.Click += delegate { DisablePort80(); };
            Controls.Add(closePort);

            Button openPort = new Button { Location = new Point(699, 444), Size = new Size(165, 34),
                Anchor = AnchorStyles.Left | AnchorStyles.Bottom, Text = "Abilita porta 80" };
            openPort.Click += delegate { EnablePort80(); };
            Controls.Add(openPort);

            status = new Label { Location = new Point(14, 483), Size = new Size(922, 26),
                Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom, AutoEllipsis = true };
            Controls.Add(status);
            Shown += delegate { LoadProfiles(); };
            FormClosing += (sender, args) => { if (issuing) args.Cancel = true; };
        }

        private TextBox AddPath(string label, int top)
        {
            Controls.Add(new Label { Text = label, Location = new Point(14, top + 5), AutoSize = true });
            TextBox box = new TextBox { Location = new Point(163, top), Size = new Size(665, 24),
                Anchor = AnchorStyles.Top | AnchorStyles.Left | AnchorStyles.Right, AccessibleName = label };
            Controls.Add(box);
            Button browse = new Button { Text = "Sfoglia…", Location = new Point(840, top - 2), Size = new Size(96, 27),
                Anchor = AnchorStyles.Top | AnchorStyles.Right, AccessibleName = "Sfoglia " + label };
            browse.Click += delegate
            {
                using (OpenFileDialog dialog = new OpenFileDialog { Filter = "Eseguibili (*.exe)|*.exe", CheckFileExists = true })
                    if (dialog.ShowDialog(this) == DialogResult.OK) box.Text = dialog.FileName;
            };
            Controls.Add(browse);
            return box;
        }

        private static DataGridView CreateTable()
        {
            DataGridView grid = new DataGridView { Location = new Point(14, 91), Size = new Size(922, 342),
                Anchor = AnchorStyles.Top | AnchorStyles.Bottom | AnchorStyles.Left | AnchorStyles.Right,
                AllowUserToAddRows = false, AllowUserToDeleteRows = false, RowHeadersVisible = false,
                AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill,
                AutoSizeRowsMode = DataGridViewAutoSizeRowsMode.AllCells, EditMode = DataGridViewEditMode.EditOnEnter };
            grid.DefaultCellStyle.WrapMode = DataGridViewTriState.True;
            grid.Columns.Add(new DataGridViewCheckBoxColumn { HeaderText = "Rinnova", FillWeight = 55, MinimumWidth = 65 });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Sito IIS", FillWeight = 110, ReadOnly = true });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Binding HTTPS", FillWeight = 135, ReadOnly = true });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Domini nel certificato", FillWeight = 165, ReadOnly = true });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Scadenza locale", FillWeight = 100, ReadOnly = true });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Giorni rimanenti", FillWeight = 90, ReadOnly = true });
            grid.Columns.Add(new DataGridViewTextBoxColumn { HeaderText = "Stato", FillWeight = 100, ReadOnly = true });
            return grid;
        }

        private void LoadProfiles()
        {
            table.Rows.Clear();
            save.Enabled = false;
            try
            {
                IisProfiles profiles = IisProfiles.Load();
                le64.Text = profiles.Le64;
                openssl.Text = profiles.OpenSsl;
                List<IisBinding> bindings = IisBindings.List();
                foreach (IisBinding binding in bindings.OrderBy(item => item.SiteName).ThenBy(item => item.Information))
                    AddBinding(binding, profiles.Bindings.Contains(binding.Id), bindings);
                foreach (string missing in profiles.Bindings.Except(bindings.Select(item => item.Id), StringComparer.OrdinalIgnoreCase))
                    table.Rows[table.Rows.Add(true, "—", missing, "—", "—", "—", "Binding assente da IIS")].Tag = missing;
                status.Text = ChallengeListener.IsListening(80) || IisBindings.Http80().Count > 0
                    ? "TCP 80 da liberare prima dell'emissione o del rinnovo."
                    : "Seleziona i binding da rinnovare e salva la selezione.";
                save.Enabled = true;
            }
            catch (Exception exception) { ShowError("Lettura IIS", exception); }
        }

        private void DisablePort80()
        {
            try
            {
                List<IisBinding> bindings = IisBindings.Http80();
                if (bindings.Count > 0)
                {
                    string summary = string.Join(Environment.NewLine, bindings.Select(item => item.SiteName + "   " + item.Information));
                    using (Form dialog = new Form { Text = "Rimuovi binding HTTP sulla porta 80",
                        ClientSize = new Size(665, 370), StartPosition = FormStartPosition.CenterParent,
                        FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false })
                    {
                        dialog.Controls.Add(new Label { Location = new Point(14, 14), Size = new Size(635, 50),
                            Text = "Questi siti smetteranno di rispondere in HTTP sulla porta 80, inclusi eventuali redirect. " +
                                "Prima della rimozione l'app salva l'elenco dei binding di seguito." });
                        dialog.Controls.Add(new TextBox { Location = new Point(14, 68), Size = new Size(635, 245),
                            ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Both, Text = summary });
                        AddDialogButtons(dialog, "Disattiva porta 80");
                        if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    }
                }

                string backup = IisRenewal.Exclusive(() => IisBindings.DisableHttp80(bindings));
                LoadProfiles();
                bool free = ChallengeListener.WaitUntilFree(80);
                status.Text = free ? "Porta TCP 80 chiusa." : "TCP 80 ancora occupata. Verificare gli altri listener del server.";
                ApplicationLog.Write("IIS porta 80", status.Text);
                MessageBox.Show(this, status.Text + (backup == null ? "" : Environment.NewLine + "Backup: " + backup),
                    "Porta 80", MessageBoxButtons.OK, free ? MessageBoxIcon.Information : MessageBoxIcon.Warning);
            }
            catch (Exception exception) { ShowError("Porta 80", exception); }
        }

        private void EnablePort80()
        {
            try
            {
                string folder = IisBindings.Http80BackupFolder;
                string latest = Directory.Exists(folder) ? Directory.GetFiles(folder, "IIS-http80-*.xml")
                    .OrderByDescending(Path.GetFileName, StringComparer.OrdinalIgnoreCase).FirstOrDefault() : null;
                string path;
                using (OpenFileDialog picker = new OpenFileDialog
                {
                    Title = "Scegli il backup dei binding HTTP",
                    InitialDirectory = Directory.Exists(folder) ? folder : AppDomain.CurrentDomain.BaseDirectory,
                    FileName = latest ?? string.Empty,
                    Filter = "Backup binding IIS (IIS-http80-*.xml)|IIS-http80-*.xml",
                    CheckFileExists = true
                })
                {
                    if (latest == null)
                        MessageBox.Show(this, "Nessun backup trovato accanto all'app. Se lo hai salvato altrove, selezionalo nella prossima finestra.",
                            "Abilita porta 80", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    if (picker.ShowDialog(this) != DialogResult.OK) return;
                    path = picker.FileName;
                }

                List<IisBinding> bindings = IisBindings.ReadHttp80Backup(path);
                using (Form dialog = new Form { Text = "Ripristina binding HTTP sulla porta 80",
                    ClientSize = new Size(665, 370), StartPosition = FormStartPosition.CenterParent,
                    FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false })
                {
                    dialog.Controls.Add(new Label { Location = new Point(14, 14), Size = new Size(635, 50),
                        Text = "La porta 80 resterà abilitata per questi binding. Per tornare alla modalità solo challenge, premi Disattiva porta 80." });
                    dialog.Controls.Add(new TextBox { Location = new Point(14, 68), Size = new Size(635, 245),
                        ReadOnly = true, Multiline = true, ScrollBars = ScrollBars.Both, Text = Path.GetFileName(path) +
                            Environment.NewLine + Environment.NewLine +
                            string.Join(Environment.NewLine, bindings.Select(item => item.SiteName + "   " + item.Information)) });
                    AddDialogButtons(dialog, "Abilita porta 80");
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                }

                int restored = IisRenewal.Exclusive(() => IisBindings.RestoreHttp80(bindings));
                LoadProfiles();
                status.Text = restored == 0 ? "I binding del backup sono già presenti in IIS."
                    : "Binding HTTP ripristinati sulla porta 80: " + restored;
                ApplicationLog.Write("IIS porta 80", status.Text + " Backup: " + path);
                MessageBox.Show(this, status.Text, "Abilita porta 80", MessageBoxButtons.OK, MessageBoxIcon.Information);
            }
            catch (Exception exception) { ShowError("Abilita porta 80", exception); }
        }

        private async Task CreateCertificate()
        {
            try
            {
                List<IisSite> sites = IisBindings.Sites();
                if (sites.Count == 0) throw new InvalidOperationException("Creare prima il sito in Gestione IIS.");
                IisSite selected;
                string host;
                using (Form dialog = new Form { Text = "Crea certificato HTTPS",
                    ClientSize = new Size(540, 200), StartPosition = FormStartPosition.CenterParent,
                    FormBorderStyle = FormBorderStyle.FixedDialog, MinimizeBox = false, MaximizeBox = false, ShowInTaskbar = false })
                {
                    ComboBox site = new ComboBox { Location = new Point(150, 16), Size = new Size(372, 26),
                        DropDownStyle = ComboBoxStyle.DropDownList, DataSource = sites };
                    TextBox domain = new TextBox { Location = new Point(150, 56), Size = new Size(372, 26) };
                    dialog.Controls.Add(new Label { Text = "Sito IIS esistente", Location = new Point(14, 19), AutoSize = true });
                    dialog.Controls.Add(new Label { Text = "Dominio pubblico", Location = new Point(14, 59), AutoSize = true });
                    dialog.Controls.Add(new Label { Text = "Crea un binding HTTPS SNI sulla 443 e lo registra per i rinnovi.",
                        Location = new Point(14, 100), Size = new Size(508, 35) });
                    dialog.Controls.Add(site);
                    dialog.Controls.Add(domain);
                    AddDialogButtons(dialog, "Crea certificato");
                    if (dialog.ShowDialog(this) != DialogResult.OK) return;
                    selected = (IisSite)site.SelectedItem;
                    host = domain.Text.Trim().ToLowerInvariant();
                }

                string acmePath = le64.Text.Trim();
                string opensslPath = openssl.Text.Trim();
                issuing = true;
                Enabled = false;
                status.Text = "Emissione in corso per " + host + "…";
                await Task.Factory.StartNew(() => IisRenewal.Create(selected, host, acmePath, opensslPath));
                LoadProfiles();
                status.Text = "HTTPS creato per " + host + ". Rinnovo registrato.";
            }
            catch (Exception exception) { ShowError("Emissione IIS", exception); }
            finally { issuing = false; Enabled = true; }
        }

        private static void AddDialogButtons(Form dialog, string action)
        {
            Button proceed = new Button { Location = new Point(dialog.ClientSize.Width - 284, dialog.ClientSize.Height - 44),
                Size = new Size(153, 32), Text = action, DialogResult = DialogResult.OK };
            Button cancel = new Button { Location = new Point(dialog.ClientSize.Width - 121, dialog.ClientSize.Height - 44),
                Size = new Size(105, 32), Text = "Annulla", DialogResult = DialogResult.Cancel };
            dialog.Controls.Add(proceed);
            dialog.Controls.Add(cancel);
            dialog.AcceptButton = cancel;
            dialog.CancelButton = cancel;
        }

        private void AddBinding(IisBinding binding, bool selected, List<IisBinding> all)
        {
            IisCertificateDetails certificate = null;
            string display = string.Empty;
            bool selectable = false;
            try
            {
                certificate = IisBindings.ReadDetails(binding);
                IisBindings.Select(all, binding.Id);
                selectable = true;
            }
            catch (Exception exception) { display = exception.Message; }
            DataGridViewRow row = table.Rows[table.Rows.Add(selected, binding.SiteName, binding.Information,
                certificate == null || string.IsNullOrWhiteSpace(certificate.Domains) ? "—" : certificate.Domains,
                certificate == null ? "—" : certificate.Expiration.ToString("dd/MM/yyyy HH:mm"),
                certificate == null ? "—" : certificate.Remaining(DateTime.UtcNow), display)];
            row.Tag = binding.Id;
            row.Cells[0].ReadOnly = !selectable && !selected;
        }

        private void SaveProfiles()
        {
            try
            {
                table.EndEdit();
                IisProfiles next = new IisProfiles { Le64 = le64.Text.Trim(), OpenSsl = openssl.Text.Trim() };
                IisProfiles previous = IisProfiles.Load();
                List<IisBinding> current = IisBindings.List();
                foreach (DataGridViewRow row in table.Rows)
                {
                    if (!Equals(row.Cells[0].Value, true)) continue;
                    string id = (string)row.Tag;
                    if (!previous.Bindings.Contains(id)) IisBindings.Select(current, id);
                    next.Bindings.Add(id);
                }
                if (next.Bindings.Count > 0) next.ValidateTools();
                IisRenewal.Exclusive(() => { next.Save(); return true; });
                status.Text = "Binding salvati per il rinnovo automatico: " + next.Bindings.Count;
                ApplicationLog.Write("IIS profili", status.Text);
            }
            catch (Exception exception) { ShowError("Salvataggio IIS", exception); }
        }

        private void ShowError(string area, Exception exception)
        {
            status.Text = exception.Message;
            ApplicationLog.Write(area, exception.Message);
            MessageBox.Show(this, exception.Message, area, MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }
}
