using System;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using CertificatiWeb;

namespace IisCertificati
{
    internal static class Program
    {
        internal const string Version = "1.0.1";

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

        public IisForm()
        {
            Text = "Gestione Certificati IIS — " + Program.Version;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(950, 515);
            MinimumSize = new Size(720, 440);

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

            status = new Label { Location = new Point(14, 483), Size = new Size(922, 26),
                Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Bottom, AutoEllipsis = true };
            Controls.Add(status);
            Shown += delegate { LoadProfiles(); };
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
                status.Text = ChallengeListener.IsListening(80)
                    ? "TCP 80 occupata: liberarla prima del primo rinnovo che richiede la challenge."
                    : "Seleziona i binding da rinnovare e salva la selezione.";
                save.Enabled = true;
            }
            catch (Exception exception) { ShowError("Lettura IIS", exception); }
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
