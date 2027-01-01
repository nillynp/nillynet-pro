using System;
using System.IO;
using System.Text;
using System.Security.Cryptography;
using System.Windows.Forms;
using NillyShellAI;
using NillyHub;

namespace NillyNetPro
{
    internal sealed class NetProfile : IDisposable
    {
        private readonly FileStream _lease;
        private readonly string _owner = "";
        private bool _unreadable;
        internal bool ReloadProfile { get; private set; }

        internal void EndSession() { ReloadProfile = true; }

        internal bool Member
        {
            get
            {
                if (_owner == "" || _lease == null || !AccountScope.CanPersist || _owner != AccountScope.Key) return false;
                string current;
                return HubIdentity.Load(out current) != "" && current == _owner;
            }
        }

        private string ThemePath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NillyHub", "profiles", _owner, "suite.theme"); }
        }

        internal void ChangeTheme()
        {
            Options.Dark = !Options.Dark;
            if (!Member) return;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(ThemePath));
                WriteAtomic(ThemePath, Encoding.ASCII.GetBytes(Options.Dark ? "dark" : "light"));
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        private static void WriteAtomic(string file, byte[] data)
        {
            string tmp = Path.Combine(Path.GetDirectoryName(file), Guid.NewGuid().ToString("N") + ".tmp");
            try
            {
                File.WriteAllBytes(tmp, data);
                if (File.Exists(file)) File.Replace(tmp, file, null);
                else File.Move(tmp, file);
            }
            finally { if (File.Exists(tmp)) File.Delete(tmp); }
        }

        private byte[] Entropy(string path)
        {
            return Encoding.UTF8.GetBytes("NillyNetPro|" + _owner + "|" + Path.GetFileName(path));
        }

        private void WritePrivate(string path, byte[] plain)
        {
            try
            {
                if (!Member) throw new UnauthorizedAccessException();
                WriteAtomic(path, ProtectedData.Protect(plain, Entropy(path), DataProtectionScope.CurrentUser));
            }
            finally { Array.Clear(plain, 0, plain.Length); }
        }

        private byte[] ReadPrivate(string path)
        {
            if (!Member) throw new UnauthorizedAccessException();
            return ProtectedData.Unprotect(File.ReadAllBytes(path), Entropy(path), DataProtectionScope.CurrentUser);
        }

        internal string SettingsPath
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "NillyNetPro", "profiles", _owner, "settings.bin"); }
        }

        internal sealed class Preferences
        {
            internal bool Dark = true;
            internal bool ConnAsc = true;
            internal int ConnCol = 0;
            internal int Tab = 0;
            internal string PingHost = "1.1.1.1";
        }

        internal readonly Preferences Options;

        internal NetProfile()
        {
            try { _lease = AccountScope.Open(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), true); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            if (_lease != null && AccountScope.CanPersist) _owner = AccountScope.Key;
            Options = new Preferences();
            if (!Member) { _owner = ""; return; }

            try
            {
                if (File.Exists(ThemePath)) Options.Dark = File.ReadAllText(ThemePath).Trim() != "light";
                if (!File.Exists(SettingsPath)) return;
                byte[] b = ReadPrivate(SettingsPath);
                try
                {
                    if (b.Length < 4 || b[0] != 1 || b[1] > 11 || b[2] > 2) { _unreadable = true; return; }
                    Options.ConnAsc = (b[1] & 1) != 0;
                    Options.ConnCol = b[1] >> 1;
                    Options.Tab = b[2];
                    int hostLen = b[3];
                    if (hostLen > 0 && 4 + hostLen <= b.Length)
                    {
                        string h = Encoding.UTF8.GetString(b, 4, hostLen).Trim();
                        if (h.Length > 0 && h.Length <= 128) Options.PingHost = h;
                    }
                }
                finally { Array.Clear(b, 0, b.Length); }
            }
            catch (IOException) { _unreadable = true; }
            catch (UnauthorizedAccessException) { _unreadable = true; }
            catch (CryptographicException) { _unreadable = true; }
        }

        internal bool SaveSettings()
        {
            if (!Member || _unreadable) return false;
            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(SettingsPath));
                string host = (Options.PingHost ?? "1.1.1.1").Trim();
                if (host.Length > 128) host = host.Substring(0, 128);
                byte[] hostBytes = Encoding.UTF8.GetBytes(host);
                if (hostBytes.Length > 200) hostBytes = new byte[0];
                byte[] payload = new byte[4 + hostBytes.Length];
                payload[0] = 1;
                payload[1] = (byte)((Options.ConnAsc ? 1 : 0) | ((Math.Max(0, Math.Min(5, Options.ConnCol))) << 1));
                payload[2] = (byte)Math.Max(0, Math.Min(2, Options.Tab));
                payload[3] = (byte)hostBytes.Length;
                if (hostBytes.Length > 0) Buffer.BlockCopy(hostBytes, 0, payload, 4, hostBytes.Length);
                WritePrivate(SettingsPath, payload);
                return true;
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
            catch (CryptographicException) { }
            return false;
        }

        public void Dispose() { if (_lease != null) _lease.Dispose(); }

        internal void ManageAccount(Form owner)
        {
            if (Member && !SaveSettings())
            {
                MessageBox.Show(owner, "Δεν αποθηκεύτηκαν οι ρυθμίσεις.", "NillyNet Pro");
            }
            if (_lease == null)
            {
                MessageBox.Show(owner, "Ο λογαριασμός δεν είναι διαθέσιμος. Άνοιξε ξανά την εφαρμογή αφού κλείσεις το παράθυρο σύνδεσης της σουίτας.", "NillyNet Pro");
                return;
            }
            bool available = false;
            try
            {
                available = AccountScope.Change(_lease, delegate
                {
                    using (var dialog = new AccountDialog(Options.Dark, 1f, HubIdentity.Load(), delegate(string value, string scope)
                    {
                        if (value == "") HubIdentity.Forget(); else HubIdentity.Remember(value, scope);
                    }, HubIdentity.Post)) dialog.ShowDialog(owner);
                    return true;
                });
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }

            string next;
            HubIdentity.Load(out next);
            if (next != _owner || (next != "" && !Member))
            {
                ReloadProfile = true;
                return;
            }
            if (!available)
                MessageBox.Show(owner, "Κλείσε τις άλλες εφαρμογές της σουίτας που χρησιμοποιούν τον λογαριασμό και δοκίμασε ξανά.", "NillyNet Pro");
        }
    }
}
