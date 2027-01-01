using System;
using System.Windows.Forms;
using System.Drawing;
using System.Drawing.Drawing2D;
using Glyph = NillyHub.AkIcon;
using Draw = NillyHub.AkDraw;

namespace NillyNetPro
{
    internal sealed partial class MainForm
    {
        private readonly System.Windows.Forms.Timer _sessionCheck = new System.Windows.Forms.Timer { Interval = 3000 };
        private void WatchSession()
        {
            if (_signed && !Busy && Enabled && !IsDisposed && !Profile.Member)
            {
                Profile.EndSession();
                Close();
            }
        }

        private Panel _searchFrame;
        private Button _account;
        private Label _logo;
        private Panel _header;
        private Label _lblCredit;
        private NetProfile Profile;
        private bool _signed;
        internal bool Busy;

        private bool Dark { get { return _dark; } }
        private Color Ink { get { return _dark ? Color.FromArgb(242, 244, 249) : Color.FromArgb(32, 34, 41); } }
        private Color Orange { get { return _dark ? Color.FromArgb(252, 150, 31) : Color.FromArgb(165, 76, 0); } }
        private Color Surface { get { return _dark ? Color.FromArgb(36, 39, 47) : Color.White; } }
        private Color Muted { get { return _dark ? Color.FromArgb(165, 175, 195) : Color.FromArgb(83, 95, 115); } }
        private Color Edge { get { return _dark ? Color.FromArgb(52, 57, 69) : Color.FromArgb(208, 215, 226); } }
        internal bool ReloadProfile { get { return Profile.ReloadProfile; } }

        private readonly ImageList _rowSize = new ImageList { ImageSize = new Size(16, 39) };

        private void BuildSuiteBar()
        {
            _header = new Panel { Dock = DockStyle.Top, Height = 60, Width = ClientSize.Width };
            _logo = new Label
            {
                Text = "NillyNet Pro",
                Font = new Font("Segoe UI", 11.5f, FontStyle.Bold),
                Bounds = new Rectangle(50, 0, 170, 58),
                TextAlign = ContentAlignment.MiddleLeft,
                UseMnemonic = false
            };
            _header.Controls.Add(_logo);

            var logo = NillyHub.IconLoader.LoadEmbeddedResourceIcon("NillyNetPro.ico", 22);
            if (logo == null && Icon != null) logo = Icon.ToBitmap();
            _header.Paint += delegate(object sender, PaintEventArgs e)
            {
                if (logo != null) e.Graphics.DrawImage(logo, 20, 19, 22, 22);
                using (var p = new Pen(Edge)) e.Graphics.DrawLine(p, 0, _header.Height - 1, _header.Width, _header.Height - 1);
            };
            _header.Disposed += delegate { if (logo != null) logo.Dispose(); };

            _account = new Button
            {
                Text = "",
                FlatStyle = FlatStyle.Flat,
                Width = 57,
                Height = 42,
                Cursor = Cursors.Hand,
                AccessibleName = "Λογαριασμός"
            };
            _account.FlatAppearance.BorderSize = 0;
            _account.Paint += delegate(object sender, PaintEventArgs e)
            {
                var g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                var c = !_signed ? Ink : Orange;
                using (var brush = new SolidBrush(Surface)) g.FillEllipse(brush, 4, 5, 32, 32);
                using (var p = new Pen(!_signed ? Muted : c, 1f)) g.DrawEllipse(p, 4, 5, 32, 32);
                Draw.DrawIcon(g, Glyph.Person, 20, 21, 19, c);
                using (var p = new Pen(c, 1.5f)) g.DrawLines(p, new Point[] { new Point(43, 19), new Point(47, 23), new Point(51, 19) });
            };
            _account.Click += delegate { ShowAccountMenu(); };
            _header.Controls.Add(_account);

            _searchFrame = new Panel();
            _searchFrame.Controls.Add(_txtSearch);
            _txtSearch.AccessibleName = "Αναζήτηση";
            _searchFrame.Paint += delegate(object o, PaintEventArgs e)
            {
                var g = e.Graphics;
                g.SmoothingMode = SmoothingMode.AntiAlias;
                using (var shape = Draw.RoundRect(.5f, .5f, _searchFrame.Width - 1, _searchFrame.Height - 1, 10))
                using (var b = new SolidBrush(_txtSearch.BackColor))
                using (var p = new Pen(_txtSearch.Focused ? Orange : Edge))
                {
                    g.FillPath(b, shape);
                    g.DrawPath(p, shape);
                }
                Draw.DrawIcon(g, Glyph.Search, 20, 19, 17, Muted);
            };
            _txtSearch.Enter += delegate { _searchFrame.Invalidate(); };
            _txtSearch.Leave += delegate { _searchFrame.Invalidate(); };
            _searchFrame.Click += delegate { _txtSearch.Focus(); };

            _header.Controls.AddRange(new Control[] { _searchFrame, _btnPause, _btnInfo, _btnTheme });
            _header.Resize += delegate { LayoutHeader(); _header.Invalidate(); };

            _btnTheme.SetBounds(ClientSize.Width - 119, 12, 37, 36);
            _btnTheme.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            _account.Location = new Point(ClientSize.Width - 72, 9);
            _account.Anchor = AnchorStyles.Top | AnchorStyles.Right;
        }

        private ContextMenuStrip AccountMenu()
        {
            var menu = NillyHub.HubMenuColors.CreateMenu(Dark, new Font("Segoe UI", 10f));
            var header = menu.Items.Add(Profile.Member ? "Nilly Graphics   ·   Συνδεδεμένος" : "Nilly Graphics   ·   Επισκέπτης");
            header.ForeColor = Orange;
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(Profile.Member ? "Ο λογαριασμός μου" : "Σύνδεση / Εγγραφή", null, delegate { BeginInvoke((Action)ManageAccount); });
            menu.Items.Add(Dark ? "Φωτεινό θέμα" : "Σκούρο θέμα", null, delegate { ToggleTheme(); });
            foreach (ToolStripItem item in menu.Items)
                if (!(item is ToolStripSeparator)) item.Padding = new Padding(10, 9, 10, 9);
            return menu;
        }

        private void ShowAccountMenu()
        {
            var menu = AccountMenu();
            menu.Closed += delegate { BeginInvoke((Action)delegate { menu.Dispose(); }); };
            menu.Show(_account, new Point(_account.Width - menu.PreferredSize.Width, _account.Height + 4));
        }

        private void ManageAccount()
        {
            if (Busy || IsDisposed) return;
            Busy = true;
            try { SyncOptions(); Profile.ManageAccount(this); }
            finally { Busy = false; }
            if (Profile.ReloadProfile) Close();
        }

        private void SetPalette()
        {
            _header.BackColor = _bgPanel;
            _logo.ForeColor = Ink;
            _account.ForeColor = Ink;
            _account.BackColor = _bgPanel;
            _account.FlatAppearance.MouseOverBackColor = _bgPanel;
            _account.FlatAppearance.MouseDownBackColor = _bgPanel;
            _account.Invalidate();
            _header.Invalidate();
            _lblCredit.ForeColor = Muted;
            _lblCredit.Text = _signed ? "Συνδεδεμένος   ·   Τοπικές ρυθμίσεις" : "Επισκέπτης   ·   Προσωρινές ρυθμίσεις";
            _account.AccessibleName = _signed ? "Ο λογαριασμός μου" : "Σύνδεση ή εγγραφή";
            _btnTheme.AccessibleName = _dark ? "Φωτεινό θέμα" : "Σκούρο θέμα";
            _btnTheme.Hint = _btnTheme.AccessibleName;
        }

        private void LayoutHeader()
        {
            int w = _header.Width;
            int len = Math.Max(150, Math.Min(420, w - 455));
            _btnPause.SetBounds(w - 210, 12, 37, 36);
            _btnInfo.SetBounds(w - 165, 12, 37, 36);
            _btnTheme.SetBounds(w - 119, 12, 37, 36);
            _account.Location = new Point(w - 72, 9);
            _searchFrame.SetBounds(w - len - 224, 11, len, 38);
            _txtSearch.SetBounds(38, (38 - _txtSearch.PreferredHeight) / 2, Math.Max(60, len - 50), _txtSearch.PreferredHeight);
            _searchFrame.Invalidate();
        }

        private void ToggleTheme()
        {
            Profile.ChangeTheme();
            _dark = Profile.Options.Dark;
            ApplyTheme();
            Native.SetDarkTitlebar(Handle, _dark);
        }

        private void SyncOptions()
        {
            Profile.Options.Tab = _activeTab;
            Profile.Options.ConnCol = _connSortCol;
            Profile.Options.ConnAsc = _connSortAsc;
            if (_txtPingHost != null) Profile.Options.PingHost = _txtPingHost.Text.Trim();
        }
    }
}
