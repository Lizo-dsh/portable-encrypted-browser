using System.Diagnostics;
using System.Drawing;
using System.Security.Cryptography;
using System.Windows.Forms;
using Peb.Crypto;

namespace Peb.Forms;

internal sealed class PasswordForm : Form
{
    private readonly bool _setup;
    private readonly NativePasswordBox _pw = new();
    private readonly NativePasswordBox _pw2 = new();
    private readonly Label _msg = new();
    public byte[] PasswordBytes { get; private set; } = Array.Empty<byte>();

    public PasswordForm(bool setup, string? windowTitle = null, string? labelText = null)
    {
        _setup = setup;
        Text = windowTitle ?? (setup ? "PEB — 设置密码" : "PEB — 解锁");
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(380, setup ? 200 : 156);
        Font = new Font("Microsoft YaHei UI", 9F);

        var title = new Label
        {
            Text = labelText ?? (setup ? "为 U 盘浏览器设置加密密码（至少 8 位）" : "输入密码解锁浏览器数据"),
            AutoSize = true,
            Location = new Point(16, 12)
        };
        Controls.Add(title);

        _pw.Location = new Point(16, 42);
        _pw.Size = new Size(348, 24);
        _pw.TabIndex = 0;
        _pw.EnterPressed += OnOk;
        Controls.Add(_pw);

        if (setup)
        {
            _pw2.Location = new Point(16, 78);
            _pw2.Size = new Size(348, 24);
            _pw2.TabIndex = 1;
            _pw2.EnterPressed += OnOk;
            Controls.Add(_pw2);
        }

        _msg.Location = new Point(16, setup ? 112 : 78);
        _msg.AutoSize = true;
        _msg.ForeColor = Color.Firebrick;
        Controls.Add(_msg);

        var ok = new Button
        {
            Text = "确定",
            Location = new Point(196, ClientSize.Height - 42),
            Size = new Size(80, 28),
            TabIndex = 2
        };
        var cancel = new Button
        {
            Text = "取消",
            Location = new Point(284, ClientSize.Height - 42),
            Size = new Size(80, 28),
            DialogResult = DialogResult.Cancel,
            TabIndex = 3
        };
        ok.Click += OnOk;
        AcceptButton = ok;
        CancelButton = cancel;
        Controls.Add(ok);
        Controls.Add(cancel);

        Shown += (_, _) => _pw.Focus();
    }

    private void OnOk(object? sender, EventArgs e)
    {
        int len = _pw.PasswordLengthChars;
        if (_setup)
        {
            if (len < 8)
            {
                _msg.Text = "密码至少 8 位";
                return;
            }
            byte[] p1 = _pw.ReadPasswordBytes();
            byte[] p2 = _pw2.ReadPasswordBytes();
            bool same = CryptographicOperations.FixedTimeEquals(p1, p2);
            CryptographicOperations.ZeroMemory(p2);
            if (!same)
            {
                CryptographicOperations.ZeroMemory(p1);
                _msg.Text = "两次输入不一致";
                return;
            }
            PasswordBytes = p1;
        }
        else if (len == 0)
        {
            _msg.Text = "请输入密码";
            return;
        }
        else
        {
            PasswordBytes = _pw.ReadPasswordBytes();
        }
        _pw.Clear();
        _pw2.Clear();
        DialogResult = DialogResult.OK;
        Close();
    }

    protected override void OnFormClosed(FormClosedEventArgs e)
    {
        _pw.Clear();
        _pw2.Clear();
        if (DialogResult != DialogResult.OK && PasswordBytes.Length > 0)
        {
            CryptographicOperations.ZeroMemory(PasswordBytes);
            PasswordBytes = Array.Empty<byte>();
        }
        base.OnFormClosed(e);
    }
}

internal sealed class StatusForm : Form
{
    private readonly Process _proc;
    private readonly System.Windows.Forms.Timer _timer = new();

    public StatusForm(Process proc)
    {
        _proc = proc;
        Text = "PEB 运行中";
        FormBorderStyle = FormBorderStyle.FixedToolWindow;
        ControlBox = false;
        ShowInTaskbar = false;
        StartPosition = FormStartPosition.Manual;
        var area = Screen.PrimaryScreen!.WorkingArea;
        Location = new Point(area.Right - 400, area.Bottom - 110);
        ClientSize = new Size(380, 64);
        Font = new Font("Microsoft YaHei UI", 9F);

        var lbl = new Label
        {
            Text = "PEB 运行中：关闭浏览器后自动加密保存并退出。",
            Location = new Point(12, 18),
            AutoSize = true
        };
        Controls.Add(lbl);

        _timer.Interval = 400;
        _timer.Tick += (_, _) =>
        {
            if (_proc.HasExited)
                Close();
        };
        _timer.Start();
        FormClosed += (_, _) => _timer.Stop();
    }

    protected override void OnFormClosing(FormClosingEventArgs e)
    {
        if (!_proc.HasExited && e.CloseReason != CloseReason.ApplicationExitCall)
        {
            // Keep the guard alive while the browser is still running.
            e.Cancel = true;
            return;
        }
        base.OnFormClosing(e);
    }
}

internal sealed class NameForm : Form
{
    private readonly TextBox _name = new();
    private readonly Label _msg = new();

    public string ProfileName => _name.Text.Trim();

    public NameForm(string initial = "default")
    {
        Text = "PEB — 新建配置";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(380, 150);
        Font = new Font("Microsoft YaHei UI", 9F);

        var lbl = new Label
        {
            Text = "配置名称（字母/数字/中文，不含路径符号）",
            AutoSize = true,
            Location = new Point(16, 12)
        };
        Controls.Add(lbl);

        _name.Location = new Point(16, 42);
        _name.Width = 348;
        _name.Text = initial;
        _name.TabIndex = 0;
        Controls.Add(_name);

        _msg.Location = new Point(16, 74);
        _msg.AutoSize = true;
        _msg.ForeColor = Color.Firebrick;
        Controls.Add(_msg);

        var ok = new Button { Text = "确定", Location = new Point(196, 108), Size = new Size(80, 28) };
        var cancel = new Button { Text = "取消", Location = new Point(284, 108), Size = new Size(80, 28), DialogResult = DialogResult.Cancel };
        ok.Click += (_, _) =>
        {
            string n = _name.Text.Trim();
            if (!Profiles.IsValidName(n))
            {
                _msg.Text = "名称不合法";
                return;
            }
            DialogResult = DialogResult.OK;
            Close();
        };
        AcceptButton = ok;
        CancelButton = cancel;
        Controls.Add(ok);
        Controls.Add(cancel);

        Shown += (_, _) => { _name.SelectAll(); _name.Focus(); };
    }
}

internal sealed class ProfileForm : Form
{
    private readonly string _profilesDir;
    private readonly ListBox _list = new();
    private readonly Button _open = new();
    private readonly Button _create = new();
    private readonly Button _changePw = new();
    private readonly Button _delete = new();
    private readonly Button _quit = new();

    public string? SelectedProfile { get; private set; }
    public byte[] PasswordBytes { get; private set; } = Array.Empty<byte>();

    public ProfileForm(string profilesDir)
    {
        _profilesDir = profilesDir;
        Text = "PEB — 选择配置";
        FormBorderStyle = FormBorderStyle.FixedDialog;
        MaximizeBox = false;
        MinimizeBox = false;
        StartPosition = FormStartPosition.CenterScreen;
        TopMost = true;
        AutoScaleMode = AutoScaleMode.Dpi;
        ClientSize = new Size(440, 310);
        Font = new Font("Microsoft YaHei UI", 9F);

        var lbl = new Label
        {
            Text = "选择一个配置，或新建 / 修改密码 / 删除：",
            AutoSize = true,
            Location = new Point(16, 12)
        };
        Controls.Add(lbl);

        _list.Location = new Point(16, 40);
        _list.Size = new Size(408, 190);
        _list.SelectionMode = SelectionMode.One;
        _list.IntegralHeight = false;
        _list.TabIndex = 0;
        _list.DoubleClick += (_, _) => OnOpen();
        Controls.Add(_list);

        int y = 250;
        _open.Text = "打开"; _open.Location = new Point(16, y); _open.Size = new Size(72, 30); _open.TabIndex = 1;
        _create.Text = "新建"; _create.Location = new Point(96, y); _create.Size = new Size(72, 30); _create.TabIndex = 2;
        _changePw.Text = "改密码"; _changePw.Location = new Point(176, y); _changePw.Size = new Size(72, 30); _changePw.TabIndex = 3;
        _delete.Text = "删除"; _delete.Location = new Point(256, y); _delete.Size = new Size(72, 30); _delete.TabIndex = 4;
        _quit.Text = "退出"; _quit.Location = new Point(336, y); _quit.Size = new Size(72, 30); _quit.TabIndex = 5;
        _quit.DialogResult = DialogResult.Cancel;
        _open.Click += (_, _) => OnOpen();
        _create.Click += (_, _) => OnCreate();
        _changePw.Click += (_, _) => OnChangePassword();
        _delete.Click += (_, _) => OnDelete();
        Controls.AddRange(new Control[] { _open, _create, _changePw, _delete, _quit });
        AcceptButton = _open;
        CancelButton = _quit;

        Shown += (_, _) =>
        {
            Reload();
            if (_list.Items.Count == 0)
                OnCreate();
            else
                _list.SelectedIndex = 0;
        };
    }

    private void Reload()
    {
        string? sel = _list.SelectedItem as string;
        _list.Items.Clear();
        foreach (string n in Profiles.ListNames(_profilesDir))
            _list.Items.Add(n);
        if (sel != null && _list.Items.Contains(sel))
            _list.SelectedItem = sel;
        else if (_list.Items.Count > 0)
            _list.SelectedIndex = 0;
    }

    private string? Selected()
    {
        if (_list.SelectedItem is string s)
            return s;
        MessageBox.Show("请先选择一个配置。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Information);
        return null;
    }

    private void OnOpen()
    {
        string? name = Selected();
        if (name == null)
            return;
        using var dlg = new PasswordForm(false);
        if (dlg.ShowDialog() != DialogResult.OK)
            return;
        SelectedProfile = name;
        PasswordBytes = dlg.PasswordBytes;
        DialogResult = DialogResult.OK;
        Close();
    }

    private void OnCreate()
    {
        using var nf = new NameForm("default");
        if (nf.ShowDialog() != DialogResult.OK)
            return;
        string name = nf.ProfileName;
        if (Profiles.ListNames(_profilesDir).Contains(name, StringComparer.OrdinalIgnoreCase))
        {
            MessageBox.Show("已存在同名配置。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }
        using var dlg = new PasswordForm(true);
        if (dlg.ShowDialog() != DialogResult.OK)
            return;
        SelectedProfile = name;
        PasswordBytes = dlg.PasswordBytes;
        DialogResult = DialogResult.OK;
        Close();
    }

    private void OnChangePassword()
    {
        string? name = Selected();
        if (name == null)
            return;
        string path = Profiles.VolumePath(_profilesDir, name);
        using var oldDlg = new PasswordForm(false, "PEB — 修改密码", "输入当前密码");
        if (oldDlg.ShowDialog() != DialogResult.OK)
            return;
        using var newDlg = new PasswordForm(true, "PEB — 修改密码", "设置新密码（至少 8 位）");
        if (newDlg.ShowDialog() != DialogResult.OK)
            return;
        try
        {
            Profiles.ChangePassword(path, oldDlg.PasswordBytes, newDlg.PasswordBytes);
            Log.Info("password changed for profile " + name);
            MessageBox.Show("密码已修改。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }
        catch (Volume.WrongPasswordException)
        {
            MessageBox.Show("当前密码错误。", "PEB", MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }
        catch (Volume.CorruptVolumeException ex)
        {
            MessageBox.Show("数据文件损坏：" + ex.Message, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        catch (Exception ex)
        {
            MessageBox.Show("修改密码失败：" + ex.Message, "PEB", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(oldDlg.PasswordBytes);
            CryptographicOperations.ZeroMemory(newDlg.PasswordBytes);
        }
    }

    private void OnDelete()
    {
        string? name = Selected();
        if (name == null)
            return;
        var r = MessageBox.Show("确定删除配置「" + name + "」及其全部数据？\n此操作不可恢复。", "PEB",
            MessageBoxButtons.YesNo, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
        if (r != DialogResult.Yes)
            return;
        Profiles.DeleteVolume(_profilesDir, name);
        Log.Info("profile deleted: " + name);
        Reload();
    }
}
