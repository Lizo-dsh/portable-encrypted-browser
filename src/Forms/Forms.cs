using System.Diagnostics;
using System.Drawing;
using System.Windows.Forms;

namespace Peb.Forms;

internal sealed class PasswordForm : Form
{
    private readonly bool _setup;
    private readonly TextBox _pw = new();
    private readonly TextBox _pw2 = new();
    private readonly Label _msg = new();
    public string Password { get; private set; } = "";

    public PasswordForm(bool setup)
    {
        _setup = setup;
        Text = setup ? "PEB — 设置密码" : "PEB — 解锁";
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
            Text = setup ? "为 U 盘浏览器设置加密密码（至少 8 位）" : "输入密码解锁浏览器数据",
            AutoSize = true,
            Location = new Point(16, 12)
        };
        Controls.Add(title);

        _pw.Location = new Point(16, 42);
        _pw.Width = 348;
        _pw.UseSystemPasswordChar = true;
        _pw.PlaceholderText = "密码";
        Controls.Add(_pw);

        if (setup)
        {
            _pw2.Location = new Point(16, 78);
            _pw2.Width = 348;
            _pw2.UseSystemPasswordChar = true;
            _pw2.PlaceholderText = "再次输入密码";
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
            Size = new Size(80, 28)
        };
        var cancel = new Button
        {
            Text = "取消",
            Location = new Point(284, ClientSize.Height - 42),
            Size = new Size(80, 28),
            DialogResult = DialogResult.Cancel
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
        string p1 = _pw.Text;
        if (_setup)
        {
            if (p1.Length < 8)
            {
                _msg.Text = "密码至少 8 位";
                return;
            }
            if (p1 != _pw2.Text)
            {
                _msg.Text = "两次输入不一致";
                return;
            }
        }
        else if (p1.Length == 0)
        {
            _msg.Text = "请输入密码";
            return;
        }

        Password = p1;
        DialogResult = DialogResult.OK;
        Close();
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
