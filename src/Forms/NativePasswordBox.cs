using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace Peb.Forms;

/// <summary>
/// Native Win32 EDIT control (ES_PASSWORD) used for password entry. The password
/// text never passes through a managed string: it is read from the control into an
/// unmanaged buffer, converted straight to UTF-8 bytes, and the buffer is zeroed
/// and freed immediately. This keeps the plaintext password out of the managed
/// heap (except for a zeroable char[] copy).
/// </summary>
internal sealed class NativePasswordBox : Control
{
    private const int WM_SETTEXT = 0x000C;
    private const int WM_GETTEXT = 0x000D;
    private const int WM_GETTEXTLENGTH = 0x000E;
    private const int WM_KEYDOWN = 0x0100;
    private const int EM_SETPASSWORDCHAR = 0x00CC;
    private const int EM_LIMITTEXT = 0x00C5;
    private const int VK_RETURN = 0x0D;
    private const int VK_TAB = 0x09;

    private const int WS_CHILD = 0x40000000;
    private const int WS_VISIBLE = 0x10000000;
    private const int WS_TABSTOP = 0x00010000;
    private const int WS_EX_CLIENTEDGE = 0x00000200;
    private const int ES_PASSWORD = 0x0020;
    private const int ES_AUTOHSCROLL = 0x0080;
    private const int MaxChars = 256;

    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    [DllImport("user32.dll", EntryPoint = "SendMessageW", CharSet = CharSet.Unicode)]
    private static extern IntPtr SendMessageText(IntPtr hWnd, int msg, IntPtr wParam, string lParam);

    public event EventHandler? EnterPressed;

    public NativePasswordBox()
    {
        SetStyle(ControlStyles.UserPaint, false);
        SetStyle(ControlStyles.Selectable, true);
        TabStop = true;
        Size = new Size(348, 24);
        BackColor = SystemColors.Window;
        ForeColor = SystemColors.WindowText;
    }

    protected override CreateParams CreateParams
    {
        get
        {
            var cp = base.CreateParams;
            cp.ClassName = "EDIT";
            cp.Style |= WS_CHILD | WS_VISIBLE | WS_TABSTOP | ES_PASSWORD | ES_AUTOHSCROLL;
            cp.ExStyle |= WS_EX_CLIENTEDGE;
            return cp;
        }
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        SendMessage(Handle, EM_SETPASSWORDCHAR, (IntPtr)'*', IntPtr.Zero);
        SendMessage(Handle, EM_LIMITTEXT, (IntPtr)MaxChars, IntPtr.Zero);
    }

    /// <summary>Number of characters currently in the control (no string copy).</summary>
    public int PasswordLengthChars =>
        IsHandleCreated ? (int)SendMessage(Handle, WM_GETTEXTLENGTH, IntPtr.Zero, IntPtr.Zero) : 0;

    /// <summary>
    /// Reads the password as UTF-8 bytes. The control text is copied into an
    /// unmanaged buffer, converted to a zeroable char[] and UTF-8 bytes, and both
    /// the unmanaged buffer and the char[] are zeroed before returning.
    /// </summary>
    public byte[] ReadPasswordBytes()
    {
        if (!IsHandleCreated)
            return Array.Empty<byte>();
        int len = PasswordLengthChars;
        if (len <= 0)
            return Array.Empty<byte>();

        int chars = len + 1;
        IntPtr buf = Marshal.AllocHGlobal(chars * 2);
        char[] tmp = new char[len];
        try
        {
            // zero the unmanaged buffer before use (AllocHGlobal does not zero)
            byte[] zeros = new byte[chars * 2];
            Marshal.Copy(zeros, 0, buf, zeros.Length);

            int copied = (int)SendMessage(Handle, WM_GETTEXT, (IntPtr)chars, buf);
            if (copied <= 0)
                return Array.Empty<byte>();
            Marshal.Copy(buf, tmp, 0, copied);
            return Encoding.UTF8.GetBytes(tmp, 0, copied);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(tmp.AsSpan()));
            byte[] zeros = new byte[chars * 2];
            Marshal.Copy(zeros, 0, buf, zeros.Length);
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>Clears the control text (used on cancel / after reading).</summary>
    public void Clear()
    {
        if (IsHandleCreated)
            SendMessageText(Handle, WM_SETTEXT, IntPtr.Zero, "");
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg == WM_KEYDOWN)
        {
            int vk = (int)m.WParam;
            if (vk == VK_RETURN)
            {
                EnterPressed?.Invoke(this, EventArgs.Empty);
                return;
            }
            if (vk == VK_TAB)
            {
                Parent?.SelectNextControl(this, true, true, true, true);
                return;
            }
        }
        base.WndProc(ref m);
    }
}
