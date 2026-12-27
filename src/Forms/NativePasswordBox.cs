using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Windows.Forms;

namespace Peb.Forms;

/// <summary>
/// Password entry box. It is a normal WinForms TextBox (with the system password
/// mask), but the password is read straight from the native EDIT control via
/// WM_GETTEXT into an unmanaged buffer, converted to UTF-8 bytes, and the buffer
/// and char[] are zeroed immediately. The Text property is never read, so the
/// plaintext password does not become a managed string in our code path.
/// </summary>
internal sealed class NativePasswordBox : TextBox
{
    private const int WM_GETTEXT = 0x000D;
    private const int WM_GETTEXTLENGTH = 0x000E;

    [DllImport("user32.dll", EntryPoint = "SendMessageW")]
    private static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, IntPtr lParam);

    public NativePasswordBox()
    {
        UseSystemPasswordChar = true;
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

}
