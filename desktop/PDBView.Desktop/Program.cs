using System.Reflection;
using System.Runtime.InteropServices;
using System.Windows.Forms;

namespace PDBView.Desktop;

internal static class Program
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetDllDirectoryW(string path);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr LoadLibraryW(string path);

    [STAThread]
    private static void Main(string[] args)
    {
        // WebView2Loader.dll 在单文件发布时靠在宿主目录，先把原生库目录挂上去
        string dir = AppContext.BaseDirectory;
        SetDllDirectoryW(dir);
        LoadLibraryW(Path.Combine(dir, "WebView2Loader.dll"));

        Application.SetHighDpiMode(HighDpiMode.PerMonitorV2);
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Application.Run(new MainForm(args.Length > 0 ? args[0] : null));
    }
}
