using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace PDBView.Desktop;

/// <summary>
/// 窗口壳：WebView2 载入打包进 exe 的 web/index.html，负责提供本地源
/// （走 pdbview.local 虚拟域，页面才有正常的 origin，localStorage 才能用）。
/// </summary>
public sealed class MainForm : Form
{
    private const string VirtualHost = "pdbview.local";
    private const string ResourceName = "PDBView.Desktop.index.html";

    private static readonly Color Chrome = Color.FromArgb(23, 22, 20);

    private readonly WebView2 _web = new();
    private readonly string? _openPath;
    private bool _opened;

    public MainForm(string? openPath)
    {
        _openPath = openPath;

        Text = "PDBView";
        Width = 1440;
        Height = 900;
        MinimumSize = new Size(880, 560);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = Chrome;
        KeyPreview = true;

        _web.Dock = DockStyle.Fill;
        _web.DefaultBackgroundColor = Chrome;
        Controls.Add(_web);

        Load += async (_, _) => await InitializeAsync();
    }

    private static string AppRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PDBView");

    private static string WebRoot => Path.Combine(AppRoot, "app");

    /// <summary>把嵌入资源里的页面解到磁盘，内容变了才重写。</summary>
    private static void MaterializePage()
    {
        Directory.CreateDirectory(WebRoot);
        var target = Path.Combine(WebRoot, "index.html");

        using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(ResourceName)
            ?? throw new InvalidOperationException($"找不到嵌入资源 {ResourceName}");
        using var buffer = new MemoryStream();
        stream.CopyTo(buffer);
        var bytes = buffer.ToArray();

        if (File.Exists(target) && File.ReadAllBytes(target).AsSpan().SequenceEqual(bytes)) return;
        File.WriteAllBytes(target, bytes);
    }

    private async Task InitializeAsync()
    {
        try
        {
            MaterializePage();

            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(AppRoot, "webview"));
            await _web.EnsureCoreWebView2Async(env);

            var core = _web.CoreWebView2;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = true;
            core.Settings.IsSwipeNavigationEnabled = false;
            core.SetVirtualHostNameToFolderMapping(VirtualHost, WebRoot, CoreWebView2HostResourceAccessKind.Allow);

            core.NavigationCompleted += async (_, e) =>
            {
                if (e.IsSuccess) await LoadInitialFileAsync(core);
            };

            _web.Source = new Uri($"https://{VirtualHost}/index.html");
        }
        catch (Exception ex)
        {
            MessageBox.Show(
                "无法启动内嵌浏览器，请确认已安装 WebView2 运行时。\r\n\r\n" + ex.Message,
                "PDBView", MessageBoxButtons.OK, MessageBoxIcon.Error);
            Close();
        }
    }

    /// <summary>命令行带了一个 JSON 就直接打开；没带就停在示例数据上。</summary>
    private async Task LoadInitialFileAsync(CoreWebView2 core)
    {
        if (_opened || _openPath is null) return;
        _opened = true;

        string path = Path.GetFullPath(_openPath);
        if (!File.Exists(path)) return;

        try
        {
            string text = await File.ReadAllTextAsync(path);
            string name = Path.GetFileName(path);
            string js =
                "(()=>{try{window.PDBViewLoad(JSON.parse(" + JsonSerializer.Serialize(text) + ")," +
                JsonSerializer.Serialize(name) + ");}catch(e){}})();";
            await core.ExecuteScriptAsync(js);
            Text = $"PDBView — {name}";
        }
        catch
        {
            // 文件读不了或不是合法 JSON，就保持示例数据，不打断启动
        }
    }
}
