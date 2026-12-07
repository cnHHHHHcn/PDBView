using System.Diagnostics;
using System.Text;
using System.Text.Json;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace PDBView.Desktop;

/// <summary>
/// 窗口壳：WebView2 载入打包进 exe 的 web/index.html，负责提供本地源
/// （走 pdbview.local 虚拟域，页面才有正常的 origin，localStorage 才能用）。
/// .pdb / .exe / .dll 交给内置的 C++ 导出器转成 JSON。
/// </summary>
public sealed class MainForm : Form
{
    private const string VirtualHost = "pdbview.app";
    private const string PageResource = "PDBView.Desktop.index.html";
    private const string ExporterResource = "PDBView.Desktop.export.exe";
    private const string DiaResource = "PDBView.Desktop.msdia140.dll";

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
        _web.DragEnter += (_, e) =>
        {
            if (e.Data?.GetDataPresent(DataFormats.FileDrop) == true) e.Effect = DragDropEffects.Copy;
        };
        _web.DragDrop += (_, e) =>
        {
            if (e.Data?.GetData(DataFormats.FileDrop) is string[] files && files.Length > 0)
                _ = OpenFileAsync(files[0]);
        };
        Controls.Add(_web);

        KeyDown += (_, e) =>
        {
            if (e.Control && e.KeyCode == Keys.O)
            {
                e.SuppressKeyPress = true;
                PickFile();
            }
        };

        Load += async (_, _) => await InitializeAsync();
    }

    private static string AppRoot => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "PDBView");

    private static string WebRoot => Path.Combine(AppRoot, "app");
    private static string ToolRoot => Path.Combine(AppRoot, "tools");
    private static string ExporterPath => Path.Combine(ToolRoot, "PDBView.Export.exe");

    /// <summary>把嵌入资源里的页面解到磁盘，内容变了才重写。</summary>
    private static void MaterializePage()
    {
        Directory.CreateDirectory(WebRoot);
        WriteResource(PageResource, Path.Combine(WebRoot, "index.html"));
    }

    /// <summary>解出 C++ 导出器和 DIA 运行时；两个文件必须同目录。</summary>
    private static void MaterializeTools()
    {
        Directory.CreateDirectory(ToolRoot);
        WriteResource(ExporterResource, ExporterPath);
        WriteResource(DiaResource, Path.Combine(ToolRoot, "msdia140.dll"));
    }

    private static void WriteResource(string name, string target)
    {
        using var stream = typeof(MainForm).Assembly.GetManifestResourceStream(name)
            ?? throw new InvalidOperationException($"找不到嵌入资源 {name}");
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
            MaterializeTools();

            // 部分机器/受管控环境下渲染进程会被沙箱直接踢掉（退出码 5），关掉沙箱
            var options = new CoreWebView2EnvironmentOptions("--no-sandbox --disable-gpu-sandbox");
            var env = await CoreWebView2Environment.CreateAsync(null, Path.Combine(AppRoot, "webview"), options);
            await _web.EnsureCoreWebView2Async(env);

            var core = _web.CoreWebView2;
            core.Settings.IsStatusBarEnabled = false;
            core.Settings.AreBrowserAcceleratorKeysEnabled = true;
            core.Settings.IsSwipeNavigationEnabled = false;
            core.SetVirtualHostNameToFolderMapping(VirtualHost, WebRoot, CoreWebView2HostResourceAccessKind.Allow);
            // 页面 → 宿主：跨进程对象不可靠，改用 postMessage
            core.WebMessageReceived += OnWebMessage;

            core.NavigationCompleted += async (_, e) =>
            {
                if (e.IsSuccess) await LoadInitialFileAsync();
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

    /// <summary>命令行带了一个文件就直接打开；没带就停在示例数据上。</summary>
    private async Task LoadInitialFileAsync()
    {
        if (_opened || _openPath is null) return;
        _opened = true;
        await OpenFileAsync(_openPath);
    }

    private async void OnWebMessage(object? sender, CoreWebView2WebMessageReceivedEventArgs e)
    {
        try
        {
            using var doc = JsonDocument.Parse(e.WebMessageAsJson);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object) return;
            if (!root.TryGetProperty("cmd", out var cmd)) return;

            switch (cmd.GetString())
            {
                case "pick":
                    PickFile();
                    break;
                case "error":
                    if (root.TryGetProperty("message", out var m)) ShowError(m.GetString() ?? "");
                    break;
            }
        }
        catch
        {
            // 非本协议的消息直接忽略
        }
    }

    private void ShowError(string message) => MessageBox.Show(
        "无法载入这个文件。\r\n\r\n" + message, "PDBView", MessageBoxButtons.OK, MessageBoxIcon.Warning);

    internal async Task OpenFileAsync(string path)
    {
        if (!File.Exists(path)) return;
        string name = Path.GetFileName(path);

        try
        {
            string json;
            string ext = Path.GetExtension(path).ToLowerInvariant();
            if (ext is ".pdb" or ".exe" or ".dll" or ".sys")
                json = await ExportPdbAsync(path);
            else
                json = await File.ReadAllTextAsync(path);

            string js =
                "(()=>{try{window.PDBViewLoad(JSON.parse(" + JsonSerializer.Serialize(json) + ")," +
                JsonSerializer.Serialize(name) + ");}catch(e){console.error(e)}})();";
            await _web.CoreWebView2.ExecuteScriptAsync(js);
            Text = $"PDBView — {name}";
            if (Environment.GetEnvironmentVariable("PDBVIEW_DEBUG_SHOT") == "1")
            {
                // 仅自测用：载入后自动选第一行，便于截图核对详情面板
                await Task.Delay(600);
                await _web.CoreWebView2.ExecuteScriptAsync(
                    "(document.querySelector('tbody tr')||{click(){}}).click()");
            }
        }
        catch (Exception ex)
        {
            ShowError($"{name}\r\n\r\n{ex.Message}");
        }
    }

    /// <summary>调用内置的 C++ 解析器，拿到 UTF-8 JSON。</summary>
    private static async Task<string> ExportPdbAsync(string pdb)
    {
        var psi = new ProcessStartInfo(ExporterPath)
        {
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add(pdb);

        using var process = Process.Start(psi)
            ?? throw new InvalidOperationException("无法启动 PDB 导出器");
        string json = await process.StandardOutput.ReadToEndAsync();
        string error = await process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync();

        if (process.ExitCode != 0)
            throw new InvalidOperationException(string.IsNullOrWhiteSpace(error)
                ? $"导出器退出码 {process.ExitCode}"
                : error.Trim());

        return json;
    }

    /// <summary>供页面调用：弹文件对话框。</summary>
    internal void PickFile()
    {
        using var dlg = new OpenFileDialog
        {
            Filter = "符号文件 (*.pdb;*.exe;*.dll)|*.pdb;*.exe;*.dll|JSON (*.json)|*.json|所有文件 (*.*)|*.*",
            CheckFileExists = true,
            Title = "打开 PDB 或 JSON",
        };
        if (dlg.ShowDialog(this) == DialogResult.OK) _ = OpenFileAsync(dlg.FileName);
    }
}
