# PDBView

把 PDB 符号文件变成可以浏览的界面：左边按类别列出类型、枚举、函数、公共符号，
点开能看到结构体的内存布局、每个成员的偏移和大小、还原出来的 C++ 声明。

```
web/index.html          前端，单文件，无外部依赖
native/                 解析器：调用 PdbParser 把 PDB 转成 JSON
desktop/                Windows 桌面壳：.NET 8 WinForms + WebView2
build.cmd               一键构建，产出 dist\PDBView.Export.exe
```

## 署名

- cnHHHHHcn：**native\src**、**PDBView-vs2022**、**PDBParser_Doc**
- Ying-Tang-W 樱糖：**前端**、**Native 封装**、**桌面壳**、**构建脚本**

## 关于 PDBParser

PDBParser 是本项目自研的 PDB 解析库，源码共三份：

| 文件 | 职责 |
|---|---|
| `PDBParser.h` | 全部类型/枚举/结构体、回调注册类声明、API 原型、宏与 extern 声明 |
| `PDBParser.cpp` | 注册表实现、加载/查找/释放、16 个符号枚举接口、14 个 DIA 表枚举接口、GetType 类型串生成 |
| `PDBSymbol.cpp` | 19 张 `rgXxx` 字符串表、`mpIa64regSz` 映射表与寄存器名解析入口 |

核心设计三条全局契约：

- **回调先行**：EnumXxx 依赖的槽没注册 → 顶层 `PDB_STATUS_CALLBACK_REGISTER_FAILED`，细分原因看 `cbStatus`。
- **借用即还**：回调收到的 BSTR / 堆数组在回调返回后立即释放，留存必须**深拷贝**。
- **两套状态码**：顶层 `PDB::STATUS` 与注册表 `CALLBACK_STATUS` 各管各的；逐符号子枚举结果另有状态数组。

PDBParser 完整文档见 `PDBParser_Doc/` 目录，按"数据类型 → 回调注册 → 核心流程 → 符号与表枚举 → 类型串 → 元数据表 → 全局工具"组织，共 7 章 57 页。

## 自己构建

### 需要装的

| 依赖 | 版本 | 哪里拿 |
|---|---|---|
| **Visual Studio**（含 C++ 工具链） | 2022 或更新 | [下载](https://visualstudio.microsoft.com/downloads/)，安装时勾选 **使用 C++ 的桌面开发** 和 **C++ 分析工具** |
| **.NET SDK** | 8.0 或更新 | [下载](https://dotnet.microsoft.com/download) |
| **WebView2 运行时** | 任意较新版本 | Win10/11 一般自带；没有的话[这里](https://developer.microsoft.com/microsoft-edge/webview2/)装 |

C++ 分析工具是为了 **DIA SDK**——解析 PDB 靠它。如果已经装了 VS 但构建脚本报找不到
DIA SDK，去 Visual Studio Installer 里点「修改」，把这一项补上。

### 构建

```
git clone https://github.com/cnHHHHHcn/PDBView.git
cd PDBView
build.cmd
```

脚本做三件事：编译 C++ 导出器（`native\build.cmd`）→ 发布桌面壳 → 把产物放进 `dist\`。

产出结构：

```
dist\
  PDBView.exe                 主程序
  WebView2Loader.dll          WebView2 的原生加载器，必须在旁边
  runtimes\win-x64\native\    WebView2 的 x64 原生库
  *.dll                       WebView2 包附带的 WPF 依赖，删不掉但用不上，留着
```

`dist\` 整个目录可以拷到别的机器上跑，**不需要装 .NET**（发布是自包含的）。

如果坚持要单文件 exe，把 `desktop/PDBView.Desktop/PDBView.Desktop.csproj` 里的
`IncludeNativeLibrariesForSelfExtract` 改成 `true` 再发布——但在开启了沙箱策略的机器上，
WebView2 的渲染进程会直接退出（退出码 5），所以默认没这么做。

### 只构建解析器

```
native\build.cmd
```

产出 `native\PDBView.Export.exe`，命令行用法与 JSON 结构见 [native/README.md](native/README.md)。
这个工具不依赖 .NET，单独也能用。

## 用法

```
PDBView.exe                      打开，显示示例数据
PDBView.exe  C:\path\to\foo.pdb  直接打开这个 PDB
```

窗口里也可以：

- 点右上角 **打开文件**，或按 `Ctrl+O`
- 把 `.pdb` / `.exe` / `.dll` 拖进窗口
- `T` 键切换明暗主题

## 前端单独用

`web/index.html` 不用构建，浏览器直接打开即可，喂 JSON 就行：

```json
{
  "module": "foo.pdb",
  "arch": "AMD64",
  "udts": [{ "name": "Point", "kind": "struct", "size": 24,
             "members": [{ "n": "X", "t": "int", "o": 0, "s": 4, "a": "public" }] }],
  "enums": [], "funcs": [], "publics": [], "compilands": [], "sources": []
}
```

字段含义见 [native/README.md](native/README.md)。

## 已知限制

- **纯 obj 的 PDB 没有函数和公共符号**。MSVC 只在链接产物（exe/dll）的 PDB 里
  写这些，单编译一个 `.cpp` 得到的 PDB 只能看到类型和枚举。要看函数列表，
  请对链接后的 PDB 运行。
- 只导出全局作用域，命名空间内部和类的成员函数暂未展开。
- 同名的模板实例会被合并（DIA 给出的名字相同，实例参数区分不出来）。
- 桌面壳用 `--no-sandbox` 启动 WebView2，否则在某些策略收紧的机器上渲染进程
  会被直接结束。
