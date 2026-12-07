# PDB 导出器

把 PDB（或带调试信息的 exe/dll）解析成前端需要的 JSON。解析本身全部走仓库自带的 `PdbParser`，这里只做两件事：注册回调、把结果拼成 JSON。

## 文件

| 路径 | 作用 |
|---|---|
| `main.cpp` | CLI 入口，替代仓库里原本空着的 `main.cpp` |
| `src/PDBParser.h` / `.cpp` | 原样来自 `PDBView/PdbView/PdbParser/`，只改了两处，见下 |
| `msdia140.dll` | DIA 运行时，和导出器放同一目录，免注册加载 |

## 对 PdbParser 的两处改动

1. `MEMBER_ITEM` 增加 `ULONGLONG TypeLength`，并在 `EnumDatas` 里填
   成员类型的长度。DIA 对 UDT 数据成员的 `get_length` / `get_offsetInUdt`
   都返回 `S_FALSE`，有效的偏移在 `get_offset`（落在 `SymAddr.Offset`），
   大小只能从 `get_type()->get_length` 取。
2. `main.cpp` 里按名字去重 UDT / 枚举 / 成员，因为 DIA 会把同一类型
   按编译单元重复上报（一个 6 万行的工程能报到六七百条，去重后剩四百多）。

## 编译（x64 原生工具链）

```
cl -utf-8 -EHsc -std:c++20 -O2 -MT -I src main.cpp src/PDBParser.cpp src/PDBSymbol.cpp ^
   -link diaguids.lib ole32.lib oleaut32.lib -Fe:PDBView.Export.exe
```

需要：
- MSVC v143/v145 工具链
- Windows SDK
- DIA SDK（VS 安装时勾选，或 Windows Kits 自带），头文件目录在 `%ProgramFiles%\Microsoft Visual Studio\<ver>\BuildTools\DIA SDK`

`-MT` 是静态链接 CRT，导出器才能在别人的机器上直接跑。`-utf-8` 不能省，
源码里有中文，用 GBK 会报 C4819。

## 用法

```
PDBView.Export.exe <input.pdb|exe|dll> [output.json]
```

不带输出路径就写 stdout（UTF-8），进度和错误写 stderr。
退出码：0 成功，1 参数错误，3 找不到 msdia140.dll，4 解析失败。

## 输出结构

```json
{
  "module": "foo.pdb",
  "arch": "AMD64",
  "udts":    [{ "name": "Point", "kind": "struct", "size": 24,
                "members": [{ "n": "X", "t": "int", "o": 0, "s": 4, "a": "public" }] }],
  "enums":   [{ "name": "Color", "base": "int", "values": [["Red", 1]] }],
  "funcs":   [{ "name": "?add@@YAHHH@Z", "und": "int add(int,int)",
                "rva": 4096, "len": 32, "type": "int(int, int)", "flags": ["IsStatic"] }],
  "publics": [{ "name": "add", "und": "add", "rva": 4096 }],
  "compilands": [{ "name": "foo.obj", "compiler": "Microsoft (R) Optimizing Compiler", "lang": "C++" }],
  "sources": [{ "file": "C:\\src\\foo.cpp", "chk": "MD5" }]
}
```

`o` 是成员在结构体内的偏移（字节），`s` 是成员大小，`a` 是访问权限。
前端 `web/index.html` 直接吃这个结构。

## 已知限制

- **纯 obj 的 PDB 没有函数和公共符号**。MSVC 只在链接后的 exe/dll 的 PDB 里
  才写函数符号，单编译一个 `cl /c` 产出的 PDB 里 DIA 查不到 `SymTagFunction` /
  `SymTagPublicSymbol`。要看函数列表，请对链接产物或它的 PDB 运行。
- **模板类型名重复**。同一模板的不同实例在 DIA 里名字可能完全相同（如
  `__crt_unique_heap_ptr`），导出时按名字合并，实例参数会丢。
- **只导出全局作用域**。命名空间/类内部的嵌套类型和成员函数目前不展开，
  需要的话走 `WalkScopes` 递归。
