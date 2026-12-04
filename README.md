# PDBView

Windows 下读取与查看 PDB 调试符号。

```
PDBView/PdbView/PdbParser/   基于 DIA SDK 的 PDB 解析封装
  PDBParser.h / .cpp         枚举编译单元、公共符号、UDT、枚举、函数、源文件、段与节贡献等
  PDBParser_Doc/             各接口的说明页
web/index.html               符号浏览器前端（单文件，无外部依赖）
```

## PdbParser

通过 DIA SDK 打开 `*.pdb`，把符号分门别类枚举出来，并负责把类型、成员、调用约定等格式化成可读文本。
`PDBParser_Doc/` 下每个接口各有一页说明，从 `00_Overview.html` 进去看。

## 前端

直接用浏览器打开 `web/index.html`，内置一份示例数据可以先看效果。

- 左栏切换符号类别，中间列表点击表头排序，右栏是详细信息
- 类型名可点击跳转，`Backspace` 逐级返回
- 点「打开 JSON」或把 JSON 文件拖进窗口即可换成真实符号数据
- 按键：`/` 搜索、`↑` `↓` 选择、`Backspace` 返回、`T` 切换明暗

数据格式：

```json
{
  "module": "sample.pdb",
  "arch": "AMD64",
  "udts":       [{ "name": "_SAMPLE_HEADER", "kind": "struct", "size": 32,
                   "members": [{ "n": "Magic", "t": "unsigned long", "o": 0, "s": 4, "a": "public" }] }],
  "enums":      [{ "name": "SAMPLE_KIND", "base": "int", "values": [["KindFile", 1]] }],
  "funcs":      [{ "name": "?Draw@Canvas@@QEAAXH@Z", "und": "Canvas::Draw(int)",
                   "rva": 4464, "len": 210, "type": "void __cdecl(int)", "flags": ["IsVirtual"] }],
  "publics":    [{ "name": "main", "und": "main", "rva": 4112 }],
  "compilands": [{ "name": "main.obj", "compiler": "Microsoft (R) Optimizing Compiler", "lang": "C++" }],
  "sources":    [{ "file": "C:\\src\\main.cpp", "chk": "SHA256" }]
}
```

前端只负责展示，解析交给 `PdbParser`，把枚举结果按上面的结构导出成 JSON 即可对接。
