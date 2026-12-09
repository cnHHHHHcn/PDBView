// PDBView 导出器：用仓库自带的 PdbParser 把 PDB 转成前端需要的 JSON。
// 用法：PDBView.Export.exe <input.pdb|exe|dll> [output.json]
// 不指定输出文件时写 stdout（纯 UTF-8 JSON，进度信息走 stderr）。

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <objbase.h>
#include <comdef.h>

#include "PdbParser\PDBParser.h"

#include <algorithm>
#include <cstdlib>
#include <cwchar>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

DWORD g_dwMachineType = 0;

namespace {

/* ---------------- JSON 基础 ---------------- */

std::string utf8(const wchar_t* s) {
  if (!s) return {};
  int n = WideCharToMultiByte(CP_UTF8, 0, s, -1, nullptr, 0, nullptr, nullptr);
  if (n <= 1) return {};
  std::string out(static_cast<size_t>(n - 1), '\0');
  WideCharToMultiByte(CP_UTF8, 0, s, -1, &out[0], n, nullptr, nullptr);
  return out;
}

std::string q(const std::string& s) {
  std::string o = "\"";
  for (unsigned char c : s) {
    switch (c) {
      case '"': o += "\\\""; break;
      case '\\': o += "\\\\"; break;
      case '\b': o += "\\b"; break;
      case '\f': o += "\\f"; break;
      case '\n': o += "\\n"; break;
      case '\r': o += "\\r"; break;
      case '\t': o += "\\t"; break;
      default:
        if (c < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof(buf), "\\u%04x", c);
          o += buf;
        } else {
          o += static_cast<char>(c);
        }
    }
  }
  o += '"';
  return o;
}

std::string qs(BSTR s) { return q(utf8(s)); }
std::string num(long long v) { return std::to_string(v); }
std::string numu(unsigned long long v) { return std::to_string(v); }

template <size_t N>
std::string tableAt(const wchar_t* const (&tab)[N], DWORD i) {
  return utf8(i < N ? tab[i] : L"");
}

/* ---------------- 前端要的数据结构 ---------------- */

struct Member {
  std::string n, t, a;
  unsigned long long o = 0, s = 0;
  bool bit = false;   // 位域：o 是所在存储单元偏移，bp 是位内起始位，s 是位宽
  unsigned long long bp = 0;
  unsigned long long bitUnit = 0;  // 位域所属存储单元的字节数
};
struct Udt {
  std::string name, kind;
  unsigned long long size = 0;
  std::vector<Member> members;
};
struct EnumItem { std::string n; long long v = 0; };
struct EnumDef { std::string name, base; std::vector<EnumItem> values; };
// 函数局部变量：DIA 在 EnumFunctions 里对每个函数调 EnumDatas 时顺带给出
struct Local {
  std::string n, t;
  unsigned long long len = 0;
  unsigned long long offset = 0;
  std::string kind;   // local / param / static
};

struct Func {
  std::string name, und, type;
  unsigned long long rva = 0, len = 0;
  std::vector<std::string> flags;
  std::vector<Local> locals;
};
struct Public { std::string name, und; unsigned long long rva = 0; };
struct Compiland { std::string name, compiler, lang; };
struct Source { std::string file, chk; };

// typedef：独立于 UDT 的别名符号
struct Typedef {
  std::string name, type, base;
  unsigned long long len = 0;
  bool isConst = false, isRef = false;
};
// 函数调试信息：prolog/epilog 的地址对
struct FuncDebug {
  std::string what;  // "start" / "end"
  unsigned long long rva = 0, len = 0;
  std::vector<std::string> flags;
};
// 段（由节贡献聚合出来的 COFF section）
struct Segment {
  unsigned long long reader = 0, rva = 0, len = 0;
  unsigned long long frame = 0, section = 0;
  std::string perm;  // 例 "R-X"
};
// 节贡献：每个 obj 对某个 section 的贡献
struct SectionContrib {
  std::string compiland;
  unsigned long long rva = 0, len = 0, section = 0;
  unsigned long long dataCrc = 0, relocCrc = 0;
  std::string perm;
};
// 帧数据（FPO）
struct FrameData {
  unsigned long long rva = 0;
  std::string type, program;
  unsigned long long params = 0, prolog = 0, locals = 0, block = 0, savedRegs = 0, maxStack = 0;
  std::vector<std::string> flags;
};
// 注入源码
struct InjectedSource {
  std::string file, obj, vfile;
  unsigned long long len = 0;
  unsigned long long crc = 0;
  unsigned long long compression = 0;
};
// 行号
struct LineInfo {
  std::string file, compiland;
  unsigned long long rva = 0, len = 0, line = 0, lineEnd = 0, col = 0, colEnd = 0;
  bool statement = false;
};

std::vector<Udt> g_udts;
std::vector<EnumDef> g_enums;
std::vector<Func> g_funcs;
std::vector<Public> g_publics;
std::vector<Compiland> g_comps;
std::vector<Source> g_sources;
std::vector<Typedef> g_typedefs;
std::vector<FuncDebug> g_funcdebugs;
std::vector<Segment> g_segments;
std::vector<SectionContrib> g_sections;
std::vector<FrameData> g_frames;
std::vector<InjectedSource> g_injected;
std::vector<LineInfo> g_lines;

// 当前回调上下文。EnumFunctions 对每个函数依次调用
// EnumDatas(函数符号) -> EnumFuncDebugs，所以 Data 回调到达时
// 还没有对应的 FUNCTION 回调；这里先攒下来，等 OnFunc 收尾时挂上去。
enum class Owner { None, Udt, Enum, Func } g_owner /*  = Owner::None */;
std::vector<Local> g_pendingLocals;
size_t g_cur = 0;

/* ---------------- 回调 ---------------- */

void OnCompiland(ULONG, BSTR name, PDB::COMPILAND_DETAIL d) {
  Compiland c;
  c.name = utf8(name);
  c.compiler = utf8(d.CompilerName);
  c.lang = tableAt(rgLanguage, d.Language);
  if (c.lang.empty()) c.lang = "C++";
  g_comps.push_back(std::move(c));
}

void OnPublic(PDB::SYMBOL_ADDRESS src, PDB::SYMBOL_ADDRESS, BSTR name, BSTR und) {
  Public p;
  p.name = utf8(name);
  p.und = utf8(und);
  if (p.und.empty()) p.und = p.name;
  p.rva = src.RVA;
  g_publics.push_back(std::move(p));
}

const char* udtKind(UdtKind k) {
  switch (k) {
    case UdtStruct: return "struct";
    case UdtClass: return "class";
    case UdtUnion: return "union";
    case UdtInterface: return "interface";
    default: return "struct";
  }
}

template <class T>
size_t findNamed(const std::vector<T>& v, const std::string& name) {
  for (size_t i = 0; i < v.size(); ++i) if (v[i].name == name) return i;
  return v.size();
}

void OnUdt(PDB::TYPEDEF t) {
  std::string name = utf8(t.Name);
  if (name.empty()) return;
  size_t at = findNamed(g_udts, name);
  if (at == g_udts.size()) {
    Udt u;
    u.name = name;
    u.kind = udtKind(t.Kind);
    u.size = t.Length;
    g_udts.push_back(std::move(u));
    at = g_udts.size() - 1;
  }
  g_cur = at;
  g_owner = Owner::Udt;
}

void OnEnum(PDB::TYPEDEF t) {
  std::string name = utf8(t.Name);
  if (name.empty()) return;
  size_t at = findNamed(g_enums, name);
  if (at == g_enums.size()) {
    EnumDef e;
    e.name = name;
    e.base = tableAt(rgBaseType, t.BaseType);
    if (e.base.empty()) e.base = "int";
    g_enums.push_back(std::move(e));
    at = g_enums.size() - 1;
  }
  g_cur = at;
  g_owner = Owner::Enum;
}

long long variantInt(const VARIANT& v) {
  switch (v.vt) {
    case VT_I1: return v.cVal;
    case VT_UI1: return v.bVal;
    case VT_I2: return v.iVal;
    case VT_UI2: return v.uiVal;
    case VT_I4: return v.lVal;
    case VT_UI4: return v.ulVal;
    case VT_INT: return v.intVal;
    case VT_UINT: return v.uintVal;
    case VT_I8: return static_cast<long long>(v.llVal);
    case VT_UI8: return static_cast<long long>(v.ullVal);
    case VT_BSTR: return v.bstrVal ? std::wcstoll(v.bstrVal, nullptr, 0) : 0;
    default: return 0;
  }
}

const char* dataKindName(DataKind k) {
  switch (k) {
    case DataIsLocal: return "local";
    case DataIsParam: return "param";
    case DataIsStaticLocal: return "static";
    case DataIsFileStatic: return "file-static";
    case DataIsGlobal: return "global";
    case DataIsMember: return "member";
    default: return "";
  }
}

void OnData(PDB::MEMBER_MANAGER mm) {
  if (!mm.Item || mm.Count <= 0) return;
  for (LONG i = 0; i < mm.Count; ++i) {
    const PDB::MEMBER_ITEM& m = mm.Item[i];
    if (g_owner == Owner::Udt && g_cur < g_udts.size()) {
      Member x;
      x.n = utf8(m.Name);
      x.t = utf8(m.Type);
      if (x.t.empty()) x.t = "void";
      x.a = m.Access == CV_private ? "private" : (m.Access == CV_protected ? "protected" : "public");
      // DIA 对 UDT 数据成员：get_offsetInUdt/get_length 都返回 S_FALSE，
      // 有效值是 get_offset（落在 SymAddr.Offset）与成员类型的长度（TypeLength）。
      x.o = static_cast<unsigned long long>(m.SymAddr.Offset);
      if (m.LocIsBitField) {
        // 位域：占用的是所在存储单元里的若干位，
        // 字节长度对位域没有意义（get_length 给的是位宽），这里换算成字节给前端画图
        x.bit = true;
        x.bp = m.BitPosition;
        x.s = m.BitSize;                       // 位数
        unsigned long long unit = m.TypeLength ? m.TypeLength : (m.BitSize > 0 ? 4 : 0);
        if (unit == 0) unit = 4;
        x.bitUnit = unit;                      // 存储单元字节数
        if (x.t == "float" && unit == 8) x.t = "double";
      } else {
        x.s = m.TypeLength ? m.TypeLength : m.SymAddr.Length;
        // DIA 把 double 也报成 btFloat，长度 8 时才是 double
        if (x.t == "float" && x.s == 8) x.t = "double";
      }
      auto& members = g_udts[g_cur].members;
      bool dup = false;
      for (const auto& old : members) {
        if (old.n == x.n && old.o == x.o && old.t == x.t && old.bp == x.bp) { dup = true; break; }
      }
      if (!dup) members.push_back(std::move(x));
    } else if (g_owner == Owner::Enum && g_cur < g_enums.size()) {
      std::string vn = utf8(m.Name);
      auto& values = g_enums[g_cur].values;
      bool dup = false;
      for (const auto& old : values) if (old.n == vn) { dup = true; break; }
      if (!dup) values.push_back({vn, variantInt(m.Value)});
    } else if (g_owner == Owner::Func) {
      // 函数作用域下的 Data：局部变量、形参、静态局部变量
      std::string kind = dataKindName(m.Kind);
      if (kind.empty()) continue;
      Local x;
      x.n = utf8(m.Name);
      if (x.n.empty()) x.n = "(anonymous)";
      x.t = utf8(m.Type);
      if (x.t.empty()) x.t = "void";
      x.len = m.TypeLength ? m.TypeLength : m.SymAddr.Length;
      x.offset = static_cast<unsigned long long>(m.SymAddr.Offset);
      x.kind = kind;
      bool dup = false;
      for (const auto& old : g_pendingLocals) {
        if (old.n == x.n && old.offset == x.offset && old.t == x.t) { dup = true; break; }
      }
      if (!dup) g_pendingLocals.push_back(std::move(x));
    }
  }
}

void addFlag(std::vector<std::string>& f, bool on, const char* name) {
  if (on) f.push_back(name);
}

void OnFunc(PDB::FUNCTION f) {
  // EnumFunctions 的处理顺序是 回调 FUNCTION -> EnumDatas -> EnumFuncDebugs，
  // 所以这里拿到的是上一个函数留下的局部变量(除去第一次OnFunc调用，那个时候还没有局部变量)，正好属于当前函数
  if (!g_funcs.empty()) {
    g_funcs.back().locals.swap(g_pendingLocals);
    g_pendingLocals.clear();
  }

  Func x;
  x.name = utf8(f.Name);
  x.und = utf8(f.undName);
  if (x.und.empty()) x.und = x.name;
  x.type = utf8(f.Type);
  x.rva = f.SymAddr.RVA;
  x.len = f.SymAddr.Length;
  const auto& p = f.Property;
  addFlag(x.flags, p.IsConst, "IsConst");
  addFlag(x.flags, p.IsVirtual, "IsVirtual");
  addFlag(x.flags, p.IsStatic, "IsStatic");
  addFlag(x.flags, p.IsNaked, "IsNaked");
  addFlag(x.flags, p.hasEH, "hasEH");
  addFlag(x.flags, p.hasEHa, "hasEHa");
  addFlag(x.flags, p.hasSEH, "hasSEH");
  addFlag(x.flags, p.hasSecurityChecks, "hasSecurityChecks");
  addFlag(x.flags, p.noInline, "noInline");
  addFlag(x.flags, p.noReturn, "noReturn");
  addFlag(x.flags, p.noReached, "noReached");
  addFlag(x.flags, p.IsVolatile, "IsVolatile");
  addFlag(x.flags, p.IsUnalign, "IsUnalign");

  g_funcs.push_back(std::move(x));
}

void OnSource(PDB::SOURCEFILE_INFO s) {
  Source x;
  x.file = utf8(s.FileName);
  x.chk = tableAt(rgCheckSum, static_cast<DWORD>(s.CheckSumType));
  if (x.chk.empty()) x.chk = "None";
  g_sources.push_back(std::move(x));
}

void OnTypedef(PDB::TYPEDEF t) {
  std::string name = utf8(t.Name);
  if (name.empty()) return;
  Typedef x;
  x.name = name;
  x.type = utf8(t.Type);
  x.base = tableAt(rgBaseType, t.BaseType);
  x.len = t.Length;
  // DIA 把 wchar_t 按 btWChar 处理并给出 2 字节（窄字符假设），
  // 但 MSVC 的 wchar_t 在 x86/x64 上都是 4 字节，按实际类型名纠正
  if (x.len == 2 && x.name == "wchar_t") x.len = 4;
  if (x.len == 0 && !x.type.empty()) {
    // 少数 typedef 目标类型拿不到长度，按常见宽度兜底
    if (x.type == "void*" || x.type.size() > 1 && x.type.back() == '*') x.len = 8;
    else if (x.type == "int" || x.type == "unsigned int" || x.type == "float") x.len = 4;
    else if (x.type == "short" || x.type == "unsigned short") x.len = 2;
    else if (x.type == "char" || x.type == "unsigned char" || x.type == "bool") x.len = 1;
  }
  x.isConst = t.Property.IsConst != 0;
  x.isRef = t.Property.IsReference != 0;
  g_typedefs.push_back(std::move(x));
}

void OnFuncDebug(PDB::FUNCDEBUG_MANAGER m) {
  if (!m.Item || (m.Start + m.End) <= 0) return;
  const LONG total = m.Start + m.End;
  for (LONG i = 0; i < total; ++i) {
    const PDB::FUNCDEBUG& d = m.Item[i];
    FuncDebug x;
    x.what = i < m.Start ? "start" : "end";
    x.rva = d.SymAddr.RVA;
    x.len = d.SymAddr.Length;
    const auto& p = d.Property;
    addFlag(x.flags, p.IsStatic, "IsStatic");
    addFlag(x.flags, p.noInline, "noInline");
    addFlag(x.flags, p.noReturn, "noReturn");
    addFlag(x.flags, p.noReached, "noReached");
    addFlag(x.flags, p.optimizedCodeDebugInfo, "optimizedCodeDebugInfo");
    addFlag(x.flags, p.IsConst, "IsConst");
    addFlag(x.flags, p.IsFarReturn, "IsFarReturn");
    g_funcdebugs.push_back(std::move(x));
  }
}

std::string permOf(bool r, bool w, bool x) {
  std::string s;
  s += r ? 'R' : '-';
  s += w ? 'W' : '-';
  s += x ? 'X' : '-';
  return s;
}

void OnSegment(PDB::SEGMENT s) {
  Segment x;
  x.rva = s.SymAddr.RVA;
  x.len = s.SymAddr.Length;
  x.section = s.SymAddr.Section;
  x.frame = s.Frame;
  x.perm = permOf(s.Property.Read, s.Property.Write, s.Property.Execute);
  g_segments.push_back(std::move(x));
}

void OnSectionContrib(PDB::SECTION_CONTRIB s) {
  SectionContrib x;
  x.compiland = utf8(s.CompilandName);
  x.rva = s.SymAddr.RVA;
  x.len = s.SymAddr.Length;
  x.section = s.SymAddr.Section;
  x.dataCrc = s.DataCrc;
  x.relocCrc = s.RelocCrc;
  x.perm = permOf(s.Property.Read, s.Property.Write, s.Property.Execute);
  g_sections.push_back(std::move(x));
}

void OnFrameData(PDB::FRAME_DATA f) {
  FrameData x;
  x.rva = f.SymAddr.RVA;
  x.type = tableAt(rgFrameTypes, f.Type);
  x.program = utf8(f.Program);
  x.params = f.LengthParams;
  x.prolog = f.LengthProlog;
  x.locals = f.LengthLocals;
  x.block = f.LengthBlock;
  x.savedRegs = f.LengthSavedRegisters;
  x.maxStack = f.MaxStack;
  addFlag(x.flags, f.Property.SystemExceptionHanding, "SystemEH");
  addFlag(x.flags, f.Property.CplusplusExceptionHanding, "CppEH");
  addFlag(x.flags, f.Property.FunctionStart, "FunctionStart");
  addFlag(x.flags, f.Property.AllocateBasePointer, "AllocateBasePointer");
  g_frames.push_back(std::move(x));
}

void OnInjected(PDB::INJECTED_SOURCE s) {
  InjectedSource x;
  x.file = utf8(s.FileName);
  x.obj = utf8(s.ObjFileName);
  x.vfile = utf8(s.VirtualFileName);
  x.len = s.Length;
  x.crc = s.Crc;
  x.compression = s.SourceCompression;
  g_injected.push_back(std::move(x));
}

void OnLine(PDB::LINENUMBER l) {
  LineInfo x;
  x.file = utf8(l.SourceFile.FileName);
  x.compiland = utf8(l.CompilandName);
  x.rva = l.SymAddr.RVA;
  x.len = l.SymAddr.Length;
  x.line = l.LineStart;
  x.lineEnd = l.LineEnd;
  x.col = l.ColStart;
  x.colEnd = l.ColEnd;
  x.statement = l.Property.Statement != 0;
  g_lines.push_back(std::move(x));
}

/* ---------------- 免注册加载 msdia140.dll ---------------- */

HMODULE g_dia = nullptr;

IDiaDataSource* makeDataSource(std::wstring& err) {
  const wchar_t* candidates[] = {L"msdia140.dll", L"msdia120.dll"};
  for (const wchar_t* name : candidates) {
    g_dia = LoadLibraryW(name);
    if (g_dia) break;
  }
  if (!g_dia) {
    err = L"找不到 msdia140.dll，请把它放在导出器同目录";
    return nullptr;
  }
  using PFN = HRESULT(WINAPI*)(REFCLSID, REFIID, void**);
  auto getObject = reinterpret_cast<PFN>(GetProcAddress(g_dia, "DllGetClassObject"));
  if (!getObject) {
    err = L"msdia140.dll 没有 DllGetClassObject 入口";
    return nullptr;
  }
  IClassFactory* cf = nullptr;
  HRESULT hr = getObject(__uuidof(DiaSource), __uuidof(IClassFactory), reinterpret_cast<void**>(&cf));
  if (FAILED(hr) || !cf) {
    err = L"创建 DIA 类工厂失败";
    return nullptr;
  }
  IDiaDataSource* ds = nullptr;
  hr = cf->CreateInstance(nullptr, __uuidof(IDiaDataSource), reinterpret_cast<void**>(&ds));
  cf->Release();
  if (FAILED(hr) || !ds) {
    err = L"创建 IDiaDataSource 失败";
    return nullptr;
  }
  return ds;
}

/* ---------------- 输出 ---------------- */

std::string archName(DWORD m) {
  switch (m) {
    case IMAGE_FILE_MACHINE_AMD64: return "AMD64";
    case IMAGE_FILE_MACHINE_I386: return "x86";
    case IMAGE_FILE_MACHINE_IA64: return "IA64";
    case IMAGE_FILE_MACHINE_ARM64: return "ARM64";
    case IMAGE_FILE_MACHINE_ARM: return "ARM";
    default: return "unknown";
  }
}

std::string json(const std::wstring& path) {
  std::ostringstream o;
  o << "{\"module\":" << q(utf8(std::filesystem::path(path).filename().wstring().c_str()))
    << ",\"arch\":" << q(archName(g_dwMachineType)) << ",\"udts\":[";
  for (size_t i = 0; i < g_udts.size(); ++i) {
    const Udt& u = g_udts[i];
    if (i) o << ',';
    o << "{\"name\":" << q(u.name) << ",\"kind\":" << q(u.kind)
      << ",\"size\":" << numu(u.size) << ",\"members\":[";
    for (size_t j = 0; j < u.members.size(); ++j) {
      const Member& m = u.members[j];
      if (j) o << ',';
      o << "{\"n\":" << q(m.n) << ",\"t\":" << q(m.t)
        << ",\"o\":" << numu(m.o) << ",\"s\":" << numu(m.s)
        << ",\"a\":" << q(m.a);
      if (m.bit) {
        o << ",\"bit\":true,\"bp\":" << numu(m.bp) << ",\"unit\":" << numu(m.bitUnit);
      }
      o << '}';
    }
    o << "]}";
  }
  o << "],\"enums\":[";
  for (size_t i = 0; i < g_enums.size(); ++i) {
    const EnumDef& e = g_enums[i];
    if (i) o << ',';
    o << "{\"name\":" << q(e.name) << ",\"base\":" << q(e.base) << ",\"values\":[";
    for (size_t j = 0; j < e.values.size(); ++j) {
      if (j) o << ',';
      o << '[' << q(e.values[j].n) << ',' << num(e.values[j].v) << ']';
    }
    o << "]}";
  }
  o << "],\"funcs\":[";
  for (size_t i = 0; i < g_funcs.size(); ++i) {
    const Func& f = g_funcs[i];
    if (i) o << ',';
    o << "{\"name\":" << q(f.name) << ",\"und\":" << q(f.und)
      << ",\"rva\":" << numu(f.rva) << ",\"len\":" << numu(f.len)
      << ",\"type\":" << q(f.type) << ",\"flags\":[";
    for (size_t j = 0; j < f.flags.size(); ++j) {
      if (j) o << ',';
      o << q(f.flags[j]);
    }
    o << "],\"locals\":[";
    for (size_t j = 0; j < f.locals.size(); ++j) {
      const Local& l = f.locals[j];
      if (j) o << ',';
      o << "{\"n\":" << q(l.n) << ",\"t\":" << q(l.t)
        << ",\"len\":" << numu(l.len) << ",\"offset\":" << numu(l.offset)
        << ",\"kind\":" << q(l.kind) << '}';
    }
    o << "]}";
  }
  o << "],\"publics\":[";
  for (size_t i = 0; i < g_publics.size(); ++i) {
    const Public& p = g_publics[i];
    if (i) o << ',';
    o << "{\"name\":" << q(p.name) << ",\"und\":" << q(p.und)
      << ",\"rva\":" << numu(p.rva) << '}';
  }
  o << "],\"compilands\":[";
  for (size_t i = 0; i < g_comps.size(); ++i) {
    const Compiland& c = g_comps[i];
    if (i) o << ',';
    o << "{\"name\":" << q(c.name) << ",\"compiler\":" << q(c.compiler)
      << ",\"lang\":" << q(c.lang) << '}';
  }
  o << "],\"sources\":[";
  for (size_t i = 0; i < g_sources.size(); ++i) {
    const Source& s = g_sources[i];
    if (i) o << ',';
    o << "{\"file\":" << q(s.file) << ",\"chk\":" << q(s.chk) << '}';
  }

  o << "],\"typedefs\":[";
  for (size_t i = 0; i < g_typedefs.size(); ++i) {
    const Typedef& t = g_typedefs[i];
    if (i) o << ',';
    // name 是别名，type 是它指向的原始声明
    o << "{\"name\":" << q(t.name) << ",\"type\":" << q(t.type)
      << ",\"base\":" << q(t.base) << ",\"len\":" << numu(t.len)
      << ",\"const\":" << (t.isConst ? "true" : "false")
      << ",\"ref\":" << (t.isRef ? "true" : "false") << '}';
  }

  o << "],\"segments\":[";
  for (size_t i = 0; i < g_segments.size(); ++i) {
    const Segment& s = g_segments[i];
    if (i) o << ',';
    o << "{\"rva\":" << numu(s.rva) << ",\"len\":" << numu(s.len)
      << ",\"section\":" << numu(s.section) << ",\"frame\":" << numu(s.frame)
      << ",\"perm\":" << q(s.perm) << '}';
  }

  o << "],\"sectionContribs\":[";
  for (size_t i = 0; i < g_sections.size(); ++i) {
    const SectionContrib& s = g_sections[i];
    if (i) o << ',';
    o << "{\"compiland\":" << q(s.compiland) << ",\"rva\":" << numu(s.rva)
      << ",\"len\":" << numu(s.len) << ",\"section\":" << numu(s.section)
      << ",\"perm\":" << q(s.perm) << ",\"dataCrc\":" << numu(s.dataCrc)
      << ",\"relocCrc\":" << numu(s.relocCrc) << '}';
  }

  o << "],\"frameData\":[";
  for (size_t i = 0; i < g_frames.size(); ++i) {
    const FrameData& f = g_frames[i];
    if (i) o << ',';
    o << "{\"rva\":" << numu(f.rva) << ",\"type\":" << q(f.type)
      << ",\"program\":" << q(f.program) << ",\"params\":" << numu(f.params)
      << ",\"prolog\":" << numu(f.prolog) << ",\"locals\":" << numu(f.locals)
      << ",\"block\":" << numu(f.block) << ",\"savedRegs\":" << numu(f.savedRegs)
      << ",\"maxStack\":" << numu(f.maxStack) << ",\"flags\":[";
    for (size_t j = 0; j < f.flags.size(); ++j) {
      if (j) o << ',';
      o << q(f.flags[j]);
    }
    o << "]}";
  }

  o << "],\"injectedSources\":[";
  for (size_t i = 0; i < g_injected.size(); ++i) {
    const InjectedSource& s = g_injected[i];
    if (i) o << ',';
    o << "{\"file\":" << q(s.file) << ",\"obj\":" << q(s.obj)
      << ",\"vfile\":" << q(s.vfile) << ",\"len\":" << numu(s.len)
      << ",\"crc\":" << numu(s.crc) << ",\"compression\":" << numu(s.compression) << '}';
  }

  o << "],\"funcdebugs\":[";
  for (size_t i = 0; i < g_funcdebugs.size(); ++i) {
    const FuncDebug& d = g_funcdebugs[i];
    if (i) o << ',';
    o << "{\"what\":" << q(d.what) << ",\"rva\":" << numu(d.rva)
      << ",\"len\":" << numu(d.len) << ",\"flags\":[";
    for (size_t j = 0; j < d.flags.size(); ++j) {
      if (j) o << ',';
      o << q(d.flags[j]);
    }
    o << "]}";
  }

  o << "],\"lines\":[";
  for (size_t i = 0; i < g_lines.size(); ++i) {
    const LineInfo& l = g_lines[i];
    if (i) o << ',';
    o << "{\"file\":" << q(l.file) << ",\"compiland\":" << q(l.compiland)
      << ",\"rva\":" << numu(l.rva) << ",\"len\":" << numu(l.len)
      << ",\"line\":" << numu(l.line) << ",\"lineEnd\":" << numu(l.lineEnd)
      << ",\"col\":" << numu(l.col) << ",\"colEnd\":" << numu(l.colEnd)
      << ",\"stmt\":" << (l.statement ? "true" : "false") << '}';
  }

  o << "]}";
  return o.str();
}

void reg(PDB::CallBackRegistry::CALLBACK_TYPE t, void* fn) {
  auto st = PDB::CbReg.SetCallback(t, fn);
  if (st != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
    std::wcerr << L"注册回调失败: " << static_cast<int>(t) << L"\n";
    std::exit(2);
  }
}

}  // namespace

int wmain(int argc, wchar_t** argv) {
  if (argc < 2) {
    std::wcerr << L"用法: PDBView.Export.exe <input.pdb|exe|dll> [output.json]\n";
    return 1;
  }
  std::wstring input = argv[1];
  std::wstring outPath = argc >= 3 ? argv[2] : L"";

  CoInitialize(nullptr);

  std::wstring err;
  IDiaDataSource* ds = makeDataSource(err);
  if (!ds) {
    std::wcerr << err << L"\n";
    return 3;
  }

  IDiaSession* session = nullptr;
  IDiaSymbol* global = nullptr;
  DWORD machine = 0;
  HRESULT hr = ds->loadDataFromPdb(input.c_str());
  if (FAILED(hr)) hr = ds->loadDataForExe(input.c_str(), nullptr, nullptr);
  if (SUCCEEDED(hr)) hr = ds->openSession(&session);
  if (SUCCEEDED(hr) && session) {
    session->put_loadAddress(0);
    hr = session->get_globalScope(&global);
  }
  if (SUCCEEDED(hr) && global) {
    global->get_machineType(&machine);
    // 纯 obj 的 PDB 里 DIA 常常不给 machineType，按导出器自身架构兜底
    if (machine == 0) machine = sizeof(void*) == 8 ? IMAGE_FILE_MACHINE_AMD64 : IMAGE_FILE_MACHINE_I386;
  }
  if (FAILED(hr) || !global) {
    std::wcerr << L"无法解析 PDB / exe，HRESULT=0x" << std::hex << static_cast<unsigned>(hr) << L"\n";
    if (session) session->Release();
    ds->Release();
    return 4;
  }
  g_dwMachineType = machine;

  reg(PDB::CallBackRegistry::CALLBACK_TYPE_COMPILAND, reinterpret_cast<void*>(&OnCompiland));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_PUBLIC_SYMBOL, reinterpret_cast<void*>(&OnPublic));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_UDT, reinterpret_cast<void*>(&OnUdt));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_ENUM, reinterpret_cast<void*>(&OnEnum));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_DATA, reinterpret_cast<void*>(&OnData));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_FUNCTION, reinterpret_cast<void*>(&OnFunc));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_SOURCE_FILE, reinterpret_cast<void*>(&OnSource));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_TYPEDEF, reinterpret_cast<void*>(&OnTypedef));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_FUNCDEBUG, reinterpret_cast<void*>(&OnFuncDebug));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_SEGMENT, reinterpret_cast<void*>(&OnSegment));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_SECTION_CONTRIB, reinterpret_cast<void*>(&OnSectionContrib));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_FRAME_DATA, reinterpret_cast<void*>(&OnFrameData));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_INJECTED_SOURCE, reinterpret_cast<void*>(&OnInjected));
  reg(PDB::CallBackRegistry::CALLBACK_TYPE_LINE_NUMBER, reinterpret_cast<void*>(&OnLine));

  PDB::CallBackRegistry::CALLBACK_STATUS cb = PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;
  PDB::PENUM_FUNC_STATUS_INFO st1 = nullptr, st2 = nullptr, st3 = nullptr;
  g_owner = Owner::None;   PDB::EnumCompilands(global, cb);
  g_owner = Owner::None;   PDB::EnumPublicSymbols(global, cb);
  g_owner = Owner::Udt;    PDB::EnumUserDefinedTypes(global, cb, &st1);
  g_owner = Owner::Enum;   PDB::EnumEnums(global, cb, &st2);
  g_owner = Owner::None;   PDB::EnumTypedefs(global, cb);
  // EnumFunctions 内部会逐函数调用 EnumDatas / EnumFuncDebugs，
  // 把 owner 切成 Func，局部变量和函数调试信息才不会被 OnData 丢掉
  g_owner = Owner::Func;   PDB::EnumFunctions(global, cb, &st3);
  // 最后一个函数的 locals 在循环里没有 OnFunc 再接手，这里补交
  if (!g_funcs.empty()) g_funcs.back().locals.swap(g_pendingLocals);
  g_pendingLocals.clear();
  g_owner = Owner::None;   PDB::EnumFuncDebugs(global, cb);
  g_pendingLocals.clear();
  PDB::FreeEnumFunctionStatus(st1);
  PDB::FreeEnumFunctionStatus(st2);
  PDB::FreeEnumFunctionStatus(st3);

  IDiaEnumSourceFiles* files = nullptr;
  if (PDB::GetEnumDiaTable(session, &files) == PDB::PDB_STATUS_SUCCESS && files) {
    PDB::EnumSourceFiles(files, cb);
    files->Release();
  }

  IDiaEnumSegments* segs = nullptr;
  if (PDB::GetEnumDiaTable(session, &segs) == PDB::PDB_STATUS_SUCCESS && segs) {
    PDB::EnumSegments(segs, cb);
    segs->Release();
  }

  IDiaEnumSectionContribs* contribs = nullptr;
  if (PDB::GetEnumDiaTable(session, &contribs) == PDB::PDB_STATUS_SUCCESS && contribs) {
    PDB::EnumSectionContribs(contribs, cb);
    contribs->Release();
  }

  IDiaEnumFrameData* frames = nullptr;
  if (PDB::GetEnumDiaTable(session, &frames) == PDB::PDB_STATUS_SUCCESS && frames) {
    PDB::EnumFrameDatas(frames, cb);
    frames->Release();
  }

  IDiaEnumInjectedSources* injected = nullptr;
  if (PDB::GetEnumDiaTable(session, &injected) == PDB::PDB_STATUS_SUCCESS && injected) {
    PDB::EnumInjectedSources(injected, cb);
    injected->Release();
  }

  // 行号表必须按函数逐个取：DIA 的 findLinesByRVA 第二参是"字节长度"，
  // 传 0xFFFFFFFF 会让它越界读整段映像并崩溃，这里按函数实际长度取。
  IDiaEnumSymbols* funcSymbols = nullptr;
  if (global->findChildren(SymTagFunction, nullptr, nsNone, &funcSymbols) == S_OK && funcSymbols) {
    IDiaSymbol* fn = nullptr;
    ULONG fetched = 0;
    const ULONG kMaxFuncs = 2000;
    ULONG seen = 0;
    while (seen++ < kMaxFuncs && funcSymbols->Next(1, &fn, &fetched) == S_OK && fetched == 1) {
      if (fn) {
        DWORD rva = 0;
        ULONGLONG len = 0;
        fn->get_length(&len);
        if (SUCCEEDED(fn->get_relativeVirtualAddress(&rva)) && rva && len) {
          // 长度钳到 64KB，个别 PDB 里函数长度会报成一个离谱的大数
          DWORD span = static_cast<DWORD>(len > 0x10000 ? 0x10000 : len);
          IDiaEnumLineNumbers* lines = nullptr;
          if (SUCCEEDED(session->findLinesByRVA(rva, span, &lines)) && lines) {
            PDB::EnumLineNumbers(lines, cb);
            lines->Release();
          }
        }
        fn->Release();
      }
    }
    funcSymbols->Release();
  }
  std::wcerr << L"解析完成: 类型 " << g_udts.size() << L", 枚举 " << g_enums.size()
             << L", 函数 " << g_funcs.size() << L", 公共符号 " << g_publics.size()
             << L", 编译单元 " << g_comps.size() << L", 源文件 " << g_sources.size()
             << L"\n"
             << L"          typedef " << g_typedefs.size() << L", 函数调试 " << g_funcdebugs.size()
             << L", 段 " << g_segments.size() << L", 节贡献 " << g_sections.size()
             << L", 帧数据 " << g_frames.size() << L", 注入源码 " << g_injected.size()
             << L", 行号 " << g_lines.size() << L"\n";
  {
    size_t withLocals = 0, totalLocals = 0;
    for (const auto& f : g_funcs) {
      if (!f.locals.empty()) ++withLocals;
      totalLocals += f.locals.size();
    }
    std::wcerr << L"         局部变量 " << totalLocals << L"（分布在 " << withLocals << L" 个函数）\n";
  }

  std::string j = json(input);
  if (!outPath.empty()) {
    std::wofstream f(outPath, std::ios::binary);
    f << j.c_str();
  } else {
    std::fwrite(j.data(), 1, j.size(), stdout);
  }

  global->Release();
  session->Release();
  ds->Release();
  if (g_dia) FreeLibrary(g_dia);
  CoUninitialize();
  return 0;
}
