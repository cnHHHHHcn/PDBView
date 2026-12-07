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

struct Member { std::string n, t, a; unsigned long long o = 0, s = 0; };
struct Udt {
  std::string name, kind;
  unsigned long long size = 0;
  std::vector<Member> members;
};
struct EnumItem { std::string n; long long v = 0; };
struct EnumDef { std::string name, base; std::vector<EnumItem> values; };
struct Func {
  std::string name, und, type;
  unsigned long long rva = 0, len = 0;
  std::vector<std::string> flags;
};
struct Public { std::string name, und; unsigned long long rva = 0; };
struct Compiland { std::string name, compiler, lang; };
struct Source { std::string file, chk; };

std::vector<Udt> g_udts;
std::vector<EnumDef> g_enums;
std::vector<Func> g_funcs;
std::vector<Public> g_publics;
std::vector<Compiland> g_comps;
std::vector<Source> g_sources;

enum class Owner { None, Udt, Enum } g_owner /* = Owner::None */;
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
      x.s = m.TypeLength ? m.TypeLength : m.SymAddr.Length;
      // DIA 把 double 也报成 btFloat，长度 8 时才是 double
      if (x.t == "float" && x.s == 8) x.t = "double";
      auto& members = g_udts[g_cur].members;
      bool dup = false;
      for (const auto& old : members) {
        if (old.n == x.n && old.o == x.o && old.t == x.t) { dup = true; break; }
      }
      if (!dup) members.push_back(std::move(x));
    } else if (g_owner == Owner::Enum && g_cur < g_enums.size()) {
      std::string vn = utf8(m.Name);
      auto& values = g_enums[g_cur].values;
      bool dup = false;
      for (const auto& old : values) if (old.n == vn) { dup = true; break; }
      if (!dup) values.push_back({vn, variantInt(m.Value)});
    }
  }
}

void addFlag(std::vector<std::string>& f, bool on, const char* name) {
  if (on) f.push_back(name);
}

void OnFunc(PDB::FUNCTION f) {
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
        << ",\"a\":" << q(m.a) << '}';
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

  PDB::CallBackRegistry::CALLBACK_STATUS cb = PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;
  PDB::PENUM_FUNC_STATUS_INFO st1 = nullptr, st2 = nullptr, st3 = nullptr;
  PDB::EnumCompilands(global, cb);
  PDB::EnumPublicSymbols(global, cb);
  PDB::EnumUserDefinedTypes(global, cb, &st1);
  PDB::EnumEnums(global, cb, &st2);
  PDB::EnumFunctions(global, cb, &st3);
  PDB::FreeEnumFunctionStatus(st1);
  PDB::FreeEnumFunctionStatus(st2);
  PDB::FreeEnumFunctionStatus(st3);

  IDiaEnumSourceFiles* files = nullptr;
  if (PDB::GetEnumDiaTable(session, &files) == PDB::PDB_STATUS_SUCCESS && files) {
    PDB::EnumSourceFiles(files, cb);
    files->Release();
  }

  std::wcerr << L"解析完成: 类型 " << g_udts.size() << L", 枚举 " << g_enums.size()
             << L", 函数 " << g_funcs.size() << L", 公共符号 " << g_publics.size()
             << L", 编译单元 " << g_comps.size() << L", 源文件 " << g_sources.size() << L"\n";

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
