#pragma once

#include <iostream>

#include "PEParser.h"
#include "PDBParser.h"

DWORD g_dwMachineType = 0;

int PE_demo();
int PDB_demo();

int PDB_Display_UDT();
int PDB_Display_SourceFile();
int PDB_Display_Tree();

void CompilandProc(ULONG index, BSTR pCompilandName, PDB::COMPILAND_DETAIL Detail);
void PublicSymbolProc(PDB::SYMBOL_ADDRESS SrcSymAddr, PDB::SYMBOL_ADDRESS tarSymAddr, BSTR FuncName, BSTR undFuncName);
void UDTProc(PDB::TYPEDEF udt);
void EnumProc(PDB::TYPEDEF Enum);
void TypedefProc(PDB::TYPEDEF Typedef);
void DataProc(PDB::MEMBER_MANAGER MemberManager);
void FunctionProc(PDB::FUNCTION Function);
void FuncDebugProc(PDB::FUNCDEBUG_MANAGER FuncDebugManager);
void NameSpaceProc(ULONG Index, BSTR NameSpace);
void ScopeNodeProc(ULONG Depth, DWORD SymTag, BSTR Name);
void SourceFileProc(PDB::SOURCEFILE_INFO SourceFile);
void LineNumberProc(PDB::LINENUMBER LineNumber);
void SectionContribProc(PDB::SECTION_CONTRIB SectionContrib);
void SegmentProc(PDB::SEGMENT Segment);
void FrameDataProc(PDB::FRAME_DATA FrameData);
void InjectedSourceProc(PDB::INJECTED_SOURCE InjectedSource);

// 安全打印 BSTR（可能为 NULL）
static inline const wchar_t* BstrOrEmpty(BSTR s) {
	return (s != NULL) ? static_cast<const wchar_t*>(s) : L"<null>";
}

// 打印标志位
static inline const wchar_t* Flag(BOOL b) {
	return b ? L"Yes" : L"No";
}

int main(){
	// PE_demo();
	// PDB_demo();
	PDB_Display_UDT();
	// PDB_Display_SourceFile();
	return 0;
}

int PDB_demo() {
	IDiaDataSource* pDataSource;
	IDiaSession* pSession;
	IDiaSymbol* pGlobal;
	CV_CPU_TYPE_e   Cpu_Arch = CV_CFL_UNKNOWN;
	PDB::PENUM_FUNC_STATUS_INFO edsi = nullptr;
	PDB::CallBackRegistry::CALLBACK_STATUS cbStatus =
		PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	// 宽字符输出（demo 用；生产建议 WriteConsoleW 或 UTF-8 转换）
	std::locale::global(std::locale(""));
	std::wcout.imbue(std::locale(""));

	// 校验回调注册器可用
	if (PDB::CbReg.IsValidateCallbackRegistry() !=
		PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"CallBackRegistry unavailable\n";
		return -1;
	}

	// 加载并校验 PDB
	PDB::STATUS st = PDB::IsValidateAndRead(
		L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\x64\\Debug\\ParserWindowsFormat.pdb" /* L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat.PDB"*/,
		0x140000000,
		&pDataSource,
		&pSession,
		&pGlobal,
		&Cpu_Arch
	);
	g_dwMachineType = Cpu_Arch;
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"IsValidateAndRead failed, status=" << st << L"\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	std::wcout << L"CPU Arch: " << Cpu_Arch << L"\n";

	// 注册回调（检查返回值）
	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_COMPILAND,
		reinterpret_cast<PVOID>(CompilandProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(COMPILAND) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_PUBLIC_SYMBOL,
		reinterpret_cast<PVOID>(PublicSymbolProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(PUBLIC_SYMBOL) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_UDT,
		reinterpret_cast<PVOID>(UDTProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(UDT) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_ENUM,
		reinterpret_cast<PVOID>(EnumProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(ENUM) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_TYPEDEF,
		reinterpret_cast<PVOID>(TypedefProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(ENUM) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	
	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_DATA,
		reinterpret_cast<PVOID>(DataProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(DATA) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	
	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_FUNCTION,
		reinterpret_cast<PVOID>(FunctionProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(FUNCTION) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	
	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_FUNCDEBUG,
		reinterpret_cast<PVOID>(FuncDebugProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(FUNCDEBUG) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	
	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_NAME_SPACE,
		reinterpret_cast<PVOID>(NameSpaceProc)
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(NAME_SPACE) failed\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	IDiaSymbol* pFunc = nullptr;
	PDB::SYMBOL_ADDRESS SymAddr = { 0 };
	//SymAddr.RVA = 135296;
	PDB::FindScopeByAddress(pSession, SymTagExe, PDB::ADDR_BY_RVA, SymAddr, &pFunc);

	PDB::EnumDatas(pFunc, cbStatus);

	system("pause");

	// 枚举 compiland（传 cbStatus）
	std::wcout << L"Index\tCompiland Name" << std::endl;
	st = PDB::EnumCompilands(pGlobal, cbStatus);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumCompilands failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	/*
	system("pause");
	IDiaSymbol* pFunctionSymbol = nullptr;
	PDB::FindScope(*pGlobal, SymTagFunction, (BSTR)L"std::_Delete_plain_internal<std::allocator<std::_Container_proxy> >", &pFunctionSymbol);
	st = PDB::EnumFuncDebugs(pFunctionSymbol, cbStatus);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumFunctionDebugs failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	*/
	system("pause");
	IDiaSymbol* pNameSpaceSymbol = nullptr;
	PDB::FindScope(pGlobal, SymTagCompiland, (BSTR)L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\ParserWi.8dc5aafd\\x64\\Debug\\PDBParser.obj", &pNameSpaceSymbol);
	st = PDB::EnumNameSpaces(pNameSpaceSymbol, cbStatus);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumNameSpaces failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	system("pause");


	edsi = nullptr;
	st = PDB::EnumUserDefinedTypes(pGlobal, cbStatus, &edsi);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumUserDefinedTypes failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	PDB::FreeEnumFunctionStatus(edsi);
	/*
	st = PDB::EnumEnums(pGlobal, cbStatus, &edsi);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumEnums failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}

	st = PDB::EnumTypedefs(pGlobal, cbStatus);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumTypedefs failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	*/
	IDiaSymbol* pUDTSymbol = nullptr;
	st = PDB::FindScope(pGlobal, SymTagUDT, (BSTR)L"PDB::_TYPEDEF::PROPERTY", &pUDTSymbol);
	if (st == PDB::PDB_STATUS_SUCCESS) {
		st = PDB::EnumDatas(pUDTSymbol, cbStatus);
		if (st != PDB::PDB_STATUS_SUCCESS) {
			std::wcerr << L"EnumEnums failed, pdb_status=" << st
				<< L", cb_status=" << cbStatus << L"\n";
		}
	}
	system("pause");
	edsi = nullptr;
	st = PDB::EnumFunctions(pGlobal, cbStatus, &edsi);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"EnumFunctions failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}
	for (size_t i = 0; i < edsi->Count; i++) {
		std::wcout << L"EnumDatas Status:" << PDB::UnpackHighStatus(edsi->status[i]) << L"\t EnumFuncDebugs Status:" << PDB::UnpackLowStatus(edsi->status[i]) << std::endl;
	}
	PDB::FreeEnumFunctionStatus(edsi);

	// 枚举 PublicSymbols
	// std::wcout << L"RVA\t\tSection\t\tSectionOffset\tLength\t\tOther" << std::endl;
	// st = PDB::EnumPublicSymbols(pDiaSymbol, cbStatus);
	// if (st != PDB::PDB_STATUS_SUCCESS) {
	// 	std::wcerr << L"EnumPublicSymbols failed, pdb_status=" << st
	// 		<< L", cb_status=" << cbStatus << L"\n";
	// }

	// 释放（对 nullptr 安全，失败路径也安全）
	PDB::Release(&pDataSource, &pSession, &pGlobal);
	return 0;
}

int PDB_Display_UDT(){
    IDiaDataSource* pDataSource = nullptr;
    IDiaSession* pSession = nullptr;
    IDiaSymbol* pGlobal = nullptr;
    CV_CPU_TYPE_e CPU_Arch = CV_CPU_TYPE_e::CV_CFL_UNKNOWN;
    PDB::PENUM_FUNC_STATUS_INFO edsi = nullptr;
    PDB::CallBackRegistry::CALLBACK_STATUS cbStatus = PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;

    // 宽字符输出（demo 用；生产建议 WriteConsoleW 或 UTF-8 转换）
    std::locale::global(std::locale(""));
    std::wcout.imbue(std::locale(""));

    // 校验回调注册器可用
    if (PDB::CbReg.IsValidateCallbackRegistry() !=
        PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
        std::wcerr << L"CallBackRegistry unavailable\n";
        return -1;
    }

    cbStatus = PDB::CbReg.SetCallback(
        PDB::CallBackRegistry::CALLBACK_TYPE_UDT, UDTProc
    );
    if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
        std::wcerr << L"SetCallback(UDT) failed\n";
        return -1;
    }

    cbStatus = PDB::CbReg.SetCallback(
        PDB::CallBackRegistry::CALLBACK_TYPE_DATA, DataProc
    );
    if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
        std::wcerr << L"SetCallback(DATA) failed\n";
        return -1;
    }

    // 加载并校验 PDB
    PDB::STATUS st = PDB::IsValidateAndRead(
		L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\x64\\Debug\\ParserWindowsFormat.pdb",
        0,
        &pDataSource,
        &pSession,
        &pGlobal,
        &CPU_Arch
    );
    if (st != PDB::PDB_STATUS_SUCCESS) {
        std::wcerr << L"IsValidateAndRead failed, status=" << st << L"\n";
        PDB::Release(&pDataSource, &pSession, &pGlobal);
        return -1;
    }
    g_dwMachineType = CPU_Arch;

    edsi = nullptr;
    st = PDB::EnumUserDefinedTypes(pGlobal, cbStatus, &edsi);
    if (st != PDB::PDB_STATUS_SUCCESS) {
        std::wcerr << L"EnumUserDefinedTypes failed, pdb_status=" << st
            << L", cb_status=" << cbStatus << L"\n";
    }
    if (edsi != nullptr) {
        for (size_t i = 0; i < edsi->Count; i++) {
            std::wcout << L"EnumDatas Status:" << edsi->status[i] << std::endl;
        }
    }

    IDiaSymbol* pDataSymbol = nullptr;
    st = PDB::FindScope(pGlobal, SymTagUDT, (BSTR)L"PDB::_TYPEDEF::PROPERTY", &pDataSymbol);
    if (st == PDB::PDB_STATUS_SUCCESS) {
        st = PDB::EnumDatas(pDataSymbol, cbStatus);
        if (st != PDB::PDB_STATUS_SUCCESS) {
            std::wcerr << L"EnumDatas failed, pdb_status=" << st
                << L", cb_status=" << cbStatus << L"\n";
        }
        pDataSymbol->Release();
    }
    PDB::FreeEnumFunctionStatus(edsi);
    PDB::Release(&pDataSource, &pSession, &pGlobal);
    return 0;
}

int PDB_Display_SourceFile(){
	IDiaDataSource* pDataSource;
	IDiaSession* pSession;
	IDiaSymbol* pGlobal;
	PDB::CallBackRegistry::CALLBACK_STATUS cbStatus = PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;



	// 宽字符输出（demo 用；生产建议 WriteConsoleW 或 UTF-8 转换）
	std::locale::global(std::locale(""));
	std::wcout.imbue(std::locale(""));

	// 校验回调注册器可用
	if (PDB::CbReg.IsValidateCallbackRegistry() !=
		PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"CallBackRegistry unavailable\n";
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_SECTION_CONTRIB, SectionContribProc
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(Compiland) failed\n";
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_LINE_NUMBER, LineNumberProc
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(Compiland) failed\n";
		return -1;
	}

	// 加载并校验 PDB
	PDB::STATUS st = PDB::IsValidateAndRead(
		L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\x64\\Debug\\ParserWindowsFormat.pdb",
		0,
		&pDataSource,
		&pSession,
		&pGlobal,
		nullptr
	);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"IsValidateAndRead failed, status=" << st << L"\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}
	IDiaEnumSourceFiles* files = nullptr;
	IDiaEnumLineNumbers* lineNumbers = nullptr;
	IDiaEnumSectionContribs* sectionContribs = nullptr;
	IDiaEnumSegments* segments = nullptr;
	IDiaEnumFrameData* frameDatas = nullptr;
	IDiaEnumInjectedSources* injectedSources = nullptr;

	
	PDB::SYMBOL_ADDRESS SymAddr = { 0 };
	SymAddr.RVA = 0x24A60;
	SymAddr.Length = 0x500;
	PDB::FindLineByAddress(pSession, PDB::ADDR_BY_RVA, SymAddr, &lineNumbers);
	PDB::EnumLineNumbers(lineNumbers, cbStatus);

	PDB::Release(&pDataSource, &pSession, &pGlobal);
	return 0;
}

int PDB_Display_Tree() {
	IDiaDataSource* pDataSource;
	IDiaSession* pSession;
	IDiaSymbol* pGlobal;
	PDB::CallBackRegistry::CALLBACK_STATUS cbStatus = PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS;



	// 宽字符输出（demo 用；生产建议 WriteConsoleW 或 UTF-8 转换）
	std::locale::global(std::locale(""));
	std::wcout.imbue(std::locale(""));

	// 校验回调注册器可用
	if (PDB::CbReg.IsValidateCallbackRegistry() !=
		PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"CallBackRegistry unavailable\n";
		return -1;
	}

	cbStatus = PDB::CbReg.SetCallback(
		PDB::CallBackRegistry::CALLBACK_TYPE_SCOPE_NODE, ScopeNodeProc
	);
	if (cbStatus != PDB::CallBackRegistry::CALLBACK_STATUS_SUCCESS) {
		std::wcerr << L"SetCallback(Compiland) failed\n";
		return -1;
	}

	// 加载并校验 PDB
	PDB::STATUS st = PDB::IsValidateAndRead(
		L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\x64\\Debug\\ParserWindowsFormat.pdb",
		0,
		&pDataSource,
		&pSession,
		&pGlobal,
		nullptr
	);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"IsValidateAndRead failed, status=" << st << L"\n";
		PDB::Release(&pDataSource, &pSession, &pGlobal);
		return -1;
	}

	IDiaSymbol* pCompiland = nullptr;
	PDB::FindScope(pGlobal, SymTagCompiland, (BSTR)L"D:\\Program\\工程\\C++\\R3 Debug Project\\ParserWindowsFormat Project\\ParserWi.8dc5aafd\\x64\\Debug\\PDBParser.obj", &pCompiland);
	st = PDB::WalkScopes(pCompiland, cbStatus);
	if (st != PDB::PDB_STATUS_SUCCESS) {
		std::wcerr << L"WalkScope failed, pdb_status=" << st
			<< L", cb_status=" << cbStatus << L"\n";
	}

	PDB::Release(&pDataSource, &pSession, &pGlobal);
	return 0;
}

void CompilandProc(ULONG index, BSTR pCompilandName, PDB::COMPILAND_DETAIL Detail) {
	wprintf(L"%d\t%s\n", index, pCompilandName);
	wprintf(L"\tLanguage: %s\n", SAFE_READARRAY(rgLanguage, Detail.Language));
	wprintf(L"\tTarget processor: %s\n", SAFE_READARRAY(rgProcessorStrings, Detail.Platform));
	wprintf(L"\tCompiled for edit and continue: %ws\n", (Detail.Property.editAndContinueEnabled) ? L"Yse" : L"No");
	wprintf(L"\tCompiled without debugging info: %ws\n", (Detail.Property.hasDebugInfo) ? L"Yse" : L"No");
	wprintf(L"\tCompiled with LTCG: %ws\n", (Detail.Property.isLTCG) ? L"Yse" : L"No");
	wprintf(L"\tCompiled with /bzalign: %ws\n", (Detail.Property.isDataAligned) ? L"Yse" : L"No");
	wprintf(L"\tManaged code present: %ws\n", (Detail.Property.hasManagedCode) ? L"Yse" : L"No");
	wprintf(L"\tCompiled with /GS (SecurityChecks): %ws\n", (Detail.Property.hasSecurityChecks) ? L"Yse" : L"No");
	wprintf(L"\tCompiled with /sdl: %ws\n", (Detail.Property.isSdl) ? L"Yse" : L"No");
	wprintf(L"\tCompiled with /hotpatch: %ws\n", (Detail.Property.isHotpatchable) ? L"Yse" : L"No");
	wprintf(L"\tConverted by CVTCIL: %ws\n", (Detail.Property.isCVTCIL) ? L"Yse" : L"No");
	wprintf(L"\tMSIL module: %ws\n", (Detail.Property.isMSILNetmodule) ? L"Yse" : L"No");
	wprintf(L"\tFrontend Version : %u.%u.%u QFE = %u\n", Detail.frontEndMajor,	Detail.frontEndMinor, Detail.frontEndBuild, Detail.frontEndQFE);
	wprintf(L"\tBackend Version : %u.%u.%u QFE = %u\n", Detail.backEndMajor, Detail.backEndMinor, Detail.backEndBuild, Detail.backEndQFE);
	wprintf(L"\tVersion string: %ws\n", Detail.CompilerName);
	std::wcout <<std::endl;
}

void PublicSymbolProc(PDB::SYMBOL_ADDRESS SrcSymAddr, PDB::SYMBOL_ADDRESS tarSymAddr, BSTR FuncName, BSTR undFuncName){
	std::wcout << SrcSymAddr.RVA << L"\t\t" << SrcSymAddr.Section << L"\t\t" << SrcSymAddr.SectionOffset << L"\t\t" << SrcSymAddr.Length << L"\t\t";
	if (tarSymAddr.RVA) {
		std::wcout << tarSymAddr.RVA << L"\t\t" << tarSymAddr.Section << L"\t\t" << tarSymAddr.SectionOffset << L"\t\t" << tarSymAddr.Length << L"\t\t";
	}
	if (FuncName) {
		std::wcout << FuncName;
		if (undFuncName) {
			std::wcout << L"\t\t" << undFuncName;
		}
		std::wcout << std::endl;
	}
}

void UDTProc(PDB::TYPEDEF udt){
	wprintf(L"%ws %ws{	// Size:%u\n", SAFE_READARRAY(rgUdtKind, udt.Kind), udt.Name, udt.Length);
}

void EnumProc(PDB::TYPEDEF Enum) {
	wprintf(L"%ws %ws{	// Size:%u\n", SAFE_READARRAY(rgUdtKind, Enum.Kind), Enum.Name, Enum.Length);
}

void TypedefProc(PDB::TYPEDEF Typedef){
	wprintf(L"typedef %ws %ws; %u\n", Typedef.Type, Typedef.Name, Typedef.SymTag);
}

void DataProc(PDB::MEMBER_MANAGER MemberManager) {
	PDB::PMEMBER_ITEM pMemberItem = MemberManager.Item;
	for (size_t i = 0; i < MemberManager.Count; i++) {
		std::wcout << L"\t" << FormatMemberItem(pMemberItem[i], g_dwMachineType) << std::endl;
	}
	std::wcout << L"};" << std::endl;
}

void FunctionProc(PDB::FUNCTION Function) {
	std::wcout << L"RVA : " << Function.SymAddr.RVA << L"\nSection : " << Function.SymAddr.Section << L"\nSectionOffset : " << Function.SymAddr.SectionOffset << L"\nLength:" << Function.SymAddr.Length << L"\n";
	std::wcout << L"Function Property\nAccess : " << SAFE_READARRAY(rgAccess, Function.Access) << L"\nIsConst : " << Function.Property.IsConst << L"\nIsVirtual : " << Function.Property.IsVirtual;
	std::wcout << std::endl;
	if (Function.Name) {
		std::wcout << Function.Name;
		if (Function.undName) {
			std::wcout << L"\t\t" << Function.undName;
		}
		std::wcout << std::endl;
	}
	std::wcout << std::endl;
}

void FuncDebugProc(PDB::FUNCDEBUG_MANAGER FuncDebugManager){
	wprintf(L"%d\t%d\n", FuncDebugManager.Start, FuncDebugManager.End);
}

void NameSpaceProc(ULONG Index, BSTR NameSpace){
	wprintf(L"%d\t%s\n", Index, NameSpace);
}

void ScopeNodeProc(ULONG Depth, DWORD SymTag, BSTR Name) {
	for (ULONG i = 0; i < Depth; ++i) wprintf(L"\t");
	if (Name) wprintf(L"%s %s\n", SAFE_READARRAY(rgTags, SymTag), Name);
	else      wprintf(L"%s <anonymous @ symtag %u>\n", SAFE_READARRAY(rgTags, SymTag), SymTag);
}

void SourceFileProc(PDB::SOURCEFILE_INFO SourceFile){
	for (size_t i = 0; i < SourceFile.CheckSum.Size; i++) {
		wprintf(L"%02x", SourceFile.CheckSum.Value[i]);
	}
	wprintf(L" %s %s\n", SAFE_READARRAY(rgCheckSum, SourceFile.CheckSumType), SourceFile.FileName);
}

void LineNumberProc(PDB::LINENUMBER LineNumber){
	wprintf(L"[LineNumber]\n");
	wprintf(L"  Compiland   : %s\n", BstrOrEmpty(LineNumber.CompilandName));
	SourceFileProc(LineNumber.SourceFile);
	wprintf(L"  Address     : section=%u, offset=0x%08X, rva=0x%08X, va=0x%016llX\n",
		LineNumber.SymAddr.Section,
		LineNumber.SymAddr.Offset,
		LineNumber.SymAddr.RVA,
		LineNumber.SymAddr.VA);
	wprintf(L"  Line        : %u - %u\n", LineNumber.LineStart, LineNumber.LineEnd);
	wprintf(L"  Column      : %u - %u\n", LineNumber.ColStart, LineNumber.ColEnd);
	wprintf(L"  Length      : %d\n", LineNumber.SymAddr.Length);
	wprintf(L"  Statement   : %s\n", Flag(LineNumber.Property.Statement));
	wprintf(L"\n");
}

void SectionContribProc(PDB::SECTION_CONTRIB SectionContrib){
	wprintf(L"[SectionContrib]\n");
	wprintf(L"  Compiland   : %s\n", BstrOrEmpty(SectionContrib.CompilandName));
	wprintf(L"  Address     : section=%u, offset=0x%08X, rva=0x%08X, va=0x%016llX\n",
		SectionContrib.SymAddr.Section,
		SectionContrib.SymAddr.Offset,
		SectionContrib.SymAddr.RVA,
		SectionContrib.SymAddr.VA);
	wprintf(L"  DataCrc     : 0x%08X\n", SectionContrib.DataCrc);
	wprintf(L"  RelocCrc    : 0x%08X\n", SectionContrib.RelocCrc);
	wprintf(L"  Properties  :\n");
	wprintf(L"    notPaged          : %s\n", Flag(SectionContrib.Property.notPaged));
	wprintf(L"    Nopad             : %s\n", Flag(SectionContrib.Property.Nopad));
	wprintf(L"    Code16Bit         : %s\n", Flag(SectionContrib.Property.Code16Bit));
	wprintf(L"    Code              : %s\n", Flag(SectionContrib.Property.Code));
	wprintf(L"    InitializedData   : %s\n", Flag(SectionContrib.Property.InitializedData));
	wprintf(L"    unInitializedData : %s\n", Flag(SectionContrib.Property.unInitializedData));
	wprintf(L"    Information       : %s\n", Flag(SectionContrib.Property.Information));
	wprintf(L"    Remove            : %s\n", Flag(SectionContrib.Property.Remove));
	wprintf(L"    Comdat            : %s\n", Flag(SectionContrib.Property.Comdat));
	wprintf(L"    notCached         : %s\n", Flag(SectionContrib.Property.notCached));
	wprintf(L"    Share             : %s\n", Flag(SectionContrib.Property.Share));
	wprintf(L"    Execute           : %s\n", Flag(SectionContrib.Property.Execute));
	wprintf(L"    Read              : %s\n", Flag(SectionContrib.Property.Read));
	wprintf(L"    Write             : %s\n", Flag(SectionContrib.Property.Write));
	wprintf(L"\n");
}

void SegmentProc(PDB::SEGMENT Segment){
	wprintf(L"[Segment]\n");
	wprintf(L"  Address     : section=%u, offset=0x%08X, rva=0x%08X, va=0x%016llX\n",
		Segment.SymAddr.Section,
		Segment.SymAddr.Offset,
		Segment.SymAddr.RVA,
		Segment.SymAddr.VA);
	wprintf(L"  Frame       : %u\n", Segment.Frame);
	wprintf(L"  Properties  :\n");
	wprintf(L"    Read    : %s\n", Flag(Segment.Property.Read));
	wprintf(L"    Write   : %s\n", Flag(Segment.Property.Write));
	wprintf(L"    Execute : %s\n", Flag(Segment.Property.Execute));
	wprintf(L"\n");
}

void FrameDataProc(PDB::FRAME_DATA FrameData){
	wprintf(L"[FrameData]\n");
	wprintf(L"  Address     : section=%u, offset=0x%08X, rva=0x%08X, va=0x%016llX\n",
		FrameData.SymAddr.Section,
		FrameData.SymAddr.Offset,
		FrameData.SymAddr.RVA,
		FrameData.SymAddr.VA);
	wprintf(L"  Program     : %s\n", BstrOrEmpty(FrameData.Program));
	wprintf(L"  Type        : %s\n", SAFE_READARRAY(rgFrameTypes, FrameData.Type));
	wprintf(L"  Lengths     : params=%u, prolog=%u, locals=%u, block=%u, savedRegs=%u\n",
		FrameData.LengthParams,
		FrameData.LengthProlog,
		FrameData.LengthLocals,
		FrameData.LengthBlock,
		FrameData.LengthSavedRegisters);
	wprintf(L"  MaxStack    : %u\n", FrameData.MaxStack);
	wprintf(L"  Properties  :\n");
	wprintf(L"    SystemExceptionHanding   : %s\n", Flag(FrameData.Property.SystemExceptionHanding));
	wprintf(L"    CplusplusExceptionHanding: %s\n", Flag(FrameData.Property.CplusplusExceptionHanding));
	wprintf(L"    FunctionStart            : %s\n", Flag(FrameData.Property.FunctionStart));
	wprintf(L"    AllocateBasePointer      : %s\n", Flag(FrameData.Property.AllocateBasePointer));
	wprintf(L"\n");
}

void InjectedSourceProc(PDB::INJECTED_SOURCE InjectedSource){
	wprintf(L"[InjectedSource]\n");
	wprintf(L"  Length              : %llu bytes\n", InjectedSource.Length);
	wprintf(L"  FileName            : %s\n", BstrOrEmpty(InjectedSource.FileName));
	wprintf(L"  ObjFileName         : %s\n", BstrOrEmpty(InjectedSource.ObjFileName));
	wprintf(L"  VirtualFileName     : %s\n", BstrOrEmpty(InjectedSource.VirtualFileName));
	wprintf(L"  Crc                 : 0x%08X\n", InjectedSource.Crc);
	wprintf(L"  SourceCompression   : %u\n", InjectedSource.SourceCompression);
	wprintf(L"\n");
}

struct DllMainParam {
	HMODULE hModule;
	DWORD  dwReason;
	LPVOID lpReserved;
};

int PE_demo() {
	
	PE::STATUS status = PE::PE_STATUS_SUCCESS;
	DllMainParam dmp = { 0 };
	DWORD pid = 3492;
	HANDLE hProcess = NULL;
	HANDLE hThread = NULL;
	void* pFile = nullptr;
	DWORD FileSize = 0;
	DWORD ImageSize = 0;
	DWORD OEP_Entry = 0;
	HMODULE hLocalMod = nullptr;
	HMODULE hRemoteMod = nullptr;
	PE::Read(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64.dll", pFile, FileSize);
	hProcess = OpenProcess(PROCESS_ALL_ACCESS, FALSE, pid);
	if(hProcess == NULL || hProcess == INVALID_HANDLE_VALUE) {
		std::cerr << "Failed to open process." << std::endl;
		return -1;
	}
	PE::GetSizeOfImage(pFile, ImageSize);
	hRemoteMod = (HMODULE)VirtualAllocEx(hProcess, NULL, ImageSize, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
	if (hRemoteMod == nullptr) {
		std::cerr << "Failed to allocate memory in remote process." << std::endl;
		return -1;
	}

	PE::BuildMemoryImage(pFile, hLocalMod);
	if (hLocalMod == nullptr) {
		std::cerr << "Failed ";
		return -1;
	}

	status = PE::FixImportTable(pid, hLocalMod);
	status = PE::Relocation(hLocalMod, hRemoteMod);
	WriteProcessMemory(hProcess, hRemoteMod, hLocalMod, ImageSize, NULL);
	status = PE::SetSectionProperty(hProcess, pFile, hRemoteMod);

	PE::GetEntryPoint(pFile, OEP_Entry);

	void* a = (void*)((char*)hRemoteMod + OEP_Entry);

	dmp.hModule = hRemoteMod;
	dmp.dwReason = DLL_PROCESS_ATTACH;
	dmp.lpReserved = NULL;
	hThread = CreateRemoteThread(hProcess, NULL, NULL, (LPTHREAD_START_ROUTINE)a, &dmp, 0, NULL);
	if (hThread == nullptr) {
		std::cerr << "Failed to Create Remote Thread" << std::endl;
		return -1;
	}
	//WaitForSingleObject(hThread, INFINITE);
	//VirtualFreeEx(hProcess, hRemoteMod, 0, MEM_RELEASE);
	//VirtualFree(hLocalMod, 0, MEM_RELEASE);
	//CloseHandle(hThread);
	//CloseHandle(hProcess);
	

	/*	// 抹除导入表的函数名称
	void* pFile = nullptr;
	DWORD FileSize = 0;
	PE::Read(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64.dll", pFile, FileSize);
	PE::ClearImportFunctionName(pFile);
	PE::FileDump(pFile, FileSize, L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64_import.dll");
	HMODULE hModule = LoadLibraryW(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64_import.dll");
	hModule = 0;
	*/

	/*	// 获取 PDB文件信息
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\KernelBase.dll", pFile, FileSize);
	PE::DebugInfo dbg = { 0 };
	PE::GetDebugTable(pFile, dbg);
	std::cout << std::hex;
	for (DWORD i = 0; i < dbg.Count; i++) {
		std::cout << dbg.Items[i].DebugData.RVA << "\t" << dbg.Items[i].DebugData.FOA << "\t" << dbg.Items[i].Size << '\t' << dbg.Items[i].Type << '\n';
	}
	std::cout << std::dec;
	void* cv = nullptr;
	char* pdbFile = nullptr;
	PE::GetDebugPDB(pFile, dbg, cv, pdbFile);
	system("chcp 65001");
	std::cout << pdbFile << std::endl;
	std::string pdbOrder;
	PE::GetSysPDB_URL(cv, pdbOrder);
	std::cout << pdbOrder;
	free(dbg.Items);
	*/

	/*	// 获取 TLS
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64.dll", pFile, FileSize);
	PE::TLS_Info tls = { 0 };
	PE::GetTlsTable(pFile, tls);
	ULONGLONG Data = *(ULONGLONG*)((char*)pFile + tls.Data.FOA);
	DWORD Index = *(DWORD*)((char*)pFile + tls.Index.FOA);
	std::cout << std::hex;
	std::cout << "TLS Name\tTLS RVA\t\tTLS FOA\t\tTLS Value" << '\n';
	std::cout << "Data\t\t" << tls.Data.RVA << "\t\t" << tls.Data.FOA << "\t\t" << Data << "\t\t" << tls.DataSize << "\n";
	std::cout << "Index\t\t" << tls.Index.RVA << "\t\t" << tls.Index.FOA << "\t\t" << Index << "\n";
	std::cout << "Callback\t" << tls.Callback.RVA << "\t\t" << tls.Callback.FOA << "\t\t" << tls.CallbackCount << std::endl;
	std::cout << std::dec;
	*/

	/*	// 添加节区
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64.dll", pFile, FileSize);
	IMAGE_NT_HEADERS* pNtHeader = nullptr;
	PE::SectionDataInfo NewSection = { 0 };
	NewSection.Characteristics = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_READ;
	strcpy_s(NewSection.SectionName, 8, ".newsec");
	NewSection.DataSize = 0x843;
	NewSection.pSectionData = calloc(1, NewSection.DataSize);
	if (NewSection.pSectionData != nullptr) {
		memset(NewSection.pSectionData, 0x4141, NewSection.DataSize);
		PE::AddSection(pFile, NewSection, FileSize);
		PE::IsValid(pFile, pNtHeader);

		FILE* fp = nullptr;
		fopen_s(&fp, "C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64_new.dll", "wb");
		if (fp == nullptr) {
			std::cerr << "Failed to create file." << std::endl;
			return -1;
		}
		size_t p = fwrite(pFile, 1, FileSize, fp);
		fclose(fp);
	}
	*/

	/*	// 计算熵值
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\test_des.exe", pFile, FileSize);
	double entropy = 0.0;
	a = PE::CalculateEntropy(pFile, FileSize, entropy);
	std::cout << "Entropy: " << entropy << std::endl;
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/

	/*	// 获取资源表
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\test_src.exe", pFile, FileSize);
	PE::ResourceInfo ResInfo = { 0 };
	a = GetResourceTable(pFile, ResInfo, PE::Icon);
	for(int i = 0; i < ResInfo.Count; i++) {
		std::wcout << L"Type: " << ResInfo.Items[i].TypeName << L"\tName: " << ResInfo.Items[i].Name << L"\tLanguage: " << ResInfo.Items[i].Language << L"\tData RVA: " << std::hex << ResInfo.Items[i].Data.RVA << L"\tData FOA: " << std::hex << ResInfo.Items[i].Data.FOA << L"\tSize: " << ResInfo.Items[i].Size << std::endl;
	}
	a = PE::PE_STATUS_SUCCESS;
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/


	/*	// 获取导出表
	DWORD FileSize = 0; WORD Bit = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::PE_STATUS_SUCCESS; 
	a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\KernelBase.dll", pFile, FileSize);
	PE::ExportInfo pExp = { 0 };
	a = PE::GetExportTable(pFile, pExp);
	a = PE::PE_STATUS_SUCCESS;
	for (int i = 0; i < pExp.ExportFuncSize / sizeof(PE::FuncInfo); i++) {
		PE::FuncInfo* pCurrent = (PE::FuncInfo*)((char*)pExp.Fn + sizeof(PE::FuncInfo) * i);
		std::cout  << pCurrent->Ordinal << "\t\t" <<  pCurrent->Address.RVA << "\t\t" << pCurrent->Address.FOA << "\t\t" <<  pCurrent->Name << "\r\n";
	}
	free(pExp.Fn);
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/

	/*	// PE 文件结构  内存、文件转化
	PE::STATUS a = PE::PE_STATUS_SUCCESS;
	a = PE::MemoryDump(L"C:\\Users\\OMEN\\Desktop\\test_src.exe", L"C:\\Users\\OMEN\\Desktop\\test_src_Mem.txt");
	std::cout << a << std::endl;
	void* pFile = nullptr;
	DWORD FileSize = 0;
	a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\test_src_Mem.txt", pFile, FileSize);
	std::cout << a << std::endl;
	a = PE::MemoryToFileDump((HMODULE)pFile, L"C:\\Users\\OMEN\\Desktop\\test_src_file.exe");
	std::cout << a << std::endl;
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/

	/*	// 计算校验和
	DWORD FileSum = 0, CheckSum = 0;
	//MapFileAndCheckSumW(L"C:\\Users\\OMEN\\Desktop\\test_src.exe", &FileSum, &CheckSum);
	DWORD FileSize = 0; bool RTN = false;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\test_src.exe", pFile, FileSize);
	PE::GetPEChecksum(pFile, FileSize, FileSum, CheckSum, RTN);
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/

	/*	// Dump各个节区数据
	DWORD FileSize = 0;
	void* pFile = nullptr;
	PE::STATUS a = PE::Read(L"C:\\Users\\OMEN\\Desktop\\MFCLibpvzCheat64.dll", pFile, FileSize);
	void* pSectionName = nullptr;
	size_t SectionNameSize = 0;
	PE::FileSectionDump(pFile, PE::DOS, nullptr, L"D:\\MFCLibpvzCheat64-DOS.txt");
	PE::FileSectionDump(pFile, PE::DOS_stub, nullptr, L"D:\\MFCLibpvzCheat64-DOS_stub.txt");
	PE::FileSectionDump(pFile, PE::NT, nullptr, L"D:\\MFCLibpvzCheat64-NT.txt");
	PE::FileSectionDump(pFile, PE::SectionTable, nullptr, L"D:\\MFCLibpvzCheat64-SectionTable.txt");
	if (PE::GetSectionName(pFile, pSectionName, SectionNameSize) == PE::PE_STATUS_SUCCESS) {
		for (int Index = 0; Index < SectionNameSize / sizeof(char[8]); Index++) {
			std::cout << (char*)pSectionName + Index * sizeof(char[8]) << "\n";
			std::wstring out_File = L"D:\\MFCLibpvzCheat64-Section";
			out_File.append(1, 49 + Index);
			out_File.append(L".bin");
			PE::FileSectionDump(pFile, PE::SectionInfo, (char*)pSectionName + Index * sizeof(char[8]), out_File.c_str());
		}
	}
	free(pSectionName);
	VirtualFree(pFile, 0, MEM_RELEASE);
	*/
	return 0;
}
