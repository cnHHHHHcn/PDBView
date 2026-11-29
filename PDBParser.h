#pragma once
#include "DIA SDK/include/dia2.h"
#include <string>
#include <sstream>
#include <iomanip>
#include <comdef.h>
#include <DbgHelp.h>

#pragma comment(lib, "Dbghelp.lib")

extern const wchar_t* const rgLanguage[23];
extern const wchar_t* const rgProcessorStrings[257];
extern const wchar_t* const rgUdtKind[5];
extern const wchar_t* const rgAccess[4];
extern const wchar_t* const rgBaseType[35];
extern const wchar_t* const rgTags[44];
extern const wchar_t* const rgCallingConvention[26];

extern const wchar_t* const rgRegX86[145];
extern const wchar_t* const rgRegAMD64[368];
extern const wchar_t* const rgRegMips[93];
extern const wchar_t* const rgReg68k[80];
extern const wchar_t* const rgRegAlpha[78];
extern const wchar_t* const rgRegPpc[76];
extern const wchar_t* const rgRegSh[71];
extern const wchar_t* const rgRegArm[416];

typedef struct MapIa64Reg {
	CV_HREG_e  iCvReg;
	const wchar_t* wszRegName;
}MapIa64Reg;
extern const MapIa64Reg mpIa64regSz[];

extern DWORD g_dwMachineType;

inline int Stop(int) {
	DebugBreak();
	return 0;
}

#define MAXELEMS(x)     (sizeof(x)/sizeof(x[0]))
#define SAFE_READARRAY(Array, Index)  ((Index < MAXELEMS(Array)) ? Array[Index] : Array[Stop(Index)])
#define GET_OTHER_SIZE(Count, UnitSize) (((Count <= 1) ? 0 : Count - 1) * UnitSize)

namespace PDB {
	enum STATUS {
		PDB_STATUS_SUCCESS,
		PDB_STATUS_DIA_UNKNOWN_ERROR,
		PDB_STATUS_INVALID_PARAMETER,
		PDB_STATUS_INVALID_KIND,
		PDB_STATUS_INVALID_FORMAT,
		PDB_STATUS_INVALID_FILE_EXTENSION,
		PDB_STATUS_INVALID_SYMBOL_TAG,
		PDB_STATUS_SYMBOL_NOT_FOUND,
		PDB_STATUS_MEMORY_ALLOCATE_FAILED,
		PDB_STATUS_CALLBACK_REGISTER_FAILED,

		PDB_STATUS_COM_INIT_FAILED,
		PDB_STATUS_DIA_CREATE_FAILED,
		PDB_STATUS_DIA_LOAD_DATA_FAILED,
		PDB_STATUS_DIA_PROPERTY_NOT_AVAILABLE_FOR_SYMBOL,
		PDB_STATUS_DIA_NOT_FOUND_FILE,
		PDB_STATUS_DIA_INVALID_SIGNATURE,
		PDB_STATUS_DIA_INVALID_AGE,
		PDB_STATUS_DIA_UNEXPECTED_HRESULT,
		PDB_STATUS_DIA_OUT_OF_MEMORY,
		PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED,
		PDB_STATUS_MAX,
	};

	enum ADDRESS_KIND {
		ADDR_BY_VA,
		ADDR_BY_RVA,
		ADDR_BY_SECTION,
		ADDR_MAX,
	};

	typedef struct _COMPILAND_DETAIL {
		BSTR CompilerName;
		DWORD Language;
		DWORD Platform;
		struct PROPERTY{
			DWORD editAndContinueEnabled : 1;
			DWORD hasDebugInfo : 1;
			DWORD isLTCG : 1;
			DWORD isDataAligned : 1;
			DWORD hasManagedCode : 1;
			DWORD hasSecurityChecks : 1;
			DWORD isSdl : 1;
			DWORD isHotpatchable : 1;
			DWORD isCVTCIL : 1;
			DWORD isMSILNetmodule : 1;
			DWORD Reserved : 22;
		}Property;
		DWORD frontEndMajor;
		DWORD frontEndMinor;
		DWORD frontEndBuild;
		DWORD frontEndQFE;
		DWORD backEndMajor;
		DWORD backEndMinor;
		DWORD backEndBuild;
		DWORD backEndQFE;
	}COMPILAND_DETAIL, *PCOMPILAND_DETAIL;

	typedef struct _SYMBOL_ADDRESS {
		ULONGLONG VA;
		ULONGLONG Length;
		LONG Offset;
		DWORD RVA;
		DWORD Section;
		DWORD SectionOffset;
	} SYMBOL_ADDRESS, * PSYMBOL_ADDRESS;

	typedef struct _MEMBER_ITEM {
		BSTR Name;
		BSTR Type;
		enum SymTagEnum SymTag;
		LocationType LocType;
		CV_access_e Access;
		DataKind Kind;
		DWORD OffsetInUDT;
		DWORD RegisterId;
		DWORD BitPosition;
		DWORD token;
		DWORD Slot;
		struct PROPERTY {
			DWORD CompilerGenerated : 1;
			DWORD IsConst : 1;
			DWORD IsAggregated : 1;
			DWORD IsSplitted : 1;
			DWORD IsUnalign : 1;
			DWORD IsVolatile : 1;
			DWORD Reserved : 26;
		}Property;
		VARIANT Value;
		SYMBOL_ADDRESS SymAddr;
	}MEMBER_ITEM, *PMEMBER_ITEM;

	typedef struct _MEMBER_MANAGER {
		LONG Count;
		PMEMBER_ITEM Item;
	}MEMBER_MANAGER, *PMEMBER_MANAGER;

	typedef struct _TYPEDEF {
		BSTR Name;
		BSTR Type;
		enum SymTagEnum SymTag;
		ULONGLONG Length;
		UdtKind Kind;
		BasicType BaseType;
		struct PROPERTY{
			DWORD IsConstructor : 1;
			DWORD IsConst : 1;
			DWORD hasAssignment : 1;
			DWORD hasCastOperator : 1;
			DWORD hasNested : 1;
			DWORD IsNested : 1;
			DWORD IsOverloaded : 1;
			DWORD IsPacked : 1;
			DWORD IsReference : 1;
			DWORD IsScoped : 1;
			DWORD IsUnalign : 1;
			DWORD IsVolatile : 1;
			DWORD Reserved : 20;
		} Property;
	}TYPEDEF, *PTYPEDEF;

	typedef struct _FUNCTION {
		BSTR Name;
		BSTR undName;
		BSTR Type;
		DWORD Token;
		CV_access_e Access;
		SYMBOL_ADDRESS SymAddr;
		struct PROPERTY {
			DWORD IsConst : 1;
			DWORD IsCustomCallingConvention : 1;
			DWORD IsFarReturn : 1;
			DWORD hasEH : 1;
			DWORD hasEHa : 1;
			DWORD hasInlAsm : 1;
			DWORD hasLongJump : 1;
			DWORD hasSecurityChecks : 1;
			DWORD hasSEH : 1;
			DWORD hasSetJump : 1;
			DWORD InterruptReturn : 1;
			DWORD Intro : 1;
			DWORD inlSpec : 1;
			DWORD IsNaked : 1;
			DWORD IsStatic : 1;
			DWORD noInline : 1;
			DWORD noReached : 1;
			DWORD noReturn : 1;
			DWORD noStackOrdering : 1;
			DWORD optimizedCodeDebugInfo : 1;
			DWORD IsPure : 1;
			DWORD IsUnalign : 1;
			DWORD IsVirtual : 1;
			DWORD IsVolatile : 1;
			DWORD Reserved : 8;
		}Property;
		DWORD VirtualFunctionBaseOffset;
	}FUNCTION, *PFUNCTION;

	typedef struct _FUNCDEBUG {
		SYMBOL_ADDRESS SymAddr;
		LocationType LocType;
		struct PROPERYT {
			DWORD IsConst : 1;
			DWORD IsCustomCallingConvention : 1;
			DWORD IsFarReturn : 1;
			DWORD InterruptReturn : 1;
			DWORD IsStatic : 1;
			DWORD noInline : 1;
			DWORD noReached : 1;
			DWORD noReturn : 1;
			DWORD optimizedCodeDebugInfo : 1;
			DWORD Reserved : 23;
		}Property;
	}FUNCDEBUG, *PFUNCDEBUG;

	typedef struct _FUNCDEBUG_MANAGER {
		LONG Start;
		LONG End;
		PFUNCDEBUG Item;
	}FUNCDEBUG_MANAGER, *PFUNCDEBUG_MANAGER;

	typedef struct _ENUM_FUNC_STATUS_INFO {
		LONG Count;
		STATUS status[1];
	}ENUM_FUNC_STATUS_INFO, * PENUM_FUNC_STATUS_INFO;

	// 把两个 STATUS 压进一个 32 位字：高 16 位 = s1，低 16 位 = s2
	static inline DWORD PackTwoStatus(STATUS s1, STATUS s2) {
		return ((DWORD)(s1 & 0xFFFF) << 16) | (DWORD)(s2 & 0xFFFF);
	}
	
	// 从 32 位字拆回两个 STATUS
	static inline STATUS UnpackLowStatus(DWORD packed) { return (STATUS)(packed & 0xFFFF); } 
	static inline STATUS UnpackHighStatus(DWORD packed) { return (STATUS)((packed >> 16) & 0xFFFF); }

	class CallBackRegistry {
	public:
		enum CALLBACK_STATUS {
			CALLBACK_STATUS_SUCCESS,
			CALLBACK_STATUS_INVALID_TYPE,
			CALLBACK_STATUS_INVALID_CALLBACK,
			CALLBACK_STATUS_INVALID_SIZE,
			CALLBACK_STATUS_MEMORY_ALLOCATE_FAILED,
			CALLBACK_STATUS_NOT_REGISTERED,
			CALLBACK_STATUS_MAX,
		};

		enum CALLBACK_TYPE {
			CALLBACK_TYPE_COMPILAND = 0,
			CALLBACK_TYPE_PUBLIC_SYMBOL,
			CALLBACK_TYPE_UDT = 2,
			CALLBACK_TYPE_USER_DEFINED_TYPE = 2,	// 别名，与 UDT 同槽
			CALLBACK_TYPE_ENUM,
			CALLBACK_TYPE_TYPEDEF,
			CALLBACK_TYPE_DATA,
			CALLBACK_TYPE_FUNCTION,
			CALLBACK_TYPE_FUNCDEBUG,
			CALLBACK_TYPE_NAME_SPACE,
			CALLBACK_TYPE_SCOPE_NODE,
			CALLBACK_TYPE_MAX,
		};

		typedef void(*CALLBACK_COMPILANDS)(ULONG Index, BSTR pCompilandName, COMPILAND_DETAIL Detail);
		typedef void(*CALLBACK_PUBLIC_SYMBOLS)(SYMBOL_ADDRESS SrcSymAddr, SYMBOL_ADDRESS TarSymAddr, BSTR FuncName, BSTR undFuncName);
		typedef void(*CALLBACK_TYPEDEFS)(TYPEDEF Typedef);
		typedef CALLBACK_TYPEDEFS CALLBACK_UDTS;
		typedef CALLBACK_TYPEDEFS CALLBACK_ENUMS;
		typedef void(*CALLBACK_DATAS)(MEMBER_MANAGER MemberInfo);
		typedef void(*CALLBACK_FUNCTIONS)(FUNCTION Function);
		typedef void(*CALLBACK_FUNCDEBUGS)(FUNCDEBUG_MANAGER FuncDebugInfo);
		typedef void(*CALLBACK_NAME_SPACES)(ULONG Index, BSTR NameSpace);
		typedef void(*CALLBACK_SCOPE_NODES)(ULONG Depth, DWORD SymTag, BSTR Name);

		CallBackRegistry();
		~CallBackRegistry();

		CallBackRegistry(const CallBackRegistry&) = delete;
		CallBackRegistry& operator=(const CallBackRegistry&) = delete;

		CALLBACK_STATUS IsValidateCallbackRegistry() const;
		CALLBACK_STATUS IsValidateTypeCallback(CALLBACK_TYPE type);
		CALLBACK_STATUS SetCallback(CALLBACK_TYPE type, PVOID pCallback);
		CALLBACK_STATUS GetCallback(CALLBACK_TYPE type, PVOID* pCallback);

	private:
		struct CALLBACK_INFO {
			ULONG  Size = 0;
			PVOID* pCallback = nullptr;
		} cb_Info;
	};
	extern CallBackRegistry CbReg;

	STATUS IsValidateAndRead(const wchar_t* FileName, ULONGLONG ModuleBase, IDiaDataSource** ppDataSource, IDiaSession** ppSession, IDiaSymbol** ppGlobal, CV_CPU_TYPE_e* CPU_Arch);
	STATUS Release(IDiaDataSource** ppDataSource, IDiaSession** ppSession, IDiaSymbol** ppGlobal);
	STATUS Parse_hResult(HRESULT hResult);

	STATUS WalkScopes(IDiaSymbol* pScope, ULONG Depth, CallBackRegistry::CALLBACK_STATUS& cbStatus, ULONG MaxDepth = 24);
	STATUS FindScope(IDiaSymbol* pGlobal, enum SymTagEnum SymTag, BSTR FilterName, IDiaSymbol** ppFoundScope);
	STATUS FindScopeByAddress(IDiaSession* pSession, enum SymTagEnum SymTag, ADDRESS_KIND Kind, SYMBOL_ADDRESS& SymAddr, IDiaSymbol** ppFoundScope);
	STATUS FreeEnumFunctionStatus(PENUM_FUNC_STATUS_INFO& pEnumFuncStatus);

	STATUS EnumCompilands(IDiaSymbol* pGlobal ,CallBackRegistry::CALLBACK_STATUS& cbStatus);
	STATUS EnumPublicSymbols(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus);
	STATUS EnumUserDefinedTypes(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumDataStatus);
	STATUS EnumEnums(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumDataStatus);
	STATUS EnumTypedefs(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus);
	STATUS EnumDatas(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus);
	STATUS EnumFunctions(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumFuncStatus);
	STATUS EnumFuncDebugs(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus);
	STATUS EnumNameSpaces(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus);		// remark: Global没有 Scope下有

}

BSTR GetType(IDiaSymbol* pScope);
static BSTR GetTypeImpl(IDiaSymbol* pSymbol, int depth);
int cmpIa64regSz(const void* pv1, const void* pv2);
const wchar_t* SzNameC7Reg(USHORT reg, DWORD MachineType);
std::wstring FormatMemberItem(PDB::MEMBER_ITEM MemberItem, DWORD Machine);