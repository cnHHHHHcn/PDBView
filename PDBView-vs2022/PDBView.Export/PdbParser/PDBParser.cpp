#define _CRT_SECURE_NO_WARNINGS

#include "PDBParser.h"

PDB::CallBackRegistry  PDB::CbReg;

PDB::CallBackRegistry::CallBackRegistry() {
	ZeroMemory(&cb_Info, sizeof(CALLBACK_INFO));
	cb_Info.pCallback = static_cast<PVOID*>(calloc(CALLBACK_TYPE_MAX, sizeof(PVOID)));
	if (cb_Info.pCallback) {
		cb_Info.Size = CALLBACK_TYPE_MAX * sizeof(PVOID);
	}
}

PDB::CallBackRegistry::~CallBackRegistry() {
	free(cb_Info.pCallback);
	cb_Info.pCallback = nullptr;
	cb_Info.Size = 0;
}

PDB::CallBackRegistry::CALLBACK_STATUS PDB::CallBackRegistry::IsValidateCallbackRegistry() const{
	if (cb_Info.pCallback == nullptr) return CALLBACK_STATUS_MEMORY_ALLOCATE_FAILED;
	if (cb_Info.Size != CALLBACK_TYPE_MAX * sizeof(PVOID)) return CALLBACK_STATUS_INVALID_SIZE;
	return CALLBACK_STATUS_SUCCESS;
}

PDB::CallBackRegistry::CALLBACK_STATUS PDB::CallBackRegistry::IsValidateTypeCallback(CALLBACK_TYPE type) const{
	CALLBACK_STATUS Status = CALLBACK_STATUS_SUCCESS;
	Status = IsValidateCallbackRegistry();
	if (Status != CALLBACK_STATUS_SUCCESS) return Status;
	if ((ULONG)type >= CALLBACK_TYPE_MAX) return CALLBACK_STATUS_INVALID_TYPE;
	int i = type;
	if (cb_Info.pCallback[i] == nullptr) return CALLBACK_STATUS_NOT_REGISTERED;
	return  CALLBACK_STATUS_SUCCESS;
}

PDB::CallBackRegistry::CALLBACK_STATUS PDB::CallBackRegistry::SetCallback(CALLBACK_TYPE type, PVOID pCallback) {
	CALLBACK_STATUS Status = CALLBACK_STATUS_SUCCESS;
	if (pCallback == nullptr) return CALLBACK_STATUS_INVALID_CALLBACK;
	Status = IsValidateTypeCallback(type);
	if (Status != CALLBACK_STATUS_SUCCESS && Status != CALLBACK_STATUS_NOT_REGISTERED) return Status;
	cb_Info.pCallback[type] = pCallback;      
	return CALLBACK_STATUS_SUCCESS;
}

PDB::CallBackRegistry::CALLBACK_STATUS PDB::CallBackRegistry::GetCallback(CALLBACK_TYPE type, PVOID* pCallback) const{
	CALLBACK_STATUS Status = CALLBACK_STATUS_SUCCESS;
	if (pCallback == nullptr) return CALLBACK_STATUS_INVALID_CALLBACK;
	Status = IsValidateTypeCallback(type);
	if (Status != CALLBACK_STATUS_SUCCESS) return Status;
	PVOID v = cb_Info.pCallback[type];       
	if (v == nullptr) return CALLBACK_STATUS_NOT_REGISTERED;
	*pCallback = v;
	return CALLBACK_STATUS_SUCCESS;
}

PDB::STATUS PDB::IsValidateAndRead(const wchar_t* FileName, ULONGLONG ModuleBase, IDiaDataSource** ppDataSource, IDiaSession** ppSession, IDiaSymbol** ppGlobal,  CV_CPU_TYPE_e* CPU_Arch) {
	HRESULT hResult = S_OK;
	DWORD MachineType = 0;
	wchar_t FileSuffix[MAX_PATH] = { 0 };
	const wchar_t* wsSearchPath = L"SRV**\\\\symbols\\symbols"; // 备用调试数据搜索路径参数
	
	// --- 入口参数校验 + 输出清零 ---
	if (FileName == nullptr || ppDataSource == nullptr) return PDB_STATUS_INVALID_PARAMETER;		// 文件名和数据源指针不能为空
	if (ppGlobal != nullptr && ppSession == nullptr)    return PDB_STATUS_INVALID_PARAMETER;		// 如果全局符号指针不为空，则会话指针也不能为空，因为获取全局符号需要通过会话对象来获取。
	if (CPU_Arch != nullptr && ppGlobal == nullptr)     return PDB_STATUS_INVALID_PARAMETER;		// 如果 CPU 架构指针不为空，则全局符号指针也不能为空，因为获取 CPU 架构需要通过全局符号对象来获取。

	*ppDataSource = nullptr;
	if (ppSession) *ppSession = nullptr;
	if (ppGlobal)  *ppGlobal = nullptr;
	if (CPU_Arch)  *CPU_Arch = CV_CFL_UNKNOWN;

	// --- 初始化 COM ---
	hResult = CoInitialize(NULL);
	if (FAILED(hResult)) return PDB_STATUS_COM_INIT_FAILED;
	// --- 创建 IDiaDataSource 对象 ---
	hResult = CoCreateInstance(__uuidof(DiaSource),	NULL, CLSCTX_INPROC_SERVER,	__uuidof(IDiaDataSource), (void**)ppDataSource);
	if (hResult != S_FALSE && hResult != S_OK) {
		CoUninitialize();
		return PDB_STATUS_DIA_CREATE_FAILED;
	}

	// 获取文件后缀名
	_wsplitpath(FileName, NULL, NULL, NULL, FileSuffix);
	for (size_t i = 0; FileSuffix[i]; ++i)
		FileSuffix[i] = (wchar_t)towlower(FileSuffix[i]);

	//	根据文件后缀名选择不同的加载方式
	if (!_wcsicmp(FileSuffix, L".pdb")) {
		hResult = (*ppDataSource)->loadDataFromPdb(FileName);
	}
	else if (!_wcsicmp(FileSuffix, L".exe") ||
			 !_wcsicmp(FileSuffix, L".dll") ||
			 !_wcsicmp(FileSuffix, L".sys")) {
		// Remark: 第三个参数是 提醒当前操作到了那一步可以用于日志打印等相关操作
		hResult = (*ppDataSource)->loadDataForExe(FileName, wsSearchPath, nullptr);
	}
	else {
		(*ppDataSource)->Release();
		(*ppDataSource) = nullptr;
		CoUninitialize();
		return PDB_STATUS_INVALID_FILE_EXTENSION;
	}
	if (FAILED(hResult)) {
		(*ppDataSource)->Release();
		(*ppDataSource) = nullptr;
		CoUninitialize();
		return Parse_hResult(hResult);
	}

	if (ppSession) {
		hResult = (*ppDataSource)->openSession(ppSession);
		if (FAILED(hResult)) {
			(*ppDataSource)->Release();
			(*ppDataSource) = nullptr;
			CoUninitialize();
			return Parse_hResult(hResult);
		}
	}


	if(ppGlobal) {
		(*ppSession)->put_loadAddress(ModuleBase);
		hResult = (*ppSession)->get_globalScope(ppGlobal);
		if (FAILED(hResult)) {
			(*ppSession)->Release();
			(*ppSession) = nullptr;
			(*ppDataSource)->Release();
			(*ppDataSource) = nullptr;
			CoUninitialize();
			return Parse_hResult(hResult);
		}
	}

	if (CPU_Arch){
		if ((*ppGlobal)->get_machineType(&MachineType) == S_OK) {
			switch (MachineType) {
			case IMAGE_FILE_MACHINE_I386:  *CPU_Arch = CV_CFL_80386;	break;
			case IMAGE_FILE_MACHINE_IA64:  *CPU_Arch = CV_CFL_IA64;		break;
			case IMAGE_FILE_MACHINE_AMD64: *CPU_Arch = CV_CFL_AMD64;	break;
			default:                       *CPU_Arch = CV_CFL_UNKNOWN;	break;
			}
		}
	}
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::Release(IDiaDataSource** ppDataSource, IDiaSession** ppSession, IDiaSymbol** ppGlobal) {
	if (ppGlobal) {
		if ((*ppGlobal)) {
			(*ppGlobal)->Release();
			(*ppGlobal) = nullptr;
		}
	}

	if (ppSession) {
		if ((*ppSession)) {
			(*ppSession)->Release();
			(*ppSession) = nullptr;
		}
	}
	if (ppDataSource) {
		if ((*ppDataSource)) {
			(*ppDataSource)->Release();
			(*ppDataSource) = nullptr;
		}
	}
	CoUninitialize();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::Parse_hResult(HRESULT hResult){
	switch (hResult) { 
	case E_PDB_NOT_FOUND:		return PDB_STATUS_DIA_NOT_FOUND_FILE;		// 无法打开文件或确定该文件的格式无效。
	case E_PDB_FORMAT:			return PDB_STATUS_INVALID_FORMAT;			// 尝试访问格式不兼容或不受支持的文件。
	case E_PDB_INVALID_SIG:		return PDB_STATUS_DIA_INVALID_SIGNATURE;	// 签名不匹配。
	case E_PDB_INVALID_AGE:		return PDB_STATUS_DIA_INVALID_AGE;			// 年限不匹配。
	case E_DIA_INPROLOG:		return PDB_STATUS_DIA_INVALID_PROLOG;		// 无法在序言代码中执行堆栈帧。
	case E_DIA_SYNTAX:			return PDB_STATUS_DIA_SYNTAX_ERROR;			// 帧程序中出现分析错误。
	case E_DIA_FRAME_ACCESS:	return PDB_STATUS_DIA_ACCESS_VIOLATION;		// 无法访问寄存器或内存。
	case E_DIA_VALUE:			return PDB_STATUS_DIA_EVAL_FAILED;			// 计算值时出错（例如，被零除）。
	case E_INVALIDARG:			return PDB_STATUS_INVALID_PARAMETER;		// 参数无效。
	case E_UNEXPECTED:			return PDB_STATUS_DIA_UNEXPECTED_HRESULT;	// 数据源已准备好。
	case E_OUTOFMEMORY:			return PDB_STATUS_DIA_OUT_OF_MEMORY;		// 内存不足，无法打开该会话。

	}
	return PDB_STATUS_DIA_UNKNOWN_ERROR;
}

PDB::STATUS PDB::WalkScopes(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus, ULONG Depth, ULONG MaxDepth) {
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pChildSymbol = nullptr;
	DWORD  SymTag = SymTagNull;
	BSTR   bstrName = nullptr;

	CallBackRegistry::CALLBACK_SCOPE_NODES cbScopeNodeProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	// 防环护栏：模板实例/自引用类型会反复指回自己，到深度上限即截断
	if (Depth > MaxDepth)  return PDB_STATUS_MAX_DEPTH_EXCEEDED;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_SCOPE_NODE, (PVOID*)(&cbScopeNodeProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	// 1) 先回调本节点（只带名字+深度；匿名 get_name 返回 NULL，交给调用方兜占位）
	pScope->get_symTag(&SymTag);
	pScope->get_name(&bstrName);
	cbScopeNodeProc(Depth, SymTag, bstrName);
	if (bstrName) {
		SysFreeString(bstrName);
		bstrName = nullptr;
	}
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_SUCCESS;

	// 2) 全量枚举直接子符号（SymTagNull=不限类型，一次拿全、保留兄弟重复与原始顺序）
	//    叶子节点此处自然返回空集，递归自动终止——无需再写"哪些 tag 算容器"的白名单
	//    （也绕开了 dia2.h 没有 SymTagNamespace 枚举值的坑）。
	if (pScope->findChildren(SymTagNull, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	while (pEnumSymbols->Next(1, &pChildSymbol, nullptr) == S_OK) {
		if (pChildSymbol) {
			// 深度+1 递归下钻；子树内出错则逐层上抛，停止整轮遍历
			WalkScopes(pChildSymbol, cbStatus, Depth + 1, MaxDepth);
			pChildSymbol->Release();
			pChildSymbol = nullptr;
			if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) break;
		}
	}
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::FindScope(IDiaSymbol* pScope, enum SymTagEnum SymTag, BSTR FilterName, IDiaSymbol** ppFoundScope, ULONG Depth, ULONG MaxDepth) {
	STATUS status = PDB_STATUS_SUCCESS;
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaEnumSymbols* pEnumChildrens = nullptr;
	IDiaSymbol* pChild = nullptr;
	HRESULT hr = S_OK;

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	if (SymTag >= SymTagMax) return PDB_STATUS_INVALID_SYMBOL_TAG;
	if (FilterName == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	if (ppFoundScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	if (Depth > MaxDepth) return PDB_STATUS_MAX_DEPTH_EXCEEDED;

	hr = pScope->findChildren(SymTag, FilterName, nsNone, &pEnumSymbols);

	if (SUCCEEDED(hr) && pEnumSymbols != nullptr) {
		IDiaSymbol* pChild = nullptr;
		// 遍历当前层级的匹配结果
		while (pEnumSymbols->Next(1, &pChild, nullptr) == S_OK) {
			if (pChild != nullptr) {
				// 找到目标！增加引用计数并返回
				*ppFoundScope = pChild; // 所有权转移给调用方
				pEnumSymbols->Release();
				return PDB_STATUS_SUCCESS;
			}
		}
		pEnumSymbols->Release(); // 当前层级没找到，释放枚举器
		pEnumSymbols = nullptr;
	}

	// 递归下钻子节点
	hr = pScope->findChildren(SymTagNull, NULL, nsNone, &pEnumChildrens);
	if (SUCCEEDED(hr) && pEnumChildrens != nullptr) {
		while (pEnumChildrens->Next(1, &pChild, nullptr) == S_OK) {
			// 递归查找
			status = FindScope(pChild, SymTag, FilterName, ppFoundScope, Depth + 1, MaxDepth);
			// 只要递归结果不是“未找到”，就终止搜索（可能是 SUCCESS，也可能是底层错误）
			if (status != PDB_STATUS_DIA_SYMBOL_NOT_FOUND) {
				pChild->Release();
				pEnumChildrens->Release();
				return status;
			}
			pChild->Release();
			pChild = nullptr;
		}
		pEnumChildrens->Release();
	}
	return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
}

PDB::STATUS PDB::FindScopeByAddress(IDiaSession* pSession, enum SymTagEnum  SymTag, ADDRESS_KIND Kind, SYMBOL_ADDRESS& SymAddr,	IDiaSymbol** ppFoundScope){
	ULONGLONG ModuleBase = 0;
	LONG  Disp = 0;
	DWORD RVA = 0;
	HRESULT hr = S_OK;

	if (pSession == nullptr)        return PDB_STATUS_INVALID_PARAMETER;
	if (ppFoundScope == nullptr)    return PDB_STATUS_INVALID_PARAMETER;
	if (SymTag >= SymTagMax)        return PDB_STATUS_INVALID_SYMBOL_TAG;
	if (Kind >= ADDR_MAX)           return PDB_STATUS_INVALID_KIND;

	*ppFoundScope = nullptr;

	// 取 session 的 load address，保证 VA?RVA 换算与 put_loadAddress 同源

	if (SymTag == SymTagExe) {
		pSession->get_globalScope(ppFoundScope);
		return PDB_STATUS_SUCCESS;
	}

	if (FAILED(pSession->get_loadAddress(&ModuleBase)))
		return PDB_STATUS_DIA_PROPERTY_NOT_AVAILABLE_FOR_SYMBOL;

	switch (Kind) {
		case ADDR_BY_VA: {
			if (ModuleBase == 0) return PDB_STATUS_DIA_LOAD_DATA_FAILED;
			// findSymbolByVAEx 内部用 session 的 load address 换算，直接传 VA
			hr = pSession->findSymbolByVAEx(SymAddr.VA, SymTag, ppFoundScope, &Disp);
			if (FAILED(hr) || *ppFoundScope == nullptr)
				return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
			RVA = (DWORD)(SymAddr.VA - ModuleBase);
			break;
		}

		case ADDR_BY_RVA: {
			RVA = SymAddr.RVA;
			hr = pSession->findSymbolByRVAEx(RVA, SymTag, ppFoundScope, &Disp);
			if (FAILED(hr) || *ppFoundScope == nullptr)
				return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
			break;
		}

		case ADDR_BY_SECTION: {
			hr = pSession->findSymbolByAddr(SymAddr.Section, SymAddr.SectionOffset, SymTag, ppFoundScope);
			if (FAILED(hr) || *ppFoundScope == nullptr)
				return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
			break;
		}
	}

	if (Kind != ADDR_BY_VA) (*ppFoundScope)->get_virtualAddress(&SymAddr.VA);
	if (Kind != ADDR_BY_RVA)(*ppFoundScope)->get_relativeVirtualAddress((&SymAddr.RVA));
	if (Kind == ADDR_BY_SECTION) {
		(*ppFoundScope)->get_addressOffset((DWORD*)&SymAddr.Offset);
	}else {
		(*ppFoundScope)->get_addressSection(&SymAddr.Section);
		(*ppFoundScope)->get_addressOffset(&SymAddr.SectionOffset);

		SymAddr.Offset = Disp;
	}
	(*ppFoundScope)->get_length(&SymAddr.Length);
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::FindLineByAddress(IDiaSession* pSession, ADDRESS_KIND Kind, SYMBOL_ADDRESS& SymAddr, IDiaEnumLineNumbers** ppFoundEnumLines){
	
	HRESULT hr = S_OK;

	if (pSession == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	if (ppFoundEnumLines == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	if (Kind >= ADDR_MAX) return PDB_STATUS_INVALID_KIND;

	*ppFoundEnumLines = nullptr;

	switch (Kind) {
		case ADDR_BY_VA: {
			hr = pSession->findLinesByVA(SymAddr.VA, SymAddr.Length, ppFoundEnumLines);
			break;
		}

		case ADDR_BY_RVA: {
			hr = pSession->findLinesByRVA(SymAddr.RVA, SymAddr.Length, ppFoundEnumLines);
			break;
		}

		case ADDR_BY_SECTION: {
			hr = pSession->findLinesByAddr(SymAddr.Section, SymAddr.SectionOffset, SymAddr.Length, ppFoundEnumLines);

			break;
		}
	}
	// 区分调用失败和未找到
	if (FAILED(hr)) {
		// 防御性释放，防止底层异常修改了指针
		if (*ppFoundEnumLines != nullptr) {
			(*ppFoundEnumLines)->Release();
			*ppFoundEnumLines = nullptr;
		}
		return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
	}

	if (*ppFoundEnumLines == nullptr) {
		return PDB_STATUS_DIA_SYMBOL_NOT_FOUND;
	}
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::FreeEnumFunctionStatus(PENUM_FUNC_STATUS_INFO& pEnumFuncStatus){
	if (pEnumFuncStatus == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	free(pEnumFuncStatus);
	pEnumFuncStatus = nullptr;
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumCompilands(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus) {

	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pComilandSymbol = nullptr;
	IDiaEnumSymbols* pEnumComilandDetails = nullptr;
	IDiaSymbol* pComilandDetailSymbol = nullptr;
	ULONG Index = 0;
	BOOL rtn = FALSE;
	BSTR bstrName = nullptr;
	COMPILAND_DETAIL compilandDetail = { 0 };

	CallBackRegistry::CALLBACK_COMPILANDS cbCompilandProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pGlobal == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_COMPILAND, (PVOID*)(&cbCompilandProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pGlobal->findChildren(SymTagCompiland, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	while (pEnumSymbols->Next(1, &pComilandSymbol, nullptr) == S_OK) {
		if(pComilandSymbol) {
			pComilandSymbol->get_name(&bstrName);
			if (pComilandSymbol->findChildren(SymTagCompilandDetails, NULL, nsNone, &pEnumComilandDetails) != S_OK) {
				pComilandSymbol->Release();
				continue;
			}
			if(pEnumComilandDetails->Next(1, &pComilandDetailSymbol, nullptr) == S_OK) {
				if (pComilandDetailSymbol) {
					compilandDetail = { 0 };
					pComilandDetailSymbol->get_language(&compilandDetail.Language);
					pComilandDetailSymbol->get_platform(&compilandDetail.Platform);
					pComilandDetailSymbol->get_editAndContinueEnabled(&rtn);
					compilandDetail.Property.editAndContinueEnabled = rtn;
					pComilandDetailSymbol->get_hasDebugInfo(&rtn);
					compilandDetail.Property.hasDebugInfo = rtn;
					pComilandDetailSymbol->get_isLTCG(&rtn);
					compilandDetail.Property.isLTCG = rtn;
					pComilandDetailSymbol->get_isDataAligned(&rtn);
					compilandDetail.Property.isDataAligned = rtn;
					pComilandDetailSymbol->get_hasManagedCode(&rtn);
					compilandDetail.Property.hasManagedCode = rtn;
					pComilandDetailSymbol->get_hasSecurityChecks(&rtn);
					compilandDetail.Property.hasSecurityChecks = rtn;
					pComilandDetailSymbol->get_isSdl(&rtn);
					compilandDetail.Property.isSdl = rtn;
					pComilandDetailSymbol->get_isHotpatchable(&rtn);
					compilandDetail.Property.isHotpatchable = rtn;
					pComilandDetailSymbol->get_isCVTCIL(&rtn);
					compilandDetail.Property.isCVTCIL = rtn;
					pComilandDetailSymbol->get_isMSILNetmodule(&rtn);
					compilandDetail.Property.isMSILNetmodule = rtn;
					pComilandDetailSymbol->get_frontEndMajor(&compilandDetail.frontEndMajor);
					pComilandDetailSymbol->get_frontEndMinor(&compilandDetail.frontEndMinor);
					pComilandDetailSymbol->get_frontEndBuild(&compilandDetail.frontEndBuild);
					pComilandDetailSymbol->get_frontEndQFE(&compilandDetail.frontEndQFE);
					pComilandDetailSymbol->get_backEndMajor(&compilandDetail.backEndMajor);
					pComilandDetailSymbol->get_backEndMinor(&compilandDetail.backEndMinor);
					pComilandDetailSymbol->get_backEndBuild(&compilandDetail.backEndBuild);
					pComilandDetailSymbol->get_backEndQFE(&compilandDetail.backEndQFE);
					pComilandDetailSymbol->get_compilerName(&compilandDetail.CompilerName);
					pComilandDetailSymbol->Release();
					cbCompilandProc(Index, bstrName, compilandDetail);
					SysFreeString(compilandDetail.CompilerName);

				}
			}
			pEnumComilandDetails->Release();
			SysFreeString(bstrName);
			pComilandSymbol->Release();
			Index++;
		}
	}
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumPublicSymbols(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pPublicSymbol = nullptr;
	HRESULT hResult = S_OK;
	DWORD SymTag = SymTagNull;
	SYMBOL_ADDRESS srcSymAddr = { 0 };
	SYMBOL_ADDRESS tarSymAddr = { 0 };
	BSTR FuncName = nullptr;
	BSTR undFuncName = nullptr;

	CallBackRegistry::CALLBACK_PUBLIC_SYMBOLS cbPublicSymbolsProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pGlobal == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_PUBLIC_SYMBOL, (PVOID*)(&cbPublicSymbolsProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pGlobal->findChildren(SymTagPublicSymbol, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	while (pEnumSymbols->Next(1, &pPublicSymbol, nullptr) == S_OK) {
		if (pPublicSymbol) {
			srcSymAddr = { 0 };
			tarSymAddr = { 0 };
			hResult = pPublicSymbol->get_symTag(&SymTag);
			if (FAILED(hResult)) {
				pPublicSymbol->Release();
				continue;
			}
			pPublicSymbol->get_virtualAddress(&srcSymAddr.VA);
			pPublicSymbol->get_relativeVirtualAddress(&srcSymAddr.RVA);
			pPublicSymbol->get_offset(&srcSymAddr.Offset);
			pPublicSymbol->get_addressSection(&srcSymAddr.Section);
			pPublicSymbol->get_addressOffset(&srcSymAddr.SectionOffset);
			pPublicSymbol->get_length(&srcSymAddr.Length);

			hResult = pPublicSymbol->get_name(&FuncName);
			if (hResult == S_OK) {
				pPublicSymbol->get_undecoratedName(&undFuncName);
				if (SymTag == SymTagThunk) {
					pPublicSymbol->get_targetVirtualAddress(&tarSymAddr.VA);
					pPublicSymbol->get_targetRelativeVirtualAddress(&tarSymAddr.RVA);
					pPublicSymbol->get_targetSection(&tarSymAddr.Section);
					pPublicSymbol->get_targetOffset(&tarSymAddr.SectionOffset);
				}
			}

			cbPublicSymbolsProc(srcSymAddr, tarSymAddr, FuncName, undFuncName);
			SysFreeString(undFuncName);
			SysFreeString(FuncName);
			undFuncName = nullptr;
			FuncName = nullptr;
			pPublicSymbol->Release();
		}
	}
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumUserDefinedTypes(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumDataStatus) {
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pUDTSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	LONG Count = 0;
	size_t Index = 0;
	LONG AllocSize = 0;
	BOOL rtn = FALSE;
	TYPEDEF udt = { 0 };

	CallBackRegistry::CALLBACK_UDTS cbUDTProc = nullptr;
	CallBackRegistry::CALLBACK_STATUS loc_cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;


	if (ppEnumDataStatus == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	*ppEnumDataStatus = nullptr;

	if (pGlobal == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_UDT, (PVOID*)(&cbUDTProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pGlobal->findChildren(SymTagUDT, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	pEnumSymbols->get_Count(&Count);
	if (!Count) {
		pEnumSymbols->Release();
		return PDB_STATUS_SUCCESS;
	}
	
	AllocSize = sizeof(ENUM_FUNC_STATUS_INFO) + GET_OTHER_SIZE(Count, sizeof(STATUS));
	*ppEnumDataStatus = (PENUM_FUNC_STATUS_INFO)calloc(1, AllocSize);
	if (!*ppEnumDataStatus) {
		pEnumSymbols->Release();
		return PDB_STATUS_MEMORY_ALLOCATE_FAILED;
	}
	
	(*ppEnumDataStatus)->Count = Count;
	for (Index = 0; Index < Count; Index++) {
		(*ppEnumDataStatus)->status[Index] = PDB_STATUS_MAX;
	}

	Index = 0;
	while(Index < Count && pEnumSymbols->Next(1, &pUDTSymbol, nullptr) == S_OK) {
		if (pUDTSymbol) {
			udt = { 0 };
			pUDTSymbol->get_name(&udt.Name);
			pUDTSymbol->get_length(&udt.Length);
			pUDTSymbol->get_udtKind((DWORD*)&udt.Kind);
			pUDTSymbol->get_symTag((DWORD*)&udt.SymTag);

			

			pUDTSymbol->get_type(&pType);
			if (pType) pType->get_symTag((DWORD*)&udt.SymTag);
			udt.Type = GetType(pType);
			pUDTSymbol->get_constructor(&rtn);
			udt.Property.IsConstructor = rtn;
			pUDTSymbol->get_constType(&rtn);
			udt.Property.IsConst = rtn;
			pUDTSymbol->get_reference(&rtn);
			udt.Property.IsReference = rtn;
			pUDTSymbol->get_hasAssignmentOperator(&rtn);
			udt.Property.hasAssignment = rtn;
			pUDTSymbol->get_hasCastOperator(&rtn);
			udt.Property.hasCastOperator = rtn;
			pUDTSymbol->get_hasNestedTypes(&rtn);
			udt.Property.hasNested = rtn;
			pUDTSymbol->get_nested(&rtn);
			udt.Property.IsNested = rtn;
			pUDTSymbol->get_overloadedOperator(&rtn);
			udt.Property.IsOverloaded = rtn;
			pUDTSymbol->get_packed(&rtn);
			udt.Property.IsPacked = rtn;
			pUDTSymbol->get_scoped(&rtn);
			udt.Property.IsScoped = rtn;
			pUDTSymbol->get_unalignedType(&rtn);
			udt.Property.IsUnalign = rtn;
			pUDTSymbol->get_volatileType(&rtn);
			udt.Property.IsVolatile = rtn;

			cbUDTProc(udt);
			if (!loc_cbStatus) {
				(*ppEnumDataStatus)->status[Index] = EnumDatas(pUDTSymbol, loc_cbStatus);
			}
			if (pType) {
				pType->Release();
				pType = nullptr;
			}
			SysFreeString(udt.Name);
			udt.Name = nullptr;
			SysFreeString(udt.Type);
			udt.Type = nullptr;
			pUDTSymbol->Release();
		}
		Index++;
	}
	pEnumSymbols->Release();

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumEnums(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumDataStatus){
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pEnumSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	LONG Count = 0;
	size_t Index = 0;
	LONG AllocSize = 0;
	BOOL rtn = FALSE;
	TYPEDEF Enum = { 0 };

	CallBackRegistry::CALLBACK_ENUMS cbEnumProc = nullptr;
	CallBackRegistry::CALLBACK_STATUS loc_cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (ppEnumDataStatus == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	*ppEnumDataStatus = nullptr;

	if (pGlobal == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_ENUM, (PVOID*)(&cbEnumProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pGlobal->findChildren(SymTagEnum, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	pEnumSymbols->get_Count(&Count);
	if (!Count) {
		pEnumSymbols->Release();
		return PDB_STATUS_SUCCESS;
	}
	AllocSize = sizeof(ENUM_FUNC_STATUS_INFO) + GET_OTHER_SIZE(Count, sizeof(STATUS));
	*ppEnumDataStatus = (PENUM_FUNC_STATUS_INFO)calloc(1, AllocSize);
	if (!*ppEnumDataStatus) {
		pEnumSymbols->Release();
		return PDB_STATUS_MEMORY_ALLOCATE_FAILED;
	}
	(*ppEnumDataStatus)->Count = Count;
	for (Index = 0; Index < Count; Index++) {
		(*ppEnumDataStatus)->status[Index] = PDB_STATUS_MAX;
	}

	Index = 0;
	while (Index < Count && pEnumSymbols->Next(1, &pEnumSymbol, nullptr) == S_OK) {
		if (pEnumSymbol) {
			Enum = { 0 };
			pEnumSymbol->get_name(&Enum.Name);
			pEnumSymbol->get_length(&Enum.Length);
			pEnumSymbol->get_baseType((DWORD*)&Enum.BaseType);
			pEnumSymbol->get_symTag((DWORD*)&Enum.SymTag);
			pEnumSymbol->get_type(&pType);
			if (pType) pType->get_symTag((DWORD*)&Enum.SymTag);
			Enum.Type = GetType(pType);
			pEnumSymbol->get_constructor(&rtn);
			Enum.Property.IsConstructor = rtn;
			pEnumSymbol->get_constType(&rtn);
			Enum.Property.IsConst = rtn;
			pEnumSymbol->get_reference(&rtn);
			Enum.Property.IsReference = rtn;
			pEnumSymbol->get_hasAssignmentOperator(&rtn);
			Enum.Property.hasAssignment = rtn;
			pEnumSymbol->get_hasCastOperator(&rtn);
			Enum.Property.hasCastOperator = rtn;
			pEnumSymbol->get_hasNestedTypes(&rtn);
			Enum.Property.hasNested = rtn;
			pEnumSymbol->get_nested(&rtn);
			Enum.Property.IsNested = rtn;
			pEnumSymbol->get_overloadedOperator(&rtn);
			Enum.Property.IsOverloaded = rtn;
			pEnumSymbol->get_packed(&rtn);
			Enum.Property.IsPacked = rtn;
			pEnumSymbol->get_scoped(&rtn);
			Enum.Property.IsScoped = rtn;
			pEnumSymbol->get_unalignedType(&rtn);
			Enum.Property.IsUnalign = rtn;
			pEnumSymbol->get_volatileType(&rtn);
			Enum.Property.IsVolatile = rtn;

			cbEnumProc(Enum);
			if (!loc_cbStatus) {
				(*ppEnumDataStatus)->status[Index] = EnumDatas(pEnumSymbol, loc_cbStatus);
			}
			if (pType) {
				pType->Release();
				pType = nullptr;
			}
			SysFreeString(Enum.Name);
			Enum.Name = nullptr;
			SysFreeString(Enum.Type);
			Enum.Type = nullptr;

			pEnumSymbol->Release();
		}
		Index++;
	}
	pEnumSymbols->Release();

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumTypedefs(IDiaSymbol* pGlobal, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pTypedefSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	TYPEDEF Typedef = { 0 };
	BOOL rtn = FALSE;

	CallBackRegistry::CALLBACK_TYPEDEFS cbTypedefProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pGlobal == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_TYPEDEF, (PVOID*)(&cbTypedefProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pGlobal->findChildren(SymTagTypedef, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	while (pEnumSymbols->Next(1, &pTypedefSymbol, nullptr) == S_OK) {
		if (pTypedefSymbol) {
			Typedef = { 0 };
			pTypedefSymbol->get_name(&Typedef.Name);
			pTypedefSymbol->get_length(&Typedef.Length);
			pTypedefSymbol->get_udtKind((DWORD*)&Typedef.Kind);
			pTypedefSymbol->get_baseType((DWORD*)&Typedef.BaseType);
			pTypedefSymbol->get_type(&pType);
			if (pType) {
				pType->get_symTag((DWORD*)&Typedef.SymTag);
				// get_length 对 typedef 本身总是返回 0，长度只能从目标类型取
				if (Typedef.Length == 0) {
					ULONGLONG typeLen = 0;
					if (pType->get_length(&typeLen) == S_OK) Typedef.Length = typeLen;
				}
			}
			Typedef.Type = GetType(pType);
			pTypedefSymbol->get_constructor(&rtn);
			Typedef.Property.IsConstructor = rtn;
			pTypedefSymbol->get_constType(&rtn);
			Typedef.Property.IsConst = rtn;
			pTypedefSymbol->get_reference(&rtn);
			Typedef.Property.IsReference = rtn;
			pTypedefSymbol->get_hasAssignmentOperator(&rtn);
			Typedef.Property.hasAssignment = rtn;
			pTypedefSymbol->get_hasCastOperator(&rtn);
			Typedef.Property.hasCastOperator = rtn;
			pTypedefSymbol->get_hasNestedTypes(&rtn);
			Typedef.Property.hasNested = rtn;
			pTypedefSymbol->get_nested(&rtn);
			Typedef.Property.IsNested = rtn;
			pTypedefSymbol->get_overloadedOperator(&rtn);
			Typedef.Property.IsOverloaded = rtn;
			pTypedefSymbol->get_packed(&rtn);
			Typedef.Property.IsPacked = rtn;
			pTypedefSymbol->get_scoped(&rtn);
			Typedef.Property.IsScoped = rtn;
			pTypedefSymbol->get_unalignedType(&rtn);
			Typedef.Property.IsUnalign = rtn;
			pTypedefSymbol->get_volatileType(&rtn);
			Typedef.Property.IsVolatile = rtn;

			cbTypedefProc(Typedef);
			if (pType) {
				pType->Release();
				pType = nullptr;
			}
			SysFreeString(Typedef.Name);
			Typedef.Name = nullptr;
			SysFreeString(Typedef.Type);
			Typedef.Type = nullptr;

			pTypedefSymbol->Release();
		}
	}
	pEnumSymbols->Release();

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumDatas(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus) {
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pDataSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	MEMBER_MANAGER MemberManager = { 0 };
	PMEMBER_ITEM pMemberItem = nullptr;
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	LONG Count = 0;
	LONG Index = 0;
	BOOL rtn = FALSE;
	DWORD locType = 0;

	CallBackRegistry::CALLBACK_DATAS cbDataProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_DATA, (PVOID*)(&cbDataProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pScope->findChildren(SymTagData, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	pEnumSymbols->get_Count(&Count);
	if (!Count) {
		pEnumSymbols->Release();
		return PDB_STATUS_SUCCESS;
	}
	MemberManager.Count = Count;
	pMemberItem = (PMEMBER_ITEM)calloc(Count, sizeof(MEMBER_ITEM));
	if (!pMemberItem) {
		pEnumSymbols->Release();
		return PDB_STATUS_MEMORY_ALLOCATE_FAILED;
	}
	while (Index < Count && pEnumSymbols->Next(1, &pDataSymbol, nullptr) == S_OK) {
		if (pDataSymbol) {
			pDataSymbol->get_name(&pMemberItem[Index].Name);
			pDataSymbol->get_type(&pType);
			if(pType) {
				pType->get_symTag((DWORD*)&pMemberItem[Index].SymTag);
				pType->get_length(&pMemberItem[Index].TypeLength);
			}
			pMemberItem[Index].Type = GetType(pType);
			pDataSymbol->get_locationType((DWORD*)&pMemberItem[Index].LocType);
			pDataSymbol->get_access((DWORD*)&pMemberItem[Index].Access);
			pDataSymbol->get_dataKind((DWORD*)&pMemberItem[Index].Kind);
			ZeroMemory(&pMemberItem[Index].Value, sizeof(VARIANT));
			pDataSymbol->get_value(&pMemberItem[Index].Value);
			pDataSymbol->get_offsetInUdt(&pMemberItem[Index].OffsetInUDT);
			pDataSymbol->get_registerId(&pMemberItem[Index].RegisterId);
			pDataSymbol->get_token(&pMemberItem[Index].token);
			pDataSymbol->get_slot(&pMemberItem[Index].Slot);
			pDataSymbol->get_bitPosition(&pMemberItem[Index].BitPosition);
			// 位域：get_length 返回的是位宽而不是字节数，别和 SymAddr.Length 混用
			pDataSymbol->get_length(&pMemberItem[Index].BitSize);
			pSymAddr = &pMemberItem[Index].SymAddr;
			pDataSymbol->get_virtualAddress(&pSymAddr->VA);
			pDataSymbol->get_relativeVirtualAddress(&pSymAddr->RVA);
			pDataSymbol->get_offset(&pSymAddr->Offset);
			pDataSymbol->get_addressSection(&pSymAddr->Section);
			pDataSymbol->get_addressOffset(&pSymAddr->SectionOffset);
			// 注意：这里 get_length 对位域给的是位宽，对普通成员常返回 0，
			// 真正可用的字节长度在 TypeLength（见 PdbParser 的枚举顺序）
			pDataSymbol->get_length(&pSymAddr->Length);
			{
				DWORD locType = 0;
				pDataSymbol->get_locationType(&locType);
				// LocIsBitField 在 cvconst.h 的 LocationType 枚举里等于 6
				pMemberItem[Index].LocIsBitField = (locType == 6) ? TRUE : FALSE;
			}
			pDataSymbol->get_compilerGenerated(&rtn);
			pMemberItem[Index].Property.CompilerGenerated = rtn;
			pDataSymbol->get_constType(&rtn);
			pMemberItem[Index].Property.IsConst = rtn;
			pDataSymbol->get_isAggregated(&rtn);
			pMemberItem[Index].Property.IsAggregated = rtn;
			pDataSymbol->get_isSplitted(&rtn);
			pMemberItem[Index].Property.IsSplitted = rtn;
			pDataSymbol->get_unalignedType(&rtn);
			pMemberItem[Index].Property.IsUnalign = rtn;
			pDataSymbol->get_volatileType(&rtn);
			pMemberItem[Index].Property.IsVolatile = rtn;
			if (pType) {
				pType->Release();
				pType = nullptr;
			}
			pDataSymbol->Release();
			Index++;
		}
	}
	MemberManager.Item = pMemberItem;
	cbDataProc(MemberManager);
	for (Index = 0; Index < Count; Index++) {
		SysFreeString(pMemberItem[Index].Name);
		pMemberItem[Index].Name = nullptr;
		SysFreeString(pMemberItem[Index].Type);
		pMemberItem[Index].Type = nullptr;
		VariantClear(&pMemberItem[Index].Value);
	}
	free(pMemberItem);
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumFunctions(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus, PENUM_FUNC_STATUS_INFO* ppEnumFuncStatus){
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pFunctionSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	LONG Count = 0;
	size_t Index = 0;
	LONG AllocSize = 0;
	HRESULT hResult = S_OK;
	BOOL rtn = FALSE;
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	FUNCTION Function = { 0 };

	CallBackRegistry::CALLBACK_FUNCTIONS cbFunctionsProc = nullptr;
	CallBackRegistry::CALLBACK_STATUS loc_cbStatus1 = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	CallBackRegistry::CALLBACK_STATUS loc_cbStatus2 = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	
	if (ppEnumFuncStatus == nullptr) return PDB_STATUS_INVALID_PARAMETER;
	*ppEnumFuncStatus = nullptr;

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_FUNCTION, (PVOID*)(&cbFunctionsProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pScope->findChildren(SymTagFunction, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}

	pEnumSymbols->get_Count(&Count);
	if (!Count) {
		pEnumSymbols->Release();
		return PDB_STATUS_SUCCESS;
	}
	AllocSize = sizeof(ENUM_FUNC_STATUS_INFO) + GET_OTHER_SIZE(Count, sizeof(STATUS));
	*ppEnumFuncStatus = (PENUM_FUNC_STATUS_INFO)calloc(1, AllocSize);
	if (!*ppEnumFuncStatus) {
		pEnumSymbols->Release();
		return PDB_STATUS_MEMORY_ALLOCATE_FAILED;
	}
	(*ppEnumFuncStatus)->Count = Count;

	Index = 0;
	pSymAddr = &Function.SymAddr;
	while (Index < Count && pEnumSymbols->Next(1, &pFunctionSymbol, nullptr) == S_OK) {
		if (pFunctionSymbol) {
			Function = { 0 };

			pFunctionSymbol->get_name(&Function.Name);
			pFunctionSymbol->get_undecoratedName(&Function.undName);
			pFunctionSymbol->get_token(&Function.Token);
			pFunctionSymbol->get_access((DWORD*)&Function.Access);
			pFunctionSymbol->get_virtualBaseOffset(&Function.VirtualFunctionBaseOffset);

			pFunctionSymbol->get_virtualAddress(&pSymAddr->VA);
			pFunctionSymbol->get_relativeVirtualAddress(&pSymAddr->RVA);
			pFunctionSymbol->get_offset(&pSymAddr->Offset);
			pFunctionSymbol->get_addressSection(&pSymAddr->Section);
			pFunctionSymbol->get_addressOffset(&pSymAddr->SectionOffset);
			pFunctionSymbol->get_length(&pSymAddr->Length);


			pFunctionSymbol->get_type(&pType);
			Function.Type = GetType(pType);

			pFunctionSymbol->get_constType(&rtn);
			Function.Property.IsConst = rtn;
			pFunctionSymbol->get_customCallingConvention(&rtn);
			Function.Property.IsCustomCallingConvention = rtn;
			pFunctionSymbol->get_farReturn(&rtn);
			Function.Property.IsFarReturn = rtn;
			pFunctionSymbol->get_hasEH(&rtn);
			Function.Property.hasEH = rtn;
			pFunctionSymbol->get_hasEHa(&rtn);
			Function.Property.hasEHa = rtn;
			pFunctionSymbol->get_hasInlAsm(&rtn);
			Function.Property.hasInlAsm = rtn;
			pFunctionSymbol->get_hasLongJump(&rtn);
			Function.Property.hasLongJump = rtn;
			pFunctionSymbol->get_hasSecurityChecks(&rtn);
			Function.Property.hasSecurityChecks = rtn;
			pFunctionSymbol->get_hasSEH(&rtn);
			Function.Property.hasSEH = rtn;
			pFunctionSymbol->get_hasSetJump(&rtn);
			Function.Property.hasSetJump = rtn;
			pFunctionSymbol->get_interruptReturn(&rtn);
			Function.Property.InterruptReturn = rtn;
			pFunctionSymbol->get_intro(&rtn);
			Function.Property.Intro = rtn;
			pFunctionSymbol->get_inlSpec(&rtn);
			Function.Property.inlSpec = rtn;
			pFunctionSymbol->get_isNaked(&rtn);
			Function.Property.IsNaked = rtn;
			pFunctionSymbol->get_isStatic(&rtn);
			Function.Property.IsStatic = rtn;
			pFunctionSymbol->get_noInline(&rtn);
			Function.Property.noInline = rtn;
			pFunctionSymbol->get_notReached(&rtn);
			Function.Property.noReached = rtn;
			pFunctionSymbol->get_noReturn(&rtn);
			Function.Property.noReturn = rtn;
			pFunctionSymbol->get_noStackOrdering(&rtn);
			Function.Property.noStackOrdering = rtn;
			pFunctionSymbol->get_optimizedCodeDebugInfo(&rtn);
			Function.Property.optimizedCodeDebugInfo = rtn;
			pFunctionSymbol->get_pure(&rtn);
			Function.Property.IsPure = rtn;
			pFunctionSymbol->get_unalignedType(&rtn);
			Function.Property.IsUnalign = rtn;
			pFunctionSymbol->get_virtual(&rtn);
			Function.Property.IsVirtual = rtn;
			pFunctionSymbol->get_volatileType(&rtn);
			Function.Property.IsVolatile = rtn;


			cbFunctionsProc(Function);
			STATUS s1 = PDB_STATUS_MAX, s2 = PDB_STATUS_MAX;
			if (!loc_cbStatus1) s1 = EnumDatas(pFunctionSymbol, loc_cbStatus1);
			if (!loc_cbStatus2) s2 = EnumFuncDebugs(pFunctionSymbol, loc_cbStatus2);
			(*ppEnumFuncStatus)->status[Index] = (STATUS)PackTwoStatus(s1, s2);
			if (pType) {
				pType->Release();
				pType = nullptr;
			}
			SysFreeString(Function.Type);
			Function.Type = nullptr;
			SysFreeString(Function.undName);
			Function.undName = nullptr;
			SysFreeString(Function.Name);
			Function.Name = nullptr;

			pFunctionSymbol->Release();
		}
		Index++;
	}
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumFuncDebugs(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaEnumSymbols* pEnumStartSymbols = nullptr;
	IDiaEnumSymbols* pEnumEndSymbols = nullptr;
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pFuncDebugStartSymbol = nullptr;
	IDiaSymbol* pFuncDebugEndSymbol = nullptr;
	IDiaSymbol* pFuncDebugSymbol = nullptr;
	LONG Index = 0;
	LONG StartCount = 0;
	LONG EndCount = 0;
	LONG Count = 0;

	BOOL rtn = FALSE;
	PSYMBOL_ADDRESS pSymbolAddress = nullptr;
	PFUNCDEBUG pFuncDebug = nullptr;
	FUNCDEBUG_MANAGER FuncDebugManager = { 0 };

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;
	CallBackRegistry::CALLBACK_FUNCDEBUGS cbFuncDebugProc = nullptr;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_FUNCDEBUG, (PVOID*)(&cbFuncDebugProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pScope->findChildren(SymTagFuncDebugStart, NULL, nsNone, &pEnumStartSymbols) != S_OK || 
		pScope->findChildren(SymTagFuncDebugEnd, NULL, nsNone, &pEnumEndSymbols) != S_OK		) {
		if (pEnumStartSymbols) pEnumStartSymbols->Release();
		if (pEnumEndSymbols) pEnumEndSymbols->Release();
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}
	pEnumStartSymbols->get_Count(&StartCount);
	pEnumEndSymbols->get_Count(&EndCount);
	if (!StartCount && !EndCount) {
		pEnumStartSymbols->Release();
		pEnumEndSymbols->Release();
		return PDB_STATUS_SUCCESS;
	}
	FuncDebugManager.Start = StartCount;
	FuncDebugManager.End = EndCount;
	Count = StartCount + EndCount;
	pFuncDebug = (PFUNCDEBUG)calloc(Count, sizeof(FUNCDEBUG));
	if (pFuncDebug == nullptr) {
		pEnumStartSymbols->Release();
		pEnumEndSymbols->Release();
		return PDB_STATUS_MEMORY_ALLOCATE_FAILED;
	}

	while (Index < Count) {
		pEnumSymbols = (Index < StartCount) ? pEnumStartSymbols: pEnumEndSymbols;
		if (pEnumSymbols->Next(1, &pFuncDebugSymbol, nullptr) == S_OK) {
			if (pFuncDebugSymbol) {
				pSymbolAddress = &pFuncDebug[Index].SymAddr;
				pFuncDebugSymbol->get_locationType((DWORD*)&pFuncDebug[Index].LocType);
				pFuncDebugSymbol->get_offset(&pSymbolAddress->Offset);
				pFuncDebugSymbol->get_relativeVirtualAddress(&pSymbolAddress->RVA);
				pFuncDebugSymbol->get_virtualAddress(&pSymbolAddress->VA);
				pFuncDebugSymbol->get_addressOffset(&pSymbolAddress->SectionOffset);
				pFuncDebugSymbol->get_addressSection(&pSymbolAddress->Section);
				pFuncDebugSymbol->get_customCallingConvention(&rtn);
				pFuncDebug[Index].Property.IsCustomCallingConvention = rtn;
				pFuncDebugSymbol->get_farReturn(&rtn);
				pFuncDebug[Index].Property.IsFarReturn = rtn;
				pFuncDebugSymbol->get_constType(&rtn);
				pFuncDebug[Index].Property.IsConst = rtn;
				pFuncDebugSymbol->get_interruptReturn(&rtn);
				pFuncDebug[Index].Property.InterruptReturn = rtn;
				pFuncDebugSymbol->get_isStatic(&rtn);
				pFuncDebug[Index].Property.IsStatic = rtn;
				pFuncDebugSymbol->get_noInline(&rtn);
				pFuncDebug[Index].Property.noInline = rtn;
				pFuncDebugSymbol->get_noReturn(&rtn);
				pFuncDebug[Index].Property.noReturn = rtn;
				pFuncDebugSymbol->get_notReached(&rtn);
				pFuncDebug[Index].Property.noReached = rtn;
				pFuncDebugSymbol->get_optimizedCodeDebugInfo(&rtn);
				pFuncDebug[Index].Property.optimizedCodeDebugInfo = rtn;
				pFuncDebugSymbol->Release();
			}
		}
		Index++;
	}
	FuncDebugManager.Item = pFuncDebug;
	cbFuncDebugProc(FuncDebugManager);
	free(pFuncDebug);
	pEnumEndSymbols->Release();
	pEnumStartSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumNameSpaces(IDiaSymbol* pScope, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaEnumSymbols* pEnumSymbols = nullptr;
	IDiaSymbol* pNameSpaceSymbol = nullptr;
	IDiaSymbol* pType = nullptr;
	ULONG Index = 0;
	BSTR NameSpace = nullptr;
	TYPEDEF extension = { 0 };
	CallBackRegistry::CALLBACK_NAME_SPACES cbNameSpaceProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pScope == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_NAME_SPACE, (PVOID*)(&cbNameSpaceProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	if (pScope->findChildren(SymTagUsingNamespace, NULL, nsNone, &pEnumSymbols) != S_OK) {
		return PDB_STATUS_DIA_GET_ENUM_SYMBOLS_FAILED;
	}
	while (pEnumSymbols->Next(1, &pNameSpaceSymbol, nullptr) == S_OK) {
		if (pNameSpaceSymbol) {
			pNameSpaceSymbol->get_name(&NameSpace);
			cbNameSpaceProc(Index, NameSpace);
			SysFreeString(NameSpace);
			NameSpace = nullptr;
			Index++;
			pNameSpaceSymbol->Release();
		}
	}
	pEnumSymbols->Release();
	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumSourceFiles(IDiaEnumSourceFiles* pSourceFileTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaSourceFile* pSourceFile = nullptr;
	SOURCEFILE_INFO SourceFileInfo = { 0 };
	CallBackRegistry::CALLBACK_SOURCE_FILES cbSourceFileProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pSourceFileTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_SOURCE_FILE, (PVOID*)(&cbSourceFileProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	pSourceFileTables->Reset();
	while (pSourceFileTables->Next(1, &pSourceFile, nullptr) == S_OK) {
		if (pSourceFile) {
			SourceFileInfo = { 0 };
			pSourceFile->get_fileName(&SourceFileInfo.FileName);
			pSourceFile->get_checksumType((DWORD*)&SourceFileInfo.CheckSumType);
			pSourceFile->get_checksum(64, &SourceFileInfo.CheckSum.Size, (BYTE*)&SourceFileInfo.CheckSum.Value);
			cbSourceFileProc(SourceFileInfo);
			SysFreeString(SourceFileInfo.FileName);
			SourceFileInfo.FileName = nullptr;
			pSourceFile->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumLineNumbers(IDiaEnumLineNumbers* pLineNumberTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaLineNumber* pLineNumber = nullptr;
	LINENUMBER LineNumber = { 0 };
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	BOOL rtn = FALSE;
	ULONG celtFetched = 0;

	CallBackRegistry::CALLBACK_LINE_NUMBERS cbLineNumberProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pLineNumberTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_LINE_NUMBER, (PVOID*)(&cbLineNumberProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	pSymAddr = &LineNumber.SymAddr;
	pLineNumberTables->Reset();
	while (pLineNumberTables->Next(1, &pLineNumber, &celtFetched) == S_OK && celtFetched == 1) {
		if (pLineNumber) {
			IDiaSymbol* pCompiland = nullptr;
			IDiaSourceFile* pSourceFile = nullptr;
			LineNumber = { 0 };
			pLineNumber->get_compiland(&pCompiland);
			if(pCompiland) {
				pCompiland->get_name(&LineNumber.CompilandName);
				pCompiland->Release();
			}
			pLineNumber->get_sourceFile(&pSourceFile);
			if(pSourceFile) {
				PSOURCEFILE_INFO pSourceFileInfo = &LineNumber.SourceFile;
				pSourceFile->get_fileName(&pSourceFileInfo->FileName);
				pSourceFile->get_checksumType((DWORD*)&pSourceFileInfo->CheckSumType);
				pSourceFile->get_checksum(64, &pSourceFileInfo->CheckSum.Size, (BYTE*)&pSourceFileInfo->CheckSum.Value);
				pSourceFile->Release();
			}
			pLineNumber->get_virtualAddress(&pSymAddr->VA);
			pLineNumber->get_relativeVirtualAddress(&pSymAddr->RVA);
			pLineNumber->get_addressSection(&pSymAddr->Section);
			pLineNumber->get_addressOffset(&pSymAddr->SectionOffset);
			pLineNumber->get_length((DWORD*)&pSymAddr->Length);

			pLineNumber->get_lineNumber(&LineNumber.LineStart);
			pLineNumber->get_lineNumberEnd(&LineNumber.LineEnd);
			pLineNumber->get_columnNumber(&LineNumber.ColStart);
			pLineNumber->get_columnNumberEnd(&LineNumber.ColEnd);

			pLineNumber->get_statement(&rtn);
			LineNumber.Property.Statement = rtn;

			cbLineNumberProc(LineNumber);
			SysFreeString(LineNumber.CompilandName);
			LineNumber.CompilandName = nullptr;
			SysFreeString(LineNumber.SourceFile.FileName);
			LineNumber.SourceFile.FileName = nullptr;
			pLineNumber->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumSectionContribs(IDiaEnumSectionContribs* pSectionContribTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaSectionContrib* pSectionContrib = nullptr;
	SECTION_CONTRIB SectionContrib = { 0 };
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	BOOL rtn = FALSE;

	CallBackRegistry::CALLBACK_SECTION_CONTRIBS cbSectionContribProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pSectionContribTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_SECTION_CONTRIB, (PVOID*)(&cbSectionContribProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	pSymAddr = &SectionContrib.SymAddr;
	pSectionContribTables->Reset();
	while (pSectionContribTables->Next(1, &pSectionContrib, nullptr) == S_OK) {
		if (pSectionContrib) {
			IDiaSymbol* pCompiland = nullptr;
			SectionContrib = { 0 };
			pSectionContrib->get_compiland(&pCompiland);
			if (pCompiland) {
				pCompiland->get_name(&SectionContrib.CompilandName);
				pCompiland->Release();
			}
			pSectionContrib->get_virtualAddress(&pSymAddr->VA);
			pSectionContrib->get_relativeVirtualAddress(&pSymAddr->RVA);
			pSectionContrib->get_addressSection(&pSymAddr->Section);
			pSectionContrib->get_addressOffset(&pSymAddr->SectionOffset);
			pSectionContrib->get_length((DWORD*)&pSymAddr->Length);

			pSectionContrib->get_dataCrc(&SectionContrib.DataCrc);
			pSectionContrib->get_relocationsCrc(&SectionContrib.RelocCrc);

			pSectionContrib->get_notPaged(&rtn);
			SectionContrib.Property.notPaged = rtn;
			pSectionContrib->get_code16bit(&rtn);
			SectionContrib.Property.Code16Bit = rtn;
			pSectionContrib->get_code(&rtn);
			SectionContrib.Property.Code = rtn;
			pSectionContrib->get_initializedData(&rtn);
			SectionContrib.Property.InitializedData = rtn;
			pSectionContrib->get_uninitializedData(&rtn);
			SectionContrib.Property.unInitializedData = rtn;
			pSectionContrib->get_remove(&rtn);
			SectionContrib.Property.Remove = rtn;
			pSectionContrib->get_comdat(&rtn);
			SectionContrib.Property.Comdat = rtn;
			pSectionContrib->get_notCached(&rtn);
			SectionContrib.Property.notCached = rtn;
			pSectionContrib->get_share(&rtn);
			SectionContrib.Property.Share = rtn;
			pSectionContrib->get_execute(&rtn);
			SectionContrib.Property.Execute = rtn;
			pSectionContrib->get_read(&rtn);
			SectionContrib.Property.Read = rtn;
			pSectionContrib->get_write(&rtn);
			SectionContrib.Property.Write = rtn;
			cbSectionContribProc(SectionContrib);
			SysFreeString(SectionContrib.CompilandName);
			SectionContrib.CompilandName = nullptr;
			pSectionContrib->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumSegments(IDiaEnumSegments* pSegmentTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaSegment* pSegment = nullptr;
	SEGMENT Segment = { 0 };
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	BOOL rtn = FALSE;

	CallBackRegistry::CALLBACK_SEGMENTS cbSegmentProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pSegmentTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_SEGMENT, (PVOID*)(&cbSegmentProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	pSymAddr = &Segment.SymAddr;
	pSegmentTables->Reset();
	while (pSegmentTables->Next(1, &pSegment, nullptr) == S_OK)	{
		if (pSegment) {
			Segment = { 0 };
			pSegment->get_virtualAddress(&pSymAddr->VA);
			pSegment->get_relativeVirtualAddress(&pSymAddr->RVA);
			pSegment->get_addressSection(&pSymAddr->Section);
			pSegment->get_length((DWORD*)&pSymAddr->Length);
			pSegment->get_offset((DWORD*)&pSymAddr->Offset);

			pSegment->get_frame(&Segment.Frame);

			pSegment->get_read(&rtn);
			Segment.Property.Read = rtn;
			pSegment->get_write(&rtn);
			Segment.Property.Write = rtn;
			pSegment->get_execute(&rtn);
			Segment.Property.Execute = rtn;
			cbSegmentProc(Segment);
			pSegment->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumFrameDatas(IDiaEnumFrameData* pFrameDataTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaFrameData* pFrameData = nullptr;
	FRAME_DATA FrameData = { 0 };
	PSYMBOL_ADDRESS pSymAddr = nullptr;
	BOOL rtn = FALSE;

	CallBackRegistry::CALLBACK_FRAME_DATAS cbFrameDataProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pFrameDataTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_FRAME_DATA, (PVOID*)(&cbFrameDataProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	LONG count = 0;
	LONG index = 0;
	pFrameDataTables->get_Count(&count);

	pSymAddr = &FrameData.SymAddr;
	pFrameDataTables->Reset();
	while (pFrameDataTables->Next(1, &pFrameData, nullptr) == S_OK) {
		
		if (pFrameData) {
			FrameData = { 0 };

			pFrameData->get_virtualAddress(&pSymAddr->VA);
			pFrameData->get_relativeVirtualAddress(&pSymAddr->RVA);
			pFrameData->get_addressSection(&pSymAddr->Section);
			pFrameData->get_addressOffset(&pSymAddr->SectionOffset);

			pFrameData->get_program(&FrameData.Program);
			pFrameData->get_type(&FrameData.Type);

			pFrameData->get_lengthParams(&FrameData.LengthParams);
			pFrameData->get_lengthProlog(&FrameData.LengthProlog);
			pFrameData->get_lengthLocals(&FrameData.LengthLocals);
			pFrameData->get_lengthBlock(&FrameData.LengthBlock);
			pFrameData->get_lengthSavedRegisters(&FrameData.LengthSavedRegisters);
			pFrameData->get_maxStack(&FrameData.MaxStack);

			pFrameData->get_systemExceptionHandling(&rtn);
			FrameData.Property.SystemExceptionHanding = rtn;
			pFrameData->get_cplusplusExceptionHandling(&rtn);
			FrameData.Property.CplusplusExceptionHanding = rtn;
			pFrameData->get_functionStart(&rtn);
			FrameData.Property.FunctionStart = rtn;

			cbFrameDataProc(FrameData);
			SysFreeString(FrameData.Program);
			FrameData.Program = nullptr;
			pFrameData->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

PDB::STATUS PDB::EnumInjectedSources(IDiaEnumInjectedSources* pInjectedSourceTables, CallBackRegistry::CALLBACK_STATUS& cbStatus){
	IDiaInjectedSource* pInjectedSource = nullptr;
	INJECTED_SOURCE InjectedSource = { 0 };

	CallBackRegistry::CALLBACK_INJECTED_SOURCES cbInjectedSourceProc = nullptr;
	cbStatus = CallBackRegistry::CALLBACK_STATUS_SUCCESS;

	if (pInjectedSourceTables == nullptr) return PDB_STATUS_INVALID_PARAMETER;	

	cbStatus = CbReg.GetCallback(CallBackRegistry::CALLBACK_TYPE_INJECTED_SOURCE, (PVOID*)(&cbInjectedSourceProc));
	if (cbStatus != CallBackRegistry::CALLBACK_STATUS_SUCCESS) return PDB_STATUS_CALLBACK_REGISTER_FAILED;

	pInjectedSourceTables->Reset();
	while (pInjectedSourceTables->Next(1, &pInjectedSource, nullptr) == S_OK) {
		if (pInjectedSource) {
			InjectedSource = { 0 };
			pInjectedSource->get_length(&InjectedSource.Length);
			pInjectedSource->get_filename(&InjectedSource.FileName);
			pInjectedSource->get_objectFilename(&InjectedSource.ObjFileName);
			pInjectedSource->get_virtualFilename(&InjectedSource.VirtualFileName);
			pInjectedSource->get_sourceCompression(&InjectedSource.SourceCompression);
			pInjectedSource->get_crc(&InjectedSource.Crc);
			cbInjectedSourceProc(InjectedSource);
			SysFreeString(InjectedSource.FileName);
			InjectedSource.FileName = nullptr;
			SysFreeString(InjectedSource.ObjFileName);
			InjectedSource.ObjFileName = nullptr;
			SysFreeString(InjectedSource.VirtualFileName);
			InjectedSource.VirtualFileName = nullptr;
			pInjectedSource->Release();
		}
	}

	return PDB_STATUS_SUCCESS;
}

BSTR GetType(IDiaSymbol* pSymbol) {
	return GetTypeImpl(pSymbol, 0);
}

static BSTR GetTypeImpl(IDiaSymbol* pSymbol, int depth) {
	if (pSymbol == nullptr) return SysAllocString(L"<null>");
	if (depth > 24)          return SysAllocString(L"<...>"); // 防环/防爆栈

	DWORD symTag = 0;
	if (pSymbol->get_symTag(&symTag) != S_OK) return SysAllocString(L"<unknown>");

	// 获取修饰符 (const / volatile / unaligned)
	BOOL isConst = FALSE, isVolatile = FALSE;
	pSymbol->get_constType(&isConst);
	pSymbol->get_volatileType(&isVolatile);

	std::wstring modifiers;
	if (isConst) modifiers += L"const ";
	if (isVolatile) modifiers += L"volatile ";

	switch (symTag) {
	case SymTagBaseType: {
		DWORD baseType = 0;
		ULONGLONG length = 0;
		pSymbol->get_baseType(&baseType);
		pSymbol->get_length(&length); // 关键：获取实际字节长度

		std::wstring typeName;

		// 针对整型和浮点型，根据 length 进行精确修正
		if (baseType == btInt || baseType == btLong) {
			if (length == 1) typeName = L"signed char";
			else if (length == 2) typeName = L"short";
			else if (length == 4) typeName = L"int";
			else if (length == 8) typeName = L"__int64";
			else typeName = L"<unknown signed int>";
		}
		else if (baseType == btUInt || baseType == btULong) {
			if (length == 1) typeName = L"unsigned char";
			else if (length == 2) typeName = L"unsigned short";
			else if (length == 4) typeName = L"unsigned int";
			else if (length == 8) typeName = L"unsigned __int64"; // 解决你的 ULONGLONG 问题
			else typeName = L"<unknown unsigned int>";
		}
		else if (baseType == btFloat) {
			if (length == 4) typeName = L"float";
			else if (length == 8) typeName = L"double";
			else if (length == 10 || length == 16) typeName = L"long double";
			else typeName = L"<unknown float>";
		}
		else if (baseType == btChar) {
			// MSVC 中 char 默认有符号，但 PDB 有时 length=1 且 baseType=btChar
			typeName = L"char";
		}
		else {
			// 其他类型直接查表
			typeName = SAFE_READARRAY(rgBaseType, baseType);
		}

		std::wstring result = modifiers + typeName;
		return SysAllocString(result.c_str());
	}

	case SymTagPointerType: {
		IDiaSymbol* pTarget = nullptr;
		if (pSymbol->get_type(&pTarget) == S_OK && pTarget) {
			BSTR targetName = GetTypeImpl(pTarget, depth + 1);
			std::wstring s = targetName ? targetName : L"<null>";
			s += L"*";
			SysFreeString(targetName);
			pTarget->Release();
			return SysAllocString(s.c_str());
		}
		return SysAllocString(L"void*");
	}

	case SymTagArrayType: {
		IDiaSymbol* pElem = nullptr;
		DWORD count = 0;
		if (pSymbol->get_type(&pElem) == S_OK && pElem) {
			pSymbol->get_count(&count);
			BSTR elemName = GetTypeImpl(pElem, depth + 1);
			std::wstring s = elemName ? elemName : L"<null>";
			s += L"[" + std::to_wstring(count) + L"]";
			SysFreeString(elemName);
			pElem->Release();
			return SysAllocString(s.c_str());
		}
		return SysAllocString(L"[]");
	}

	case SymTagUDT:
	case SymTagEnum:
	case SymTagTypedef: {
		BSTR name = nullptr;
		if (pSymbol->get_name(&name) == S_OK && name)
			return name;                        // 直接把 DIA 的 BSTR 交出去，调用方释放
		return SysAllocString(L"<UnknownType>");
	}

					  // ---- 函数类型：把 (...) 换成真实参数列表 ----
	case SymTagFunctionType: {
		std::wstring out;

		// 返回值
		IDiaSymbol* pRet = nullptr;
		if (pSymbol->get_type(&pRet) == S_OK && pRet) {
			BSTR r = GetTypeImpl(pRet, depth + 1);
			out = r ? r : L"<null>";
			SysFreeString(r);
			pRet->Release();
		}
		else {
			out = L"<fn>";
		}

		// 调用约定（可选，多数调用方想看到 __stdcall/__cdecl 区分）
		DWORD conv = 0;
		if (pSymbol->get_callingConvention(&conv) == S_OK) {
			static const wchar_t* rgConv[] = {
				L"", L"__cdecl", L"__pascal", L"__fastcall", L"__stdcall",
				L"__thiscall", L"__MCall", L"__cpascall", L"__unknown", L"__vectorcall"
			};
			if (conv < MAXELEMS(rgConv) && rgConv[conv][0])
				out += L" " + std::wstring(rgConv[conv]);
		}

		// 参数：子符号是 SymTagFunctionArgType 包装，需再 get_type 取真实类型
		out += L"(";
		IDiaEnumSymbols* pArgs = nullptr;
		bool first = true;
		if (pSymbol->findChildren(SymTagFunctionArgType, nullptr, nsNone, &pArgs) == S_OK && pArgs) {
			IDiaSymbol* pArgWrap = nullptr;
			while (pArgs->Next(1, &pArgWrap, nullptr) == S_OK && pArgWrap) {
				IDiaSymbol* pArg = nullptr;
				if (pArgWrap->get_type(&pArg) == S_OK && pArg) {
					if (!first) out += L", ";
					BSTR a = GetTypeImpl(pArg, depth + 1);
					out += (a ? a : L"<null>");
					SysFreeString(a);
					pArg->Release();
					first = false;
				}
				pArgWrap->Release();
			}
			pArgs->Release();
		}
		out += L")";
		return SysAllocString(out.c_str());
	}

	case SymTagBaseClass: {
		std::wstring out;

		// 1. 获取访问权限 (public / protected / private)
		DWORD access = 0;
		pSymbol->get_access(&access);
		out += SAFE_READARRAY(rgAccess, access);

		// 2. 检查是否为虚继承 (Virtual Base Class)
		BOOL isVirtual = FALSE;
		if (pSymbol->get_virtual(&isVirtual) == S_OK && isVirtual) {
			out += L"virtual ";
		}

		// 3. 获取真实的基类类型符号
		IDiaSymbol* pBaseType = nullptr;
		if (pSymbol->get_type(&pBaseType) == S_OK && pBaseType) {
			// 递归解析基类类型（可能是 UDT、Enum 等）
			BSTR baseName = GetTypeImpl(pBaseType, depth + 1);
			if (baseName) {
				out += baseName;
				SysFreeString(baseName);
			}
			else {
				out += L"<UnknownBase>";
			}
			pBaseType->Release();
		}
		else {
			out += L"<UnknownBase>";
		}

		return SysAllocString(out.c_str());
	}

						// ---- 虚函数表：展开每个虚槽的签名 ----
	case SymTagVTable: {
		std::wstring out = L"__vftable { ";
		IDiaEnumSymbols* pFuncs = nullptr;
		bool first = true;

		if (pSymbol->findChildren(SymTagFunction, nullptr, nsNone, &pFuncs) == S_OK && pFuncs) {
			IDiaSymbol* pFunc = nullptr;
			while (pFuncs->Next(1, &pFunc, nullptr) == S_OK && pFunc) {
				if (!first) out += L"; ";
				first = false;

				// 1. 检查是否为虚函数 (virtual)
				BOOL isVirtual = FALSE;
				if (pFunc->get_virtual(&isVirtual) == S_OK && isVirtual) {
					out += L"virtual ";
				}

				// 2. 拼接方法名
				BSTR mname = nullptr;
				if (pFunc->get_name(&mname) == S_OK && mname) {
					out += mname;
					SysFreeString(mname);
				}
				else {
					out += L"<unnamed_method>";
				}

				// 3. 获取函数签名 (返回类型与参数列表)
				IDiaSymbol* pFT = nullptr;
				if (pFunc->get_type(&pFT) == S_OK && pFT) {
					out += L": ";
					BSTR sig = GetTypeImpl(pFT, depth + 1);   // 递归走 FunctionType 分支
					out += (sig ? sig : L"<fn>");
					SysFreeString(sig);
					pFT->Release();
				}

				// 4. 检查是否为纯虚函数 (= 0)
				BOOL isPure = FALSE;
				if (pFunc->get_pure(&isPure) == S_OK && isPure) {
					out += L" = 0";
				}

				pFunc->Release();
			}
			pFuncs->Release();
		}
		out += L" }";
		return SysAllocString(out.c_str());
	}

					 // 虚表"形状"占位类型：本身无可枚举成员，给个稳定标记即可
	case SymTagVTableShape: {
		BSTR name = nullptr;
		if (pSymbol->get_name(&name) == S_OK && name) return name;
		return SysAllocString(L"__vtbl*");
	}

	default: {
		std::wstring s = L"<tag:";
		s += SAFE_READARRAY(rgTags, symTag);
		s += L">";
		return SysAllocString(s.c_str());
	}
	}
}

std::wstring FormatMemberItem(PDB::MEMBER_ITEM MemberItem, DWORD Mechine) {
	std::wstringstream ss;
	ss.imbue(std::locale::classic());
	// 1. 输出权限 (Access)
	ss << SAFE_READARRAY(rgAccess, MemberItem.Access) << L" ";

	// 2. 是否只读（Const）
	if (MemberItem.Property.IsConst) {
		ss << L"const ";
	}

	// 3. 输出类型 (Type)
	if (MemberItem.Type) {
		ss << std::wstring(MemberItem.Type, SysStringLen(MemberItem.Type)) << L" ";
	}
	else {
		ss << L"void ";
	}

	// 4. 输出变量名 (Name)
	if (MemberItem.Name) {
		ss << std::wstring(MemberItem.Name, SysStringLen(MemberItem.Name));
	}
	else {
		ss << L"<anonymous>";
	}

	// 5. 输出位域长度与位置信息 [:length /* Pos: bitPosition */]
	// 注意：你的结构体中缺少 Length 字段，这里假设你后续会补充，或使用 SymAddr 中的某些字段代替
	// 这里以 LocIsBitField 为例
	if (MemberItem.LocType == LocIsBitField && MemberItem.LocIsBitField) {
		// 假设结构体补充了 DWORD Length;
		// ss << L":" << MemberItem.Length; 
		ss << L":" << MemberItem.BitSize << L" /* Pos: " << MemberItem.BitPosition << L" */;";
		return ss.str();
	}

	ss << L"; ";

	// 6. 输出地址信息 (RVA / Section:Offset / Register 等)
	// 使用 std::setw 进行简单的对齐，让注释部分看起来更整齐
	ss << std::left << std::setw(10) << L" // ";

	switch (MemberItem.LocType) {
	case LocIsStatic:
	case LocIsTLS:
		// 格式：RVA [Section:Offset]
		ss << std::hex
			<< std::uppercase << std::setw(8) << std::setfill(L'0')
			<< MemberItem.SymAddr.RVA
			<< L" [" << MemberItem.SymAddr.Section << L":"
			<< std::uppercase << std::setw(8) << std::setfill(L'0')
			<< MemberItem.SymAddr.Offset << std::dec << L"]";
		break;

	case LocIsRegRel:
		ss << L"RegRel[" << SzNameC7Reg(MemberItem.RegisterId, Mechine) << L"+"
			<< std::hex << (LONG)MemberItem.SymAddr.Offset << std::dec << L"h]";
		break;

	case LocIsThisRel:
		ss << L"ThisRel[+" << (LONG)MemberItem.SymAddr.Offset << L"]";
		break;

	case LocIsEnregistered:
		ss << L"Reg[" << SzNameC7Reg(MemberItem.RegisterId, Mechine) << L"]";
		break;

	case LocIsConstant:
		ss << L"Constant[";
		switch (MemberItem.Value.vt) {
		case VT_I4:   ss << MemberItem.Value.lVal; break;
		case VT_UI4:  ss << MemberItem.Value.ulVal; break;
		case VT_I8:   ss << MemberItem.Value.llVal; break; // 64位有符号
		case VT_UI8:  ss << MemberItem.Value.ullVal; break;// 64位无符号
		case VT_R8:   ss << MemberItem.Value.dblVal; break;// 双精度浮点
		case VT_BOOL: ss << (MemberItem.Value.boolVal ? L"true" : L"false"); break;
		case VT_BSTR: // 字符串常量
			ss << L"\"" << std::wstring(MemberItem.Value.bstrVal, SysStringLen(MemberItem.Value.bstrVal)) << L"\"";
			break;
		default:
			ss << L"<Unknown VT: " << MemberItem.Value.vt << L">";
			break;
		}
		ss << L"]";
		break;

	case LocIsNull:
		ss << L"Null";
		break;

	default:
		ss << L"LocType_" << MemberItem.LocType;
		break;
	}

	return ss.str();
}

