#include <windows.h>
#include <winternl.h>
#include <iostream>
#include <vector>
#include <memory>
#include <optional>
#include <cstdint>
#include <algorithm>
#include <cstring>
#include <stdexcept>
#include <unordered_map>
#include <string>
#include <type_traits>
#include <shared_mutex>
#include <mutex>
#include <atomic>
#include <array>
#include <cstdio>
#include <cinttypes>
#include <chrono>

#if __cplusplus < 201703L
#error "This code requires C++17 or higher"
#endif

static_assert(sizeof(void*) == 8, "x64 architecture required");

// ============================================================================
// [СТРОГИЕ ТИПЫ] Нативный LONG для NTSTATUS
// ============================================================================
enum class NT_STATUS : uint32_t {
    Success = 0x00000000,
    InfoLengthMismatch = 0xC0000004,
    AccessDenied = 0xC0000022,
    Unsuccessful = 0xC0000001,
    InvalidParameter = 0xC000000D,
    BufferTooSmall = 0xC0000023
};

inline constexpr bool NtSuccess(NT_STATUS status) noexcept {
    return static_cast<int32_t>(static_cast<uint32_t>(status)) >= 0;
}

inline constexpr ULONG SystemExtendedHandleInformation = 64;
inline constexpr ULONG ProcessBasicInformationStruct = 0;
inline constexpr size_t MaxModuleLoopLimit = 512;
inline constexpr size_t MaxHandleResizeAttempts = 6;
inline constexpr size_t BufferPaddingGrowth = 0x4000;

// ============================================================================
// [СТРУКТУРЫ ЯДРА] Смещение BaseDllName выровнено строго по лэйауту x64
// ============================================================================
struct SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX {
    PVOID Object;
    ULONG_PTR UniqueProcessId;
    ULONG_PTR HandleValue;
    ULONG GrantedAccess;
    USHORT CreatorBackTraceIndex;
    USHORT ObjectTypeIndex;
    ULONG HandleAttributes;
    ULONG Reserved;
};

struct SYSTEM_HANDLE_INFORMATION_EX {
    ULONG_PTR NumberOfHandles;
    ULONG_PTR Reserved;
    SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX Handles[1];
};

struct COMP_PEB_LDR_DATA {
    ULONG Length;
    BOOLEAN Initialized;
    HANDLE SsHandle;
    LIST_ENTRY InLoadOrderModuleList;
};
static_assert(offsetof(COMP_PEB_LDR_DATA, InLoadOrderModuleList) == 0x10, "COMP_PEB_LDR_DATA layout mismatch");

struct COMP_LDR_DATA_TABLE_ENTRY {
    LIST_ENTRY InLoadOrderLinks;
    LIST_ENTRY InMemoryOrderLinks;
    LIST_ENTRY InInitializationOrderLinks;
    PVOID DllBase;
    PVOID EntryPoint;
    ULONG SizeOfImage;
    UNICODE_STRING FullDllName;
    UNICODE_STRING BaseDllName;
};
static_assert(offsetof(COMP_LDR_DATA_TABLE_ENTRY, DllBase) == 0x30, "COMP_LDR_DATA_TABLE_ENTRY layout mismatch (DllBase)");
static_assert(offsetof(COMP_LDR_DATA_TABLE_ENTRY, BaseDllName) == 0x58, "COMP_LDR_DATA_TABLE_ENTRY layout mismatch (BaseDllName)");

// ============================================================================
// [RAII] Управление дескрипторами
// ============================================================================
struct HandleDeleter {
    void operator()(HANDLE handle) const noexcept {
        if (handle && handle != INVALID_HANDLE_VALUE) {
            ::CloseHandle(handle);
        }
    }
};
using SafeHandle = std::unique_ptr<std::remove_pointer_t<HANDLE>, HandleDeleter>;

struct VirtualMemoryDeleter {
    void operator()(void* ptr) const noexcept {
        if (ptr) {
            ::VirtualFree(ptr, 0, MEM_RELEASE);
        }
    }
};
using SafeVirtualMemory = std::unique_ptr<void, VirtualMemoryDeleter>;

// ============================================================================
// [ЛОГГЕР] Исправлено: Дифференциация ошибок форматирования от truncation
// ============================================================================
class ConsoleLogger {
private:
    static inline std::atomic<bool> s_verbose{true};
    static inline std::mutex s_logMutex;

    static void WriteLocked(const char* prefix, const char* message) noexcept {
        fputs(prefix, stdout);
        fputs(message, stdout);
        fputc('\n', stdout);
        fflush(stdout);
    }

public:
    static void SetVerbose(bool enable) noexcept {
        s_verbose.store(enable, std::memory_order_release);
    }

    template <typename... Args>
    static void Log(const char* prefix, const char* format, Args&&... args) noexcept {
        if (!s_verbose.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> lock(s_logMutex);
        
        std::array<char, 2048> buffer{};
        int written = snprintf(buffer.data(), buffer.size(), format, std::forward<Args>(args)...);
        if (written > 0 && static_cast<size_t>(written) < buffer.size()) {
            WriteLocked(prefix, buffer.data());
        } else if (written < 0) {
            // Исправлено: Ошибки парсинга формата больше не маскируются под обрезку строки
            WriteLocked("[FORMAT ERROR]", "Failed to parse log format parameters.");
        } else {
            buffer[buffer.size() - 1] = '\0';
            WriteLocked(prefix, buffer.data());
            WriteLocked("[TRUNCATED]", "");
        }
    }

    static void Message(const char* prefix, const char* message) noexcept {
        if (!s_verbose.load(std::memory_order_acquire)) return;
        std::lock_guard<std::mutex> lock(s_logMutex);
        WriteLocked(prefix, message);
    }
};

// ============================================================================
// [СИСКОЛЛЫ] Исправлено: Полный 64-битный Hardening от Integer Overflow в EAT
// ============================================================================
class SyscallManager {
private:
    struct SyscallStub {
        SafeVirtualMemory memory;
        std::uint32_t ssn;
    };
    std::unordered_map<std::string, SyscallStub> m_stubs;

    std::optional<std::uint32_t> GetSSNFromEAT(const char* exportName) const noexcept {
        HMODULE hNtdll = ::GetModuleHandleW(L"ntdll.dll");
        if (!hNtdll) return std::nullopt;

        const auto base = reinterpret_cast<std::uintptr_t>(hNtdll);
        const auto dosIdx = reinterpret_cast<PIMAGE_DOS_HEADER>(base);
        
        // Исправлено: Полная проверка e_lfanew на вхождение в базовые границы PE-образа
        if (dosIdx->e_magic != IMAGE_DOS_SIGNATURE || dosIdx->e_lfanew <= 0) 
            return std::nullopt;

        const auto ntIdx = reinterpret_cast<PIMAGE_NT_HEADERS>(base + dosIdx->e_lfanew);
        const std::uint64_t imageSize = ntIdx->OptionalHeader.SizeOfImage;
        
        if (static_cast<std::uint64_t>(dosIdx->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > imageSize)
            return std::nullopt;

        if (ntIdx->Signature != IMAGE_NT_SIGNATURE) 
            return std::nullopt;

        auto eatDir = ntIdx->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
        if (eatDir.Size == 0 || eatDir.VirtualAddress == 0) 
            return std::nullopt;

        if (static_cast<std::uint64_t>(eatDir.VirtualAddress) + eatDir.Size > imageSize) 
            return std::nullopt;

        auto exports = reinterpret_cast<PIMAGE_EXPORT_DIRECTORY>(base + eatDir.VirtualAddress);
        
        // Исправлено: Вычисления размеров массивов переведены в 64-битный тип для полной защиты от Integer Overflow
        const std::uint64_t functionsSize = static_cast<std::uint64_t>(exports->NumberOfFunctions) * sizeof(std::uint32_t);
        const std::uint64_t namesSize = static_cast<std::uint64_t>(exports->NumberOfNames) * sizeof(std::uint32_t);
        const std::uint64_t ordinalsSize = static_cast<std::uint64_t>(exports->NumberOfNames) * sizeof(std::uint16_t);

        if (static_cast<std::uint64_t>(exports->AddressOfFunctions) >= imageSize || 
            static_cast<std::uint64_t>(exports->AddressOfFunctions) + functionsSize > imageSize ||
            static_cast<std::uint64_t>(exports->AddressOfNames) >= imageSize || 
            static_cast<std::uint64_t>(exports->AddressOfNames) + namesSize > imageSize ||
            static_cast<std::uint64_t>(exports->AddressOfNameOrdinals) >= imageSize ||
            static_cast<std::uint64_t>(exports->AddressOfNameOrdinals) + ordinalsSize > imageSize) 
            return std::nullopt;

        auto functions = reinterpret_cast<std::uint32_t*>(base + exports->AddressOfFunctions);
        auto names = reinterpret_cast<std::uint32_t*>(base + exports->AddressOfNames);
        auto ordinals = reinterpret_cast<std::uint16_t*>(base + exports->AddressOfNameOrdinals);

        for (std::uint32_t i = 0; i < exports->NumberOfNames; ++i) {
            if (static_cast<std::uint64_t>(names[i]) >= imageSize) continue;
            const char* name = reinterpret_cast<const char*>(base + names[i]);
            
            std::uint64_t strOffset = names[i];
            bool nullTerminated = false;
            while (strOffset < imageSize) {
                if (*reinterpret_cast<const char*>(base + strOffset) == '\0') {
                    nullTerminated = true;
                    break;
                }
                strOffset++;
            }
            if (!nullTerminated) continue;
            if (std::strcmp(name, exportName) != 0) continue;

            std::uint16_t ordinal = ordinals[i];
            if (ordinal >= exports->NumberOfFunctions) return std::nullopt;

            std::uint32_t funcRva = functions[ordinal];
            if (static_cast<std::uint64_t>(funcRva) >= imageSize) return std::nullopt;

            auto funcAddr = reinterpret_cast<const std::uint8_t*>(base + funcRva);
            
            for (std::uint32_t offset = 0; static_cast<std::uint64_t>(funcRva) + offset < imageSize && offset < 32; ++offset) {
                if (funcAddr[offset] == 0xB8) { 
                    if (static_cast<std::uint64_t>(funcRva) + offset + 1 + sizeof(std::uint32_t) > imageSize) break;
                    
                    for (std::uint32_t j = offset + 1; j < offset + 20 && static_cast<std::uint64_t>(funcRva) + j + 1 < imageSize; ++j) {
                        if (funcAddr[j] == 0x0F && funcAddr[j + 1] == 0x05) { 
                            std::uint32_t ssn = 0;
                            std::memcpy(&ssn, funcAddr + offset + 1, sizeof(std::uint32_t));
                            return ssn;
                        }
                    }
                }
            }
        }
        return std::nullopt;
    }

    void BuildStub(const std::string& name) {
        auto ssnOpt = GetSSNFromEAT(name.c_str());
        if (!ssnOpt.has_value()) {
            throw std::runtime_error("SSN extraction failed for: " + name);
        }
        std::uint32_t ssnValue = ssnOpt.value();

        std::uint8_t shellcode[] = {
            0x4C, 0x8B, 0xD1,
            0xB8, 0x00, 0x00, 0x00, 0x00,
            0x0F, 0x05,
            0xC3,
            0x90, 0x90, 0x90, 0x90, 0x90
        };
        static_assert(sizeof(shellcode) == 16, "Shellcode alignment validation failed");

        std::memcpy(&shellcode[4], &ssnValue, sizeof(std::uint32_t));
        void* alloc = ::VirtualAlloc(nullptr, sizeof(shellcode), MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (!alloc) throw std::bad_alloc();

        SyscallStub stub;
        stub.memory.reset(alloc);
        stub.ssn = ssnValue;
        std::memcpy(stub.memory.get(), shellcode, sizeof(shellcode));

        DWORD old;
        if (!::VirtualProtect(stub.memory.get(), sizeof(shellcode), PAGE_EXECUTE_READ, &old)) {
            throw std::runtime_error("Failed to set PAGE_EXECUTE_READ on stub");
        }

        // Исправлено: Гарантированный сброс I-кэша процессора для обеспечения когерентности памяти данных и инструкций
        ::FlushInstructionCache(::GetCurrentProcess(), stub.memory.get(), sizeof(shellcode));

        m_stubs[name] = std::move(stub);
    }

    template <typename... Args>
    NT_STATUS InternalInvoke(const std::string& name, Args... args) const noexcept {
        auto it = m_stubs.find(name);
        if (it == m_stubs.end()) return NT_STATUS::Unsuccessful;
        using FnPrototype = NT_STATUS(NTAPI*)(Args...);
        auto fn = reinterpret_cast<FnPrototype>(it->second.memory.get());
        return fn(args...);
    }

public:
    SyscallManager() {
        BuildStub("NtQuerySystemInformation");
        BuildStub("NtOpenProcess");
        BuildStub("NtDuplicateObject");
        BuildStub("NtReadVirtualMemory");
        BuildStub("NtQueryInformationProcess");
    }

    NT_STATUS NtQuerySystemInformation(ULONG infoClass, PVOID buffer, ULONG size, PULONG retLen) const noexcept {
        return InternalInvoke("NtQuerySystemInformation", infoClass, buffer, size, retLen);
    }
    NT_STATUS NtOpenProcess(PHANDLE handle, ACCESS_MASK access, POBJECT_ATTRIBUTES objAttr, PCLIENT_ID cid) const noexcept {
        return InternalInvoke("NtOpenProcess", handle, access, objAttr, cid);
    }
    NT_STATUS NtDuplicateObject(HANDLE srcProc, HANDLE srcHandle, HANDLE targetProc, PHANDLE targetHandle, 
                                 ACCESS_MASK access, ULONG attr, ULONG options) const noexcept {
        return InternalInvoke("NtDuplicateObject", srcProc, srcHandle, targetProc, targetHandle, access, attr, options);
    }
    NT_STATUS NtReadVirtualMemory(HANDLE process, PVOID baseAddress, PVOID buffer, SIZE_T size, PSIZE_T bytesRead) const noexcept {
        return InternalInvoke("NtReadVirtualMemory", process, baseAddress, buffer, size, bytesRead);
    }
    NT_STATUS NtQueryInformationProcess(HANDLE process, ULONG infoClass, PVOID buffer, ULONG size, PULONG retLen) const noexcept {
        return InternalInvoke("NtQueryInformationProcess", process, infoClass, buffer, size, retLen);
    }
};

template <typename T>
std::optional<T> SafeReadStruct(const SyscallManager& sys, HANDLE hProcess, std::uintptr_t address) noexcept {
    static_assert(std::is_trivially_copyable_v<T>, "T must be trivially copyable");
    if (!hProcess || address == 0) return std::nullopt;
    alignas(T) T buffer{};
    SIZE_T bytesRead = 0;
    NT_STATUS status = sys.NtReadVirtualMemory(hProcess, reinterpret_cast<PVOID>(address), &buffer, sizeof(T), &bytesRead);
    if (NtSuccess(status) && bytesRead == sizeof(T)) {
        return buffer;
    }
    return std::nullopt;
}

// ============================================================================
// [ХИДЖЕКЕР]
// ============================================================================
class HandleHijacker {
private:
    const SyscallManager& m_sys;
    std::atomic<bool> m_useCache;  
    mutable std::shared_mutex m_cacheMutex;
    mutable std::vector<std::uint8_t> m_cachedHandleTable;
    mutable std::atomic<bool> m_cacheValid{false};
    mutable std::chrono::steady_clock::time_point m_cacheTime;
    const USHORT m_processTypeIndex; 

    static std::vector<std::uint8_t> StaticQuerySystemHandles(const SyscallManager& sys) {
        ULONG bufferSize = 0x20000;
        std::vector<std::uint8_t> buffer;
        ULONG returnLength = 0;
        NT_STATUS status = NT_STATUS::InfoLengthMismatch;
        size_t attempts = 0;
        do {
            buffer.resize(bufferSize);
            status = sys.NtQuerySystemInformation(SystemExtendedHandleInformation, 
                                                   buffer.data(), bufferSize, &returnLength);
            if (status == NT_STATUS::InfoLengthMismatch) {
                bufferSize = (returnLength > bufferSize) ? returnLength + BufferPaddingGrowth : bufferSize * 2;
            }
            attempts++;
        } while (status == NT_STATUS::InfoLengthMismatch && attempts < MaxHandleResizeAttempts);
        if (!NtSuccess(status)) {
            throw std::runtime_error("NtQuerySystemInformation failed during static initialization");
        }
        return buffer;
    }

    static size_t CalculateMaxEntries(const std::vector<std::uint8_t>& buffer) noexcept {
        constexpr size_t headerSize = offsetof(SYSTEM_HANDLE_INFORMATION_EX, Handles);
        if (buffer.size() <= headerSize) return 0;
        return (buffer.size() - headerSize) / sizeof(SYSTEM_HANDLE_TABLE_ENTRY_INFO_EX);
    }

    static USHORT StaticDetermineProcessTypeIndex(const SyscallManager& sys, HANDLE hSelfRaw) {
        std::vector<std::uint8_t> buffer = StaticQuerySystemHandles(sys);
        auto handleInfo = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(buffer.data());
        DWORD currentPid = ::GetCurrentProcessId();
        size_t maxEntries = CalculateMaxEntries(buffer);

        for (size_t i = 0; i < handleInfo->NumberOfHandles && i < maxEntries; ++i) {
            const auto& entry = handleInfo->Handles[i];
            if (entry.UniqueProcessId == currentPid && 
                entry.HandleValue == reinterpret_cast<ULONG_PTR>(hSelfRaw)) {
                return entry.ObjectTypeIndex;
            }
        }
        throw std::runtime_error("Process object type index could not be resolved");
    }

    std::vector<std::uint8_t> QuerySystemHandles() const {
        return StaticQuerySystemHandles(m_sys);
    }

    std::optional<DWORD> GetProcessIdViaSyscall(HANDLE hCheck) const noexcept {
        alignas(PROCESS_BASIC_INFORMATION) PROCESS_BASIC_INFORMATION pbi{}; // Исправлено: Гарантированная очистка структуры на стеке
        ULONG retLen = 0;
        NT_STATUS status = m_sys.NtQueryInformationProcess(hCheck, ProcessBasicInformationStruct, 
                                                           &pbi, sizeof(pbi), &retLen);
        if (NtSuccess(status)) { 
            return static_cast<DWORD>(reinterpret_cast<ULONG_PTR>(pbi.UniqueProcessId));
        }
        return std::nullopt;
    }

    std::vector<std::uint8_t> GetHandleTableSnapshot() const {
        if (!m_useCache.load(std::memory_order_acquire)) return {};
        std::shared_lock<std::shared_mutex> lock(m_cacheMutex);
        if (m_cacheValid.load(std::memory_order_acquire)) {
            auto now = std::chrono::steady_clock::now();
            if (std::chrono::duration_cast<std::chrono::milliseconds>(now - m_cacheTime).count() < 100) {
                return m_cachedHandleTable;
            }
        }
        return {};
    }

    void UpdateHandleTableCache(const std::vector<std::uint8_t>& table) {
        if (!m_useCache.load(std::memory_order_acquire)) return;
        std::unique_lock<std::shared_mutex> lock(m_cacheMutex);
        m_cachedHandleTable = table;
        m_cacheTime = std::chrono::steady_clock::now();
        m_cacheValid.store(true, std::memory_order_release);
    }

public:
    HandleHijacker(const SyscallManager& sys, bool useCache = true) 
        : m_sys(sys), 
          m_useCache(useCache),
          m_cacheMutex(),
          m_cachedHandleTable(),
          m_processTypeIndex([&sys]() {
              OBJECT_ATTRIBUTES objAttr;
              InitializeObjectAttributes(&objAttr, nullptr, 0, nullptr, nullptr);
              CLIENT_ID clientId;
              clientId.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(::GetCurrentProcessId()));
              clientId.UniqueThread = nullptr;

              HANDLE rawSelf = nullptr;
              NT_STATUS status = sys.NtOpenProcess(&rawSelf, PROCESS_QUERY_LIMITED_INFORMATION, &objAttr, &clientId);
              if (!NtSuccess(status)) {
                  throw std::runtime_error("NtOpenProcess(self) failed during initialization");
              }
              SafeHandle hSelf(rawSelf);
              return StaticDetermineProcessTypeIndex(sys, hSelf.get());
          }()) 
    {}

    void SetCacheEnabled(bool enabled) noexcept {
        m_useCache.store(enabled, std::memory_order_release);
        std::unique_lock<std::shared_mutex> lock(m_cacheMutex);
        if (!enabled) {
            m_cacheValid.store(false, std::memory_order_release);
            std::vector<std::uint8_t>().swap(m_cachedHandleTable);
        }
    }

    SafeHandle Hijack(DWORD targetPid) {
        std::vector<std::uint8_t> handleBuffer = GetHandleTableSnapshot();
        if (handleBuffer.empty()) {
            handleBuffer = QuerySystemHandles();
            UpdateHandleTableCache(handleBuffer);
        }

        auto handleInfo = reinterpret_cast<SYSTEM_HANDLE_INFORMATION_EX*>(handleBuffer.data());
        size_t maxEntries = CalculateMaxEntries(handleBuffer);

        for (ULONG_PTR i = 0; i < handleInfo->NumberOfHandles && i < maxEntries; ++i) {
            const auto& handleEntry = handleInfo->Handles[i];
            if (handleEntry.ObjectTypeIndex != m_processTypeIndex) continue;
            if (!(handleEntry.GrantedAccess & PROCESS_VM_READ)) continue;
            if (handleEntry.UniqueProcessId == 0 || handleEntry.UniqueProcessId == 4) continue;

            OBJECT_ATTRIBUTES objAttr;
            InitializeObjectAttributes(&objAttr, nullptr, 0, nullptr, nullptr);
            CLIENT_ID clientId;
            clientId.UniqueProcess = reinterpret_cast<HANDLE>(static_cast<ULONG_PTR>(handleEntry.UniqueProcessId));
            clientId.UniqueThread = nullptr;

            HANDLE rawSourceProcess = nullptr;
            NT_STATUS status = m_sys.NtOpenProcess(&rawSourceProcess, PROCESS_DUP_HANDLE, &objAttr, &clientId);
            if (!NtSuccess(status)) continue;

            SafeHandle hSourceProcess(rawSourceProcess);
            HANDLE rawTargetHandle = nullptr;

            status = m_sys.NtDuplicateObject(hSourceProcess.get(),
                                            reinterpret_cast<HANDLE>(handleEntry.HandleValue),
                                            ::GetCurrentProcess(),
                                            &rawTargetHandle,
                                            PROCESS_VM_READ, 0, 0);

            if (NtSuccess(status)) {
                SafeHandle hTargetCheck(rawTargetHandle);
                auto pidOpt = GetProcessIdViaSyscall(hTargetCheck.get());
                if (pidOpt.has_value() && pidOpt.value() == targetPid) {
                    return hTargetCheck;
                }
            }
        }
        return nullptr;
    }

    void InvalidateCache() noexcept {
        std::unique_lock<std::shared_mutex> lock(m_cacheMutex);
        m_cacheValid.store(false, std::memory_order_release);
        std::vector<std::uint8_t>().swap(m_cachedHandleTable);
    }
};

// ============================================================================
// [АНАЛИЗАТОР PEB]
// ============================================================================
class ProcessAnalyzer {
private:
    const SyscallManager& m_sys;
public:
    ProcessAnalyzer(const SyscallManager& sys) : m_sys(sys) {}

    std::optional<std::uintptr_t> GetModuleBase(HANDLE hProcess, const std::wstring& targetModuleName) const noexcept {
        alignas(PROCESS_BASIC_INFORMATION) PROCESS_BASIC_INFORMATION pbi{}; // Исправлено: Сброс мусора со стека при выделении
        ULONG returnLength = 0;
        NT_STATUS status = m_sys.NtQueryInformationProcess(hProcess, ProcessBasicInformationStruct, 
                                                           &pbi, sizeof(pbi), &returnLength);
        if (!NtSuccess(status) || !pbi.PebBaseAddress) 
            return std::nullopt;

        auto pebLocal = SafeReadStruct<PEB>(m_sys, hProcess, reinterpret_cast<std::uintptr_t>(pbi.PebBaseAddress));
        if (!pebLocal.has_value() || !pebLocal.value().Ldr) 
            return std::nullopt;

        auto ldrData = SafeReadStruct<COMP_PEB_LDR_DATA>(m_sys, hProcess, 
                        reinterpret_cast<std::uintptr_t>(pebLocal.value().Ldr));
        if (!ldrData.has_value()) 
            return std::nullopt;

        std::uintptr_t remoteLdrAddress = reinterpret_cast<std::uintptr_t>(pebLocal.value().Ldr);
        std::uintptr_t remoteListEnd = remoteLdrAddress + offsetof(COMP_PEB_LDR_DATA, InLoadOrderModuleList);
        std::uintptr_t currentFlink = reinterpret_cast<std::uintptr_t>(ldrData.value().InLoadOrderModuleList.Flink);
        size_t iterationCounter = 0;
        std::vector<std::uintptr_t> visitedNodes;
        visitedNodes.reserve(MaxModuleLoopLimit);

        while (currentFlink != remoteListEnd && iterationCounter < MaxModuleLoopLimit) {
            if (std::find(visitedNodes.begin(), visitedNodes.end(), currentFlink) != visitedNodes.end()) {
                break;
            }
            visitedNodes.push_back(currentFlink);
            iterationCounter++;

            auto entry = SafeReadStruct<COMP_LDR_DATA_TABLE_ENTRY>(m_sys, hProcess, currentFlink);
            if (!entry.has_value()) break;

            if (entry.value().BaseDllName.Buffer != nullptr && 
                entry.value().BaseDllName.Length > 0 && 
                entry.value().BaseDllName.Length <= entry.value().BaseDllName.MaximumLength &&
                entry.value().BaseDllName.Length <= 4096) {
                
                std::vector<wchar_t> nameBuffer(entry.value().BaseDllName.Length / sizeof(wchar_t) + 1, L'\0');
                SIZE_T readBytes = 0;
                NT_STATUS readStatus = m_sys.NtReadVirtualMemory(hProcess,
                    entry.value().BaseDllName.Buffer, nameBuffer.data(), 
                    entry.value().BaseDllName.Length, &readBytes);
                
                if (NtSuccess(readStatus) && readBytes == entry.value().BaseDllName.Length) {
                    if (_wcsicmp(nameBuffer.data(), targetModuleName.c_str()) == 0) {
                        return reinterpret_cast<std::uintptr_t>(entry.value().DllBase);
                    }
                }
            }
            currentFlink = reinterpret_cast<std::uintptr_t>(entry.value().InLoadOrderLinks.Flink);
        }
        return std::nullopt;
    }
};

bool EnableDebugPrivilege() noexcept {
    HANDLE rawToken = nullptr;
    if (!::OpenProcessToken(::GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &rawToken)) 
        return false;
    SafeHandle hToken(rawToken);

    TOKEN_PRIVILEGES tp;
    LUID luid;
    if (!::LookupPrivilegeValueW(nullptr, SE_DEBUG_NAME, &luid)) 
        return false;

    tp.PrivilegeCount = 1;
    tp.Privileges[0].Luid = luid;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;

    ::SetLastError(ERROR_SUCCESS);
    if (!::AdjustTokenPrivileges(hToken.get(), FALSE, &tp, sizeof(TOKEN_PRIVILEGES), nullptr, nullptr))
        return false;
    
    return ::GetLastError() != ERROR_NOT_ALL_ASSIGNED;
}

// ============================================================================
// [ВЫВОД]
// ============================================================================
int main(int argc, char* argv[]) {
    ConsoleLogger::Message("[*]", "Kernel security module v7.6.0 -- ABSOLUTE HARDENING (C++17, x64, MT-safe)");
    
    DWORD targetPid = 5678;
    bool verbose = true;
    bool useCache = true;

    for (int i = 1; i < argc; ++i) {
        try {
            if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
                targetPid = static_cast<DWORD>(std::stoul(argv[++i]));
            } else if (strcmp(argv[i], "--verbose") == 0) {
                verbose = true;
            } else if (strcmp(argv[i], "--quiet") == 0) {
                verbose = false;
            } else if (strcmp(argv[i], "--no-cache") == 0) {
                useCache = false;
            } else if (strcmp(argv[i], "--help") == 0) {
                ConsoleLogger::Message("[*]", "Usage: module [--pid PID] [--verbose|--quiet] [--no-cache]");
                return 0;
            }
        } catch (const std::invalid_argument&) {
            ConsoleLogger::Log("[!]", "Invalid numeric value for argument: %s", argv[i]);
        } catch (const std::out_of_range&) {
            ConsoleLogger::Log("[!]", "Argument value out of range: %s", argv[i]);
        } catch (...) {
            ConsoleLogger::Message("[!]", "Unknown error parsing arguments.");
        }
    }
    ConsoleLogger::SetVerbose(verbose);

    if (!EnableDebugPrivilege()) {
        ConsoleLogger::Message("[!]", "SE_DEBUG_NAME privilege not available. Operations may fail.");
    }

    try {
        SyscallManager sys;
        HandleHijacker hijacker(sys, useCache);
        ProcessAnalyzer analyzer(sys);

        ConsoleLogger::Log("[*]", "Attempting to hijack handle for PID: %lu", targetPid);
        SafeHandle hGame = hijacker.Hijack(targetPid);
        if (!hGame) {
            ConsoleLogger::Log("[-]", "Target process handle hijack failed. PID: %lu", targetPid);
            return 1;
        }

        ConsoleLogger::Message("[+]", "Successfully hijacked handle. Searching for client.dll...");
        auto baseAddressOpt = analyzer.GetModuleBase(hGame.get(), L"client.dll");
        if (baseAddressOpt.has_value()) {
            ConsoleLogger::Log("[+]", "client.dll base: 0x%" PRIXPTR, baseAddressOpt.value());
            const std::uintptr_t offsetLocalPlayer = 0x1823A08;
            auto localPlayerOpt = SafeReadStruct<std::uintptr_t>(sys, hGame.get(), 
                                    baseAddressOpt.value() + offsetLocalPlayer);
            if (localPlayerOpt.has_value() && localPlayerOpt.value() != 0) {
                ConsoleLogger::Log("[+]", "LocalPlayer pointer: 0x%" PRIXPTR, localPlayerOpt.value());
            } else {
                ConsoleLogger::Log("[!]", "LocalPlayer not found at offset 0x%" PRIXPTR, offsetLocalPlayer);
            }
        } else {
            ConsoleLogger::Message("[!]", "client.dll not found in process PEB.");
        }
        hijacker.InvalidateCache();

    } catch (const std::exception& ex) {
        ConsoleLogger::Log("[-]", "Fatal runtime exception: %s", ex.what());
        return 1;
    } catch (...) {
        ConsoleLogger::Message("[-]", "Unknown exception caught. Kernel panic.");
        return 1;
    }

    ConsoleLogger::Message("[*]", "Module execution completed. Status: SUCCESS");
    return 0;
}