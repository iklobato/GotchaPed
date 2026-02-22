#define WIN32_LEAN_AND_MEAN
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

#include "memorymodule.h"

#define IMAGE_SIZEOF_BASE_RELOCATION (sizeof(IMAGE_BASE_RELOCATION))

typedef void *HCUSTOMMODULE;
typedef BOOL(WINAPI *DllEntryProc)(HINSTANCE, DWORD, LPVOID);

struct MEMORYMODULE {
    PIMAGE_NT_HEADERS headers;
    unsigned char *codeBase;
    HCUSTOMMODULE *modules;
    int numModules;
    BOOL initialized;
    BOOL isDLL;
    DWORD pageSize;
};
typedef struct MEMORYMODULE MEMORYMODULE, *PMEMORYMODULE;

struct SECTIONFINALIZEDATA {
    LPVOID address;
    LPVOID alignedAddress;
    SIZE_T size;
    DWORD characteristics;
};
typedef struct SECTIONFINALIZEDATA SECTIONFINALIZEDATA, *PSECTIONFINALIZEDATA;

#define GET_HEADER_DICTIONARY(mod, idx) (&(mod)->headers->OptionalHeader.DataDirectory[idx])

static inline uintptr_t AlignValueDown(uintptr_t value, uintptr_t alignment)
{
    return value & ~(alignment - 1);
}

static inline LPVOID AlignAddressDown(LPVOID address, uintptr_t alignment)
{
    return (LPVOID)AlignValueDown((uintptr_t)address, alignment);
}

static inline size_t AlignValueUp(size_t value, size_t alignment)
{
    return (value + alignment - 1) & ~(alignment - 1);
}

static inline void *OffsetPointer(void *base, ptrdiff_t offset)
{
    return (void *)((uintptr_t)base + offset);
}

static const DWORD ProtectionFlags[2][2][2] = {{{PAGE_NOACCESS, PAGE_WRITECOPY}, {PAGE_READONLY, PAGE_READWRITE}},
                                               {{PAGE_EXECUTE, PAGE_EXECUTE_WRITECOPY}, {PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE}}};

static void CopySections(const unsigned char *data, PIMAGE_NT_HEADERS old_headers, PMEMORYMODULE module)
{
    PIMAGE_SECTION_HEADER section;
    unsigned char *code_base;
    int i;

    code_base = module->codeBase;
    section = IMAGE_FIRST_SECTION(module->headers);

    for (i = 0; i < module->headers->FileHeader.NumberOfSections; i++, section++) {
        if (section->SizeOfRawData == 0) {
            DWORD section_size;

            section_size = old_headers->OptionalHeader.SectionAlignment;
            VirtualAlloc(code_base + section->VirtualAddress, section_size, MEM_COMMIT, PAGE_READWRITE);
            memset(code_base + section->VirtualAddress, 0, section_size);
            section->Misc.PhysicalAddress = (DWORD)((uintptr_t)(code_base + section->VirtualAddress) & 0xffffffff);
            continue;
        }

        VirtualAlloc(code_base + section->VirtualAddress, section->SizeOfRawData, MEM_COMMIT, PAGE_READWRITE);
        memcpy(code_base + section->VirtualAddress, data + section->PointerToRawData, section->SizeOfRawData);
        section->Misc.PhysicalAddress = (DWORD)((uintptr_t)(code_base + section->VirtualAddress) & 0xffffffff);
    }
}

static SIZE_T GetRealSectionSize(PMEMORYMODULE module, PIMAGE_SECTION_HEADER section)
{
    DWORD size;

    size = section->SizeOfRawData;
    if (size == 0) {
        if (section->Characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
            size = module->headers->OptionalHeader.SizeOfInitializedData;
        } else if (section->Characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
            size = module->headers->OptionalHeader.SizeOfUninitializedData;
        }
    }
    return (SIZE_T)size;
}

static BOOL FinalizeSection(PMEMORYMODULE module, PSECTIONFINALIZEDATA section_data)
{
    BOOL executable;
    BOOL readable;
    BOOL writeable;
    DWORD protect;
    DWORD old_protect;

    (void)module;

    executable = (section_data->characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;
    readable = (section_data->characteristics & IMAGE_SCN_MEM_READ) != 0;
    writeable = (section_data->characteristics & IMAGE_SCN_MEM_WRITE) != 0;
    protect = ProtectionFlags[executable][readable][writeable];
    if (section_data->characteristics & IMAGE_SCN_MEM_NOT_CACHED)
        protect |= PAGE_NOCACHE;
    VirtualProtect(section_data->address, section_data->size, protect, &old_protect);
    return TRUE;
}

static BOOL FinalizeSections(PMEMORYMODULE module)
{
    PIMAGE_SECTION_HEADER section;
    SECTIONFINALIZEDATA section_data;
    uintptr_t image_offset;
    int i;

    image_offset = 0;
#ifdef _WIN64
    image_offset = (uintptr_t)module->headers->OptionalHeader.ImageBase & (uintptr_t)0xffffffff00000000ULL;
#endif

    section = IMAGE_FIRST_SECTION(module->headers);
    section_data.address = (LPVOID)((uintptr_t)section->Misc.PhysicalAddress | image_offset);
    section_data.alignedAddress = AlignAddressDown(section_data.address, module->pageSize);
    section_data.size = GetRealSectionSize(module, section);
    section_data.characteristics = section->Characteristics;

    for (i = 1; i < module->headers->FileHeader.NumberOfSections; i++) {
        LPVOID section_address;
        LPVOID aligned_address;
        SIZE_T section_size;

        section++;
        section_address = (LPVOID)((uintptr_t)section->Misc.PhysicalAddress | image_offset);
        aligned_address = AlignAddressDown(section_address, module->pageSize);
        section_size = GetRealSectionSize(module, section);

        if (section_data.alignedAddress == aligned_address ||
            (uintptr_t)section_data.address + section_data.size > (uintptr_t)aligned_address) {
            section_data.characteristics = (section_data.characteristics | section->Characteristics) & ~IMAGE_SCN_MEM_DISCARDABLE;
            section_data.size = ((uintptr_t)section_address + section_size) - (uintptr_t)section_data.address;
            continue;
        }

        FinalizeSection(module, &section_data);

        section_data.address = section_address;
        section_data.alignedAddress = aligned_address;
        section_data.size = section_size;
        section_data.characteristics = section->Characteristics;
    }

    FinalizeSection(module, &section_data);
    return TRUE;
}

static void PerformBaseRelocation(PMEMORYMODULE module, ptrdiff_t delta)
{
    PIMAGE_DATA_DIRECTORY reloc_dir;
    PIMAGE_BASE_RELOCATION relocation;
    unsigned char *dest;
    unsigned short *reloc_info;
    DWORD i;

    reloc_dir = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_BASERELOC);
    relocation = (PIMAGE_BASE_RELOCATION)(module->codeBase + reloc_dir->VirtualAddress);

    while (relocation->VirtualAddress > 0) {
        int type;
        int offset;

        dest = module->codeBase + relocation->VirtualAddress;
        reloc_info = (unsigned short *)OffsetPointer(relocation, IMAGE_SIZEOF_BASE_RELOCATION);

        for (i = 0; i < (relocation->SizeOfBlock - IMAGE_SIZEOF_BASE_RELOCATION) / 2; i++, reloc_info++) {
            type = *reloc_info >> 12;
            offset = *reloc_info & 0xfff;

            if (type == IMAGE_REL_BASED_ABSOLUTE)
                continue;

            if (type == IMAGE_REL_BASED_HIGHLOW) {
                DWORD *patch = (DWORD *)(dest + offset);
                *patch += (DWORD)delta;
            }
#ifdef _WIN64
            if (type == IMAGE_REL_BASED_DIR64) {
                ULONGLONG *patch = (ULONGLONG *)(dest + offset);
                *patch += (ULONGLONG)delta;
            }
#endif
        }

        relocation = (PIMAGE_BASE_RELOCATION)OffsetPointer(relocation, relocation->SizeOfBlock);
    }
}

static void BuildImportTable(PMEMORYMODULE module)
{
    PIMAGE_DATA_DIRECTORY import_dir;
    PIMAGE_IMPORT_DESCRIPTOR import_desc;
    HCUSTOMMODULE lib_handle;
    uintptr_t *thunk_ref;
    FARPROC *func_ref;
    HCUSTOMMODULE *tmp;

    import_dir = GET_HEADER_DICTIONARY(module, IMAGE_DIRECTORY_ENTRY_IMPORT);
    import_desc = (PIMAGE_IMPORT_DESCRIPTOR)(module->codeBase + import_dir->VirtualAddress);

    while (import_desc->Name != 0) {
        LPCSTR dll_name;
        DWORD thunk_rva;

        dll_name = (LPCSTR)(module->codeBase + import_desc->Name);
        lib_handle = (HCUSTOMMODULE)LoadLibraryA(dll_name);
        tmp = (HCUSTOMMODULE *)realloc(module->modules, (module->numModules + 1) * sizeof(HCUSTOMMODULE));
        module->modules = tmp;
        module->modules[module->numModules++] = lib_handle;

        thunk_rva = (import_desc->OriginalFirstThunk != 0) ? import_desc->OriginalFirstThunk : import_desc->FirstThunk;
        thunk_ref = (uintptr_t *)(module->codeBase + thunk_rva);
        func_ref = (FARPROC *)(module->codeBase + import_desc->FirstThunk);

        while (*thunk_ref != 0) {
            FARPROC func_addr;

            if (IMAGE_SNAP_BY_ORDINAL(*thunk_ref)) {
                func_addr = GetProcAddress((HMODULE)lib_handle, (LPCSTR)IMAGE_ORDINAL(*thunk_ref));
            } else {
                PIMAGE_IMPORT_BY_NAME import_by_name;

                import_by_name = (PIMAGE_IMPORT_BY_NAME)(module->codeBase + *thunk_ref);
                func_addr = GetProcAddress((HMODULE)lib_handle, (LPCSTR)&import_by_name->Name);
            }
            *func_ref = func_addr;
            thunk_ref++;
            func_ref++;
        }
        import_desc++;
    }
}

HMEMORYMODULE MemoryLoadLibrary(const void *data, size_t size)
{
    PIMAGE_DOS_HEADER dos_header;
    PIMAGE_NT_HEADERS old_headers;
    SYSTEM_INFO system_info;
    unsigned char *code;
    PMEMORYMODULE result;
    size_t aligned_image_size;
    ptrdiff_t location_delta;
    DllEntryProc dll_entry;

    (void)size;

    dos_header = (PIMAGE_DOS_HEADER)data;
    old_headers = (PIMAGE_NT_HEADERS)((const char *)data + dos_header->e_lfanew);
    GetNativeSystemInfo(&system_info);
    aligned_image_size = AlignValueUp(old_headers->OptionalHeader.SizeOfImage, system_info.dwPageSize);
    code = (unsigned char *)VirtualAlloc(NULL, aligned_image_size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    result = (PMEMORYMODULE)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(MEMORYMODULE));

    result->codeBase = code;
    result->isDLL = (old_headers->FileHeader.Characteristics & IMAGE_FILE_DLL) != 0;
    result->pageSize = system_info.dwPageSize;

    memcpy(code, dos_header, old_headers->OptionalHeader.SizeOfHeaders);
    result->headers = (PIMAGE_NT_HEADERS)(code + dos_header->e_lfanew);
    result->headers->OptionalHeader.ImageBase = (uintptr_t)code;

    CopySections((const unsigned char *)data, old_headers, result);
    location_delta = (ptrdiff_t)(result->headers->OptionalHeader.ImageBase - old_headers->OptionalHeader.ImageBase);
    PerformBaseRelocation(result, location_delta);
    BuildImportTable(result);
    FinalizeSections(result);

    if (result->headers->OptionalHeader.AddressOfEntryPoint != 0 && result->isDLL != FALSE) {
        dll_entry = (DllEntryProc)(code + result->headers->OptionalHeader.AddressOfEntryPoint);
        (*dll_entry)((HINSTANCE)code, DLL_PROCESS_ATTACH, NULL);
        result->initialized = TRUE;
    }
    return (HMEMORYMODULE)result;
}

void MemoryFreeLibrary(HMEMORYMODULE module)
{
    PMEMORYMODULE mod;
    DllEntryProc dll_entry;
    int i;

    mod = (PMEMORYMODULE)module;
    if (mod->initialized != FALSE) {
        dll_entry = (DllEntryProc)(mod->codeBase + mod->headers->OptionalHeader.AddressOfEntryPoint);
        (*dll_entry)((HINSTANCE)mod->codeBase, DLL_PROCESS_DETACH, 0);
    }
    for (i = 0; i < mod->numModules; i++) {
        FreeLibrary((HMODULE)mod->modules[i]);
    }
    free(mod->modules);
    VirtualFree(mod->codeBase, 0, MEM_RELEASE);
    HeapFree(GetProcessHeap(), 0, mod);
}
