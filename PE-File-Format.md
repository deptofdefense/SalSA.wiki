# Introduction
The Portable Executable (PE) format is a file format for executables, object code, DLLs, Font files, and others used in 32-bit and 64-bit versions of Windows operating systems. This standard is created by Microsoft and openly available at http://www.microsoft.com/whdc/system/platform/firmware/PECOFF.mspx. For example, PE formatted files include:

- `.exe`
- `.dll`
- `.sys` (driver files)

Now here is the kicker. Even though this specification is spelled out by Microsoft, compilers/linkers chose to ignore some parts of it. To make things even worse, the Microsoft loader doesn't enforce a good portion of this specification and instead makes assumptions if things start getting weird. So even though the spec outlined here says a particular field is supposed to hold a certain value, the compiler/linker or even a malicious actor could put whatever they want in there and the program will likely still run...

# PE File Format Overview

--> **All data C data structures for headers described are specified in `WINNT.H` by Microsoft. Wine has a good copy of this file here: https://source.winehq.org/source/include/winnt.h**

At the start of a PE file we find an MS-DOS executable ("stub"). This makes any PE file a valid MS-DOS executable.

After the DOS-stub, comes the PE header (also called COFF header) that tells on which machine the binary is supposed to run, how many sections are in it, the time it was linked, whether it is an executable or a DLL and so on.

After that, we have an optional header (its actually not optional at all. it is required). This tells us more about how the binary should be loaded: The starting address, the amount of stack to reserve, the size of the data segment, etc.

An interesting part of the optional header is the trailing array of 'data directories'. These directories contain pointers to data in the 'sections'. If, for example, the binary has an export directory, you will find a pointer in the data directory and it will point into one of the sections.

Following these headers we find an array of 'section headers' which describe the sections of the binary that follow. Essentially, the sections' contents is what the Windows OS really needs to execute a program (it is what is actually loaded into memory at runtime), and all the headers and data directory stuff is just there to help the Windows program loader find and parse these sections. The following image is a depiction of the general layout:

```
      +-------------------+  file offset 0
      | DOS-header        |
      +-------------------+
      | PE/COFF-header    |
      +-------------------+
      | optional header   |
      |- - - - - - - - - -|
      |                   |
      | data directories  |
      | array             |
      |                   |
      +-------------------+
      |                   |
      | section headers   |
      | array             |
      |                   |
      +-------------------+
      |                   |
      | section 1         |
      |                   |
      +-------------------+
      |                   |
      | section 2         |
      |                   |
      +-------------------+
      |                   |
      | ...               |
      |                   |
      +-------------------+
      |                   |
      | section n         |
      |                   |
      +-------------------+  end of file
```

The structure above is laid out in detail in the image below with offsets and fields inside each of the headers. Click on the image to view an enlarged version (source: https://en.wikipedia.org/wiki/Portable_Executable).

![PE Structure](/uploads/4357d5544c298f4bc1c5143414a12e08/Portable_Executable_32_bit_Structure_in_SVG_fixed.svg)

# Relative Virtual Addressing

**An important and easily misunderstood concept of the PE file format is relative virtual addressing (RVA)**. Windows uses RVA in order to represent addresses in PE headers. This is because Windows may load an executable into any location in memory. Therefore, specific memory addresses are impractical and impossible because an application never knows which address in memory it will be loaded into. RVA allows for the compiler to generate a virtual address for some data in the applicaion and specify it as an offset relative to a specific section in the file (remember how we talked about sections above? see the images above for a visual depiction). The compiler generates an RVA and then the Windows loader converts that RVA into an actual virtual address at runtime because the loader knows where the application will be loaded into.

When parsing the PE file format, we need to convert these RVAs into file offsets. This is because we are not loading the application into memory for it to be run and are instead parsing the static content inside the application file. So given a RVA, we need to figure out what file offset that RVA points to. Converting an RVA to a file offset requires finding the PE section that contains the RVA. We do this by parsing the section headers for each section, which contain the section's `raw offset` and base RVA to the start of the section. The `raw offset` is the actual file offset to the start of the section in the application file and the base RVA is the RVA assigned by the compiler to specify where in virtual memory the section should be loaded relative to whatever base the Windows OS loader choses. With all this info, we can calculate the raw file offset given an RVA using the following equation: `file_offset = section_raw_offset + (rva - section_base_rva)`. We figure out which section to use by looping through the array of section headers and finding out which section contains our RVA by seeing if `section_base_rva <= rva < (section_base_rva + section_virtual_size)` (`section_virtual_size` is also found by parsing each section header).

This process is implemented in python in the `rva2offset` method of the `PE` class in `pe.py`.

# PE File Format Walk-through

### DOS Header

You recognize a DOS-stub by validating the DOS-header. This header is spelled out in `IMAGE_DOS_HEADER` (`WINNT.H`). The first 2 bytes should be the sequence "MZ". This is the iconic signature that anti-virus products use to locate executable files in memory. The MS-DOS header is not new for the PE file format. It is the same MS-DOS header that has been around since version 2 of the MS-DOS operating system. The main reason for keeping the same structure intact at the beginning of the PE file format is so that, when you attempt to run a Windows NT executable on MS-DOS, you get this message: "This program cannot be run in DOS mode". The MS-DOS header occupies the first 64 bytes of the PE file and the `IMAGE_DOS_HEADER` fields are as follows:

- `e_magic`: Magic number ('MZ' in ASCII)
- `e_cblp`: Bytes on last page of file
- `e_cp`: Pages in file
- `e_crlc`: Relocations
- `e_cparhdr`: Size of header in paragraphs
- `e_minalloc`: Minimum extra paragraphs needed
- `e_maxalloc`: Maximum extra paragraphs needed
- `e_ss`: Initial (relative) SS value
- `e_sp`: Initial SP value
- `e_csum`: Checksum
- `e_ip`: Initial IP value
- `e_cs`: Initial (relative) CS value
- `e_lfarlc`: File address of relocation table
- `e_ovno`: Overlay number
- `e_res[4]`: Reserved words
- `e_oemid`: OEM identifier (for e_oeminfo)
- `e_oeminfo`: OEM information; e_oemid specific
- `e_res2[10]`: Reserved words
- `e_lfanew`: File address of the new exe header

The final field, `e_lfanew`, is a 4-byte offset into the file where the PE file header is located. It is necessary to use this offset to locate the PE header in the file. For PE files in Windows NT, the PE file header occurs soon after the MS-DOS header with only the DOS stub program between them. The standard DOS stub program is generated by the Microsoft linker. Here is the program disassembled:

```nasm
; Using NASM with Intel syntax

; Push CS onto the stack
push cs
; Set DS to CS
pop ds

; set dx to point to our message "This program cannot be run in DOS mode.", 0x0d, 0x0d, 0x0a, '$'
mov dx,message
; when AH = 9, DOS interrupt to write a string
mov ah, 09
; call system call to print string
int 0x21

; terminate the program
mov ax,0x4c01
int 0x21

; string explanation:
; 1) 0x0d is the 'Carriage return' ASCII code.
; 2) 0x0a is the 'Line feed' ASCII code.
; 3) '$' is the string null-terminator in DOS
message db "This program cannot be run in DOS mode.", 0x0d, 0x0d, 0x0a, '$'
```


### PE Header

The PE file header is located by indexing the `e_lfanew` field of the DOS header. The `e_lfanew` field simply gives the offset in the file to the begining of the PE header. This header begins with a 4 byte signature thats reads 'PE' in ASCII. The PE header is called `IMAGE_FILE_HEADER` (`WINNT.H`) and its field are described below:

- `Signature`: The `PE` signature.
- `Machine`: The architecture type of the computer. An image file can only be run on the specified computer or a system that emulates the specified computer. This member can be one of the following values:
  - `IMAGE_FILE_MACHINE_I386`: 0x014c (x86)
  - `IMAGE_FILE_MACHINE_IA64`: 0x0200 (Intel Itanium)
  - `IMAGE_FILE_MACHINE_AMD64`: 0x8664 (x64)
  - **NOTE:** All Windows machines are little endian
- `NumberOfSections`: The number of sections. This indicates the size of the section table, which immediately follows the headers. Note that the Windows loader limits the number of sections to 96.
- `TimeDateStamp`: The low 32 bits of the time stamp of the image. This represents the date and time the image was created by the linker. The value is represented in the number of seconds elapsed since midnight (00:00:00), January 1, 1970, Universal Coordinated Time, according to the system clock.
- `PointerToSymbolTable`: The offset of the symbol table, in bytes, or zero if no PE symbol table exists.
- `NumberOfSymbols`: The number of symbols in the symbol table.
- `SizeOfOptionalHeader`: The size of the optional header, in bytes. This value should be 0 for object files.
- `Characteristics`: The characteristics of the image. This member can be one or more of the following values:
  - `IMAGE_FILE_RELOCS_STRIPPED` (0x0001) - Relocation information was stripped from the file. The file must be loaded at its preferred base address. If   the base address is not available, the loader reports an error.
  - `IMAGE_FILE_EXECUTABLE_IMAGE` (0x0002) - The file is executable (there are no unresolved external references).
  - `IMAGE_FILE_LINE_NUMS_STRIPPED` (0x0004) - PE line numbers were stripped from the file.
  - `IMAGE_FILE_LOCAL_SYMS_STRIPPED` (0x0008) - PE symbol table entries were stripped from file.
  - `IMAGE_FILE_AGGRESIVE_WS_TRIM` (0x0010) - Aggressively trim the working set. This value is obsolete.
  - `IMAGE_FILE_LARGE_ADDRESS_AWARE` (0x0020) - The application can handle addresses larger than 2 GB.
  - `IMAGE_FILE_BYTES_REVERSED_LO` (0x0080) - The bytes of the word are reversed. This flag is obsolete.
  - `IMAGE_FILE_32BIT_MACHINE` (0x0100) - The computer supports 32-bit words.
  - `IMAGE_FILE_DEBUG_STRIPPED` (0x0200) - Debugging information was removed and stored separately in another file.
  - `IMAGE_FILE_REMOVABLE_RUN_FROM_SWAP` (0x0400) - If the image is on removable media, copy it to and run it from the swap file.
  - `IMAGE_FILE_NET_RUN_FROM_SWAP` (0x0800) - If the image is on the network, copy it to and run it from the swap file.
  - `IMAGE_FILE_SYSTEM` (0x1000) - The image is a system file.
  - `IMAGE_FILE_DLL` (0x2000) - The image is a DLL file. While it is an executable file, it cannot be run directly.
  - `IMAGE_FILE_UP_SYSTEM_ONLY` (0x4000) - The file should be run only on a uniprocessor computer.
  - `IMAGE_FILE_BYTES_REVERSED_HI` (0x8000) - The bytes of the word are reversed. This flag is obsolete.


### Optional Header
Immediatly following the file header is the `IMAGE_OPTIONAL_HEADER` (`WINNT.H`) (which, in spite of the name, is always there). It contains
information about how to treat the PE-file exactly. The fields of this struct are described as follows:

- `Magic`: The state of the image file. This member can be one of the following values:
  - `IMAGE_NT_OPTIONAL_HDR32_MAGIC` (x10b) - The file is an executable image.
  - `IMAGE_NT_OPTIONAL_HDR64_MAGIC` (x20b) - The file is an executable image.
  - `IMAGE_ROM_OPTIONAL_HDR_MAGIC` (x107) - The file is a ROM image.
- `MajorLinkerVersion` - The major version number of the linker.
- `MinorLinkerVersion` - The minor version number of the linker.
- `SizeOfCode` - The size of the code section, in bytes, or the sum of all such sections if there are multiple code sections.
- `SizeOfInitializedData` - The size of the initialized data section, in bytes, or the sum of all such sections if there are multiple initialized data sections.
- `SizeOfUninitializedData` - The size of the uninitialized data section, in bytes, or the sum of all such sections if there are multiple uninitialized data sections.
- `AddressOfEntryPoint` - A pointer to the entry point function, relative to the image base address. For executable files, this is the starting address. For device drivers, this is the address of the initialization function. The entry point function is optional for DLLs. When no entry point is present, this member is zero.
- `BaseOfCode` - A pointer to the beginning of the code section, relative to the image base.
- `BaseOfData` - A pointer to the beginning of the data section, relative to the image base.
- `ImageBase` - The preferred address of the first byte of the image when it is loaded in memory. This value is a multiple of 64K bytes. The default value for DLLs is 0x10000000. The default value for applications is 0x00400000, except on Windows CE where it is 0x00010000.
- `SectionAlignment` - The alignment of sections loaded in memory, in bytes. This value must be greater than or equal to the FileAlignment member. The default value is the page size for the system.
- `FileAlignment` - The alignment of the raw data of sections in the image file, in bytes. The value should be a power of 2 between 512 and 64K (inclusive). The default is 512. If the `SectionAlignmen` member is less than the system page size, this member must be the same as `SectionAlignment`.
- `MajorOperatingSystemVersion` - The major version number of the required operating system.
- `MinorOperatingSystemVersion` - The minor version number of the required operating system.
- `MajorImageVersion` - The major version number of the image.
- `MinorImageVersion` - The minor version number of the image.
- `MajorSubsystemVersion` - The major version number of the subsystem.
- `MinorSubsystemVersion` - The minor version number of the subsystem.
- `Win32VersionValue` - This member is reserved and must be 0.
- `SizeOfImage` - The size of the image, in bytes, including all headers. Must be a multiple of `SectionAlignment`.
- `SizeOfHeaders` - The combined size of the following items, rounded to a multiple of the value specified in the `FileAlignment` member:
  - `e_lfanew` member of `IMAGE_DOS_HEADER`
  - 4 byte signature
  - size of `IMAGE_FILE_HEADER`
  - size of optional header
  - size of all section headers
- `CheckSum` - The image file checksum. The following files are validated at load time: all drivers, any DLL loaded at boot time, and any DLL loaded into a critical system process.
- `Subsystem` - The subsystem required to run this image. The following values are defined:
  - `IMAGE_SUBSYSTEM_UNKNOWN` (0) - Unknown subsystem.
  - `IMAGE_SUBSYSTEM_NATIVE` (1) - No subsystem required (device drivers and native system processes).
  - `IMAGE_SUBSYSTEM_WINDOWS_GUI` (2) - Windows graphical user interface (GUI) subsystem.
  - `IMAGE_SUBSYSTEM_WINDOWS_CUI` (3) - Windows character-mode user interface (CUI) subsystem.
  - `IMAGE_SUBSYSTEM_OS2_CUI` (5) - OS/2 CUI subsystem.
  - `IMAGE_SUBSYSTEM_POSIX_CUI` (7) - POSIX CUI subsystem.
  - `IMAGE_SUBSYSTEM_WINDOWS_CE_GUI` (9) - Windows CE system.
  - `IMAGE_SUBSYSTEM_EFI_APPLICATION` (10) - Extensible Firmware Interface (EFI) application.
  - `IMAGE_SUBSYSTEM_EFI_BOOT_SERVICE_DRIVER` (11) - EFI driver with boot services.
  - `IMAGE_SUBSYSTEM_EFI_RUNTIME_DRIVER` (12) - EFI driver with run-time services.
  - `IMAGE_SUBSYSTEM_EFI_ROM` (13) - EFI ROM image.
  - `IMAGE_SUBSYSTEM_XBOX` (14) - Xbox system.
  - `IMAGE_SUBSYSTEM_WINDOWS_BOOT_APPLICATION` (16) - Boot application.
- `DllCharacteristics` - The DLL characteristics of the image. The following values are defined:
  - `IMAGE_DLLCHARACTERISTICS_DYNAMIC_BASE` (0x0040) - The DLL can be relocated at load time.
  - `IMAGE_DLLCHARACTERISTICS_FORCE_INTEGRITY` (0x0080) - Code integrity checks are forced. If you set this flag and a section contains only uninitialized   data, set the `PointerToRawData` member of `IMAGE_SECTION_HEADER` for that section to zero; otherwise, the image will fail to load because the digital   signature cannot be verified.
  - `IMAGE_DLLCHARACTERISTICS_NX_COMPAT` (0x0100) - The image is compatible with data execution prevention (DEP).
  - `IMAGE_DLLCHARACTERISTICS_NO_ISOLATION` (0x0200) - The image is isolation aware, but should not be isolated.
  - `IMAGE_DLLCHARACTERISTICS_NO_SEH` (0x0400) - The image does not use structured exception handling (SEH). No handlers can be called in this image.
  - `IMAGE_DLLCHARACTERISTICS_NO_BIND` (0x0800) - Do not bind the image.
  - `IMAGE_DLLCHARACTERISTICS_WDM_DRIVER` (0x2000) - A WDM driver.
  - `IMAGE_DLLCHARACTERISTICS_TERMINAL_SERVER_AWARE` (0x8000) - The image is terminal server aware.
- `SizeOfStackReserve` - The number of bytes to reserve for the stack. Only the memory specified by the `SizeOfStackCommit` member is committed at load time; the rest is made available one page at a time until this reserve size is reached.
- `SizeOfStackCommit` - The number of bytes to commit for the stack.
- `SizeOfHeapReserve` - The number of bytes to reserve for the local heap. Only the memory specified by the `SizeOfHeapCommit` member is committed at load time; the rest is made available one page at a time until this reserve size is reached.
- `SizeOfHeapCommit` - The number of bytes to commit for the local heap.
- `LoaderFlags` - This member is obsolete.
- `NumberOfRvaAndSizes` - The number of directory entries in the remainder of the optional header. Each entry describes a location and size.
- `DataDirectory` - A pointer to the first `IMAGE_DATA_DIRECTORY` structure in the data directory (see the next section).

**NOTE:** See `WINNT.H` for `IMAGE_OPTIONAL_HEADER64` because the size of some fields changes based on 32 bit vs 64 bit

### Data Directories

The data directory indicates where to find other important components of executable information in the file. It is really nothing more than an array of `IMAGE_DATA_DIRECTORY` structures that are located at the end of the optional header structure. The current PE file format defines 16 possible data directories. However, the number of data directories is completely up to the compiler/linker/malicious actor so the `NumberOfRvaAndSizes` field of the `IMAGE_OPTIONAL_HEADER` is important to know how many to parse. The data directory types are spelled out corresponding to their index into this array. Indexes are as follows:

0. Export table address and size
1. Import table address and size
2. Resource table address and size
3. Exception table address and size
4. Certificate table address and size
5. Base relocation table address and size
6. Debugging information starting address and size
7. Architecture-specific data address and size
8. Global pointer register relative virtual address
9. Thread local storage (TLS) table address and size
10. Load configuration table address and size
11. Bound import table address and size
12. Import address table address and size
13. Delay import descriptor address and size
14. COM Ddscriptor table address and size
15. Reserved

At each index is a `IMAGE_DATA_DIRECTORY` structure. It is laid out as follows:

- `VirtualAddress` - The offset of the table (**this could be an RVA/VA/raw file offset depending on the compiler...**).
- `Size` - The size of the table, in bytes.

The `VirtualAddress` field is an offset into a specified section in the application. If you want a breakdown of sections, scroll down to the `Section Header` section and come back to understand parsing each data directory.

Each data directory has its own unique format... Parsing them is a bit messy and some data directories have no known parsing method... Your best resource for these data directories is the Microsoft PE spec here: http://www.microsoft.com/whdc/system/platform/firmware/PECOFF.mspx. Some data strucutres for these data directories are not documented here but are in the spec because they don't seem to helpful in extracting useful information from the PE format. Also, see the resources section at the bottom of this page for some helpful links to others who attempt to explain these as well. Here are the notes for each data directory:

##### ~~~ Data Directory: Export ~~~

This section is particularly relevant to DLLs. Functions can be exported by a DLL in two ways; "by name" or "by ordinal only". An ordinal is a 16-bit (WORD-sized) number that uniquely identifies a function in a particular DLL. This number is unique only within the DLL it refers to. We will discuss exporting by ordinal only later. The export structure is called `IMAGE_EXPORT_DIRECTORY` in `WINNT.H`. Here are the important fields:

- `Name`: The internal name of the module. This field is necessary because the name of the file can be changed by the user. If that happens, the PE loader will use this internal name.
- `Base`: Starting ordinal number (needed to get the indexes into the address-of-function array - see below).
- `NumberOfFunctions`:  Total number of functions that are exported by this module.
- `NumberOfNames` : Number of symbols that are exported by name. This value is not the number of all functions/symbols in the module. For that number, you need to check `NumberOfFunctions`. It can be 0. In that case, the module may export by ordinal only. If there is no function/symbol to be exported in the first case, the RVA of the export table in the data directory will be 0.
- `AddressOfFunctions`: An RVA that points to an array of pointers to (RVAs of) the functions in the module - the Export Address Table (EAT). To put it another way, the RVAs to all functions in the module are kept in an array and this field points to the head of that array.
- `AddressOfNames`: An RVA that points to an array of RVAs of the names of functions in the module - the Export Name Table (ENT).
- `AddressOfNameOrdinals`: An RVA that points to a 16-bit array that contains the ordinals of the named functions - the Export Ordinal Table (EOT).

The important array is the EAT, which is an array of function pointers that contain the addresses of exported functions. The other 2 arrays (EAT & EOT) run parallel in ascending order based on the name of the function. Since the EOT array exists as the linkage between the names and the addresses, it cannot contain more elements than the ENT array, i.e. each name can have one and only one associated address. The reverse is not true: an address may have several names associated with it. If there are functions with "aliases" that refer to the same address then the ENT will have more elements than the EOT.

To find the address of a function from its name, the OS first obtains the values of `NumberOfFunctions` and `NumberOfNames` in the Export Directory. Next it walks the arrays pointed to by `AddressOfNames` (the ENT) and `AddressOfNameOrdinals` (the EOT) in parallel, searching for the function name. If the name is found in the ENT, the value in the associated element in the EOT is extracted and used as the index into the EAT. If you already have the ordinal of a function, you can find its address by going directly to the EAT and use the ordinal as the index. The programmer can specify the starting ordinal number in a `.def` file at compile time. In order to prevent the need for `n` empty entries first in the array, the `Base` member holds the starting value and the loader subtracts the ordinal numbers from it to obtain the true index into the EAT.

Sometimes functions which appear to exported from a particular DLL actually reside in a completely different DLL. This is called export forwarding For example, in WinNT, Win2k and XP, the `kernel32.dll` function ` HeapAlloc` is forwarded to the `RtlAllocHeap` function exported by `ntdll.dll`. When a symbol (function) is forwarded its RVA clearly can't be a code or data address in the current module. Instead the EAT table contains a pointer to an ASCII string of the DLL and  function  name  to  which  it  is  forwarded.  In  the  prior  example  it  would  be  `NTDLL.RtlAllocHeap`. If therefore the EAT entry for a function points to an address inside the Exports Section (defined by the data directory RVA and size for the export table), then the function is forwarded. Also, a 0 for a value in the `AddressOfFunctions` (the EAT) array means the export is not used. These are excluded. Here is a visual depiction of this relationship ([source](http://www.stonedcoder.org/%7Ekd/lib/CBJ-2005-74.pdf)):

![Screenshot_from_2017-09-12_14-10-07](/uploads/cf49af401d78fc400f1fa087fe8e2455/Screenshot_from_2017-09-12_14-10-07.png)

##### ~~~ Data Directory: Import ~~~

The import section (usually .idata) contains information about all the functions imported by the executable from DLLs. This information is stored in several data structures. The most important of these are the Import Directory and the Import Address Table. The Windows loader is responsible for loading all of the DLLs that the application uses and mapping them into the process address space. It has to find the addresses of all the imported functions in their various DLLs and make them available for the executable being loaded. The addresses of functions inside a DLL are not static but change when updated versions of the DLL are released, so applications cannot be built using hardcoded function addresses. This is accomplished through the use of an Import Address Table (IAT). This is a table of pointers to the function addresses which is filled in by the windows loader as the DLLs are loaded.

The Import Directory is actually an array of `IMAGE_IMPORT_DESCRIPTOR` (see `WINNT.H`) structures. Each structure is 20 bytes and contains information about a DLL which our PE file imports functions from. For example, if our PE file imports functions from 10 different DLLs, there
will be 10 `IMAGE_IMPORT_DESCRIPTOR` structures in this array. There's no field indicating the number of structures in this array. Instead, the final structure has fields filled with zeros. Here are the members of an `IMAGE_IMPORT_DESCRIPTOR`:

- `OriginalFirstThunk`: This field really contains the RVA of an array of `IMAGE_THUNK_DATA` structures.
- `TimeDateStamp`: member is set to zero unless the executable is bound (see below).
- `ForwarderChain`: member was used for old-style binding and will not be considered here.
- `Name`: contains the a pointer (RVA) to the ASCII name of the DLL.
- `FirstThunk`: Also contains the RVA of an array of DWORD-sized `IMAGE_THUNK_DATA` structures - a duplicate of the first array. If the function described is a bound import (see below) then `FirstThunk` contains the actual address of the function instead of an RVA to an `IMAGE_THUNK_DATA`.

Each `IMAGE_THUNK_DATA` is a DWORD that effectively only has one of 2 values. It either contains the ordinal of the imported function (in which case the most significant bit will be set) or an RVA to an `IMAGE_IMPORT_BY_NAME` structure. Once the file is loaded by the OS loader, the `IMAGE_THUNK_DATA` values pointed at by `FirstThunk` are overwritten with the addresses of imported functions - this becomes the Import Address Table. Each `IMAGE_IMPORT_BY_NAME` structure is defined as follows:

- `Hint`: Contains the index into the Export Address Table of the DLL the function resides in. This field is for use by the PE loader so it can look up the function in the DLL's Export Address Table quickly. As such this value is not essential and some linkers set this field to 0.
- `Name`: Contains the name of the imported function. The name is a null-terminated ASCII string.

Each `IMAGE_THUNK_DATA` structure corresponds to one imported function from the DLL. The arrays pointed to by `OriginalFirstThunk` and
`FirstThunk` run parallel and are terminated by a null DWORD. Or to put it another way, there are several `IMAGE_IMPORT_BY_NAME` structures. You
create two arrays, then fill them with the RVAs of those `IMAGE_IMPORT_BY_NAME` structures, so both arrays contain exactly the same values.

The 2 parallel arrays have been called Import Address Table (for the one pointed at by `FirstThunk`) and Import Name Table (for the one pointed at by `OriginalFirstThunk`). Why are there two parallel arrays of pointers to the `IMAGE_IMPORT_BY_NAME` structures? The Import Name Tables are left alone and never modified. The Import Address Tables are overwritten with the actual function addresses by the loader. The loader iterates through  each pointer in the arrays and finds the address of the function that each structure refers to. The loader then overwrites the pointer to `IMAGE_IMPORT_BY_NAME` with the function's address. The arrays of RVAs in the Import Name Tables remain unchanged so that if the need arises to find the names of imported functions, the PE loader can still find them. Here is a visual depiction of this relationship ([source](http://www.stonedcoder.org/%7Ekd/lib/CBJ-2005-74.pdf)):

![Screenshot_from_2017-09-14_08-09-18](/uploads/bd44f6e2705dc414baea11dcd9942686/Screenshot_from_2017-09-14_08-09-18.png)

##### ~~~ Data Directory: Import Address Table ~~~

Although the IAT is pointed to by entry number 12 in the Data Directory, some linkers don't set this directory entry (it will be 0) and the executable will run nevertheless. The loader only uses this to temporarily mark the IATs as read-write during import resolution and can resolve the imports without it. This is how the windows loader is able to overwrite the IAT when it resides in a read-only section. At load time the system temporarily sets the attributes of the pages containing the imports data to read/write. Once the import table is initialized, the pages are set back to their original protected attributes. If this field is set in the data directory, then it is a null-terminated array of `IMAGE_THUNK_DATA` values that point to `IMAGE_IMPORT_BY_NAME` structures. If an imported DLL is bound, then the `IMAGE_THUNK_DATA` value will be replaces with the memory mapped address of the imported function. In this case, the `IMAGE_THUNK_DATA` has a value that points outside the imports section defined by the data directory. Since this data directory is just a duplicate of the data from the data directory's Import section and it is sometimes not included since it is not necessary to the linker, the `PE` class does not parse it.

##### ~~~ Data Directory: Bound Imports ~~~

When the loader loads a PE file into memory, it examines the import table and loads the required DLLs into the process address space. Then it walks the array pointed at by `FirstThunk` and replaces the `IMAGE_THUNK_DATA`s with the real addresses of the import functions. This step takes time. If somehow the programmer can predict the addresses of the functions correctly, the PE loader doesn't have to fix the `IMAGE_THUNK_DATA`s each time the PE file is run as the correct address is already there in the IAT. Binding is the product of that idea.

The information the loader uses to determine if bound addresses are valid is kept in a `IMAGE_BOUND_IMPORT_DESCRIPTOR` structure. A bound executable contains a list of these structures, one for each imported DLL that has been bound:

- `TimeDateStamp`: must match the TimeDateStamp of the exporting DLL's FileHeader; if it doesn't match, the loader assumes that the binary is bound to a "wrong" DLL and will re-patch the import list. This can happen if the version of the exporting DLL doesn't match or if it has had to be relocated in memory.
- `OffsetModuleName`: contains the offset (not RVA) from the first `IMAGE_BOUND_IMPORT_DESCRIPTOR` to the name of the DLL in null-terminated ASCII.
- `NumberOfModuleForwarderRefs`: contains the number of `IMAGE_BOUND_FORWARDER_REF` structures that immediately follow this structure. These
are defined as follows:
 - `TimeDateStamp`: must match the TimeDateStamp of the exporting DLL's FileHeader; if it doesn't match, the loader assumes that the binary is bound to a "wrong" DLL and will re-patch the import list. This can happen if the version of the exporting DLL doesn't match or if it has had to be relocated in memory.
 - `OffsetModuleName`: contains the offset (not RVA) from the first `IMAGE_BOUND_IMPORT_DESCRIPTOR` to the name of the DLL in null-terminated ASCII.
 - `Reserved`: not used and should be 0.

As you can see, `IMAGE_BOUND_FORWARDER_REF` and `IMAGE_BOUND_IMPORT_DESCRIPTOR` are identical  apart from the final member which is reserved in any case. The reason there are 2 similar structures like this is that when binding against a function which is forwarded to another DLL, the validity of that forwarded DLL has to be checked at load time too. The `IMAGE_BOUND_FORWARDER_REF` contains the details of the forwarded DLLs.

Stated in a different way, the `BoundImport` field of the data directory points to an array of `IMAGE_BOUND_IMPORT_DESCRIPTOR` structures which is terminated by a `IMAGE_BOUND_IMPORT_DESCRIPTOR` structure that is filled with zeroes. Some of the values in this array may actually be `IMAGE_BOUND_FORWARDER_REF` structures as well. These are identified by finding a `IMAGE_BOUND_IMPORT_DESCRIPTOR` with a `NumberOfModuleForwarderRefs` field that is non-zero and then parsing each following `IMAGE_BOUND_IMPORT_DESCRIPTOR` as a `IMAGE_BOUND_FORWARDER_REF` until `NumberOfModuleForwarderRefs` have been parsed.

##### ~~~ Data Directory: Debug ~~~

This one is simple. Just unpack a single struct called `IMAGE_DEBUG_DIRECTORY` in `WINNT.H`. This will have have an RVA pointer to the raw debug data called `AddressOfRawData`. The format for this data isn't well understood however...

Of interesting note: If `Type == IMAGE_DEBUG_TYPE_MISC`, then the raw debug data information is unique. This information type was added to represent miscellaneous information about the executable image that could not be added to any of the more structured data sections in the PE file format. This is basically a way to hide information in an executable because debug information is not loaded into memory at runtime.

##### ~~~ Data Directory: Relocations ~~~

The base relocation table is needed to fix up virtual addresses in the PE file if the PE file not was loaded at its preferred load address. The ".reloc" section contains a series of blocks. There is one block for each 4 KB page that contains virtual addresses, which is in need for fix ups. Each block contains an `IMAGE_BASE_RELOCATION` (from `WINNT.H`) struct and a series of entries. The `IMAGE_BASE_RELOCATION` is defined as below, according to the header file `WINNT.H`:

- `VirtualAddress`: a Relative Virtual Address (RVA) of the 4 KB page, which the relocation applies to.
- `SizeOfBlock`: the size of the block in bytes (including the size of the `IMAGE_BASE_RELOCATION` struct).

In order for the loader to know where to do the fix ups, it checks out each entry in the blocks in the ".reloc" section. As mentioned above, an entry is a 2-byte value. The 4 most significant bits in the value, represents the type of relocation. In the x86 world, the type is always 3 (HIGHLOW), which means that we add the complete 32 bit value of the delta value to the virtual address that is in need for fix up. The remaining bits (12 bits) of the entry, tells us the offset in the 4 KB page (pointed out by the `VirtualAddress` member in the `IMAGE_BASE_RELOCATION` struct), i.e. where to do the fix up in the page.

##### ~~~ Data Directory: Exceptions ~~~

Not a lot of open source documentation here... The official PE spec outlines that the​​ ".pdata"​ section​ ​contains​ ​an​ ​array​​ of​​ function​ ​table​ ​entries​ ​that​ ​are​ ​used​ for exception​ ​handling.​ ​Also, that It​ ​is​ pointed​ ​to​​ by​ ​the​ exception​ table​ entry​ ​in​ ​the​ ​image​ ​data directory.​ ​These function table entries are of type `IMAGE_FUNCTION_ENTRY ` from `WINNT.H`. However, there isn't much discussion about how to interpret this information. Here is the breakout for the `IMAGE_FUNCTION_ENTRY ` struct:

- `Starting​Address`: The​ RVA​ of​ the​ corresponding​ function
- `End​ingAddress`: The​ RVA​ of​ the​ end​ of​ the​ function
- `UnwindInfoAddress`: The​ RVA​ of​ the​ unwind​ information (not sure what this is)

Also, the above structure is only used for x86-64 and IA-64 processors. So x86 (32-bit) executables don't have an exception directory.

##### ~~~ Data Directory: Thread Local Storage ~~~

Threads are execution entities that run inside of a process. Programs make use of threads when they wish to accomplish multiple actions concurrently. When these multiple threads are created, they usually share the same memory. But what happens when we want a thread to have it's own data? Windows provides a way that a thread can have it's own local storage. This storage is similar to a stack, but is only accessible to a specific thread. There is a certain chunk of memory that will be reserved for this thread, and variables can be stored in it. This way, only this one thread has access. Windows also allows for threads to define their own initialization and deconstruction routines (basically used defined wrapper code for thread creation and deletion). All of this is captured inside the TLS data directory entry. The TLS data directory entry is an RVA that points to a `IMAGE_TLS_DIRECTORY32` or `IMAGE_TLS_DIRECTORY64` depending on the CPU architecture (defined in `WINNT.H`) . Here are the fields:

- `StartAddressOfRawData`: The​ ​starting​​ address​​ of​ ​the​​ TLS​ template.​ The template​ ​is​ a block​ ​of​ ​data​ that​​ is​ ​used​ ​to​ initialize TLS​ ​data.​ ​The​ ​system​ ​copies​ all​ of​ this​ ​data​ ​each time​ a ​thread​ is​​ created,​ ​so​ ​it​ ​must​ ​not​ ​be​​ corrupted.
- `EndAddressOfRawData`: The​ address​ ​of​ ​the​ ​last​ ​byte​ of​ ​the​ ​TLS,​except​ ​for the​ ​zero fill.​
- `AddressOfIndex`: The ​location​ ​to​ ​receive​ ​the​ ​TLS​ ​index,​ ​which​ ​the loader​ ​assigns at runtime.​ ​This​ location​ ​is​ ​in​ ​an​ ​ordinary​ ​data section,​ ​so​​ it​ ​can​ be​ ​given​ a ​symbolic​ ​name​ ​that​ ​is accessible​ ​to​ ​the​ ​program.
- `AddressOfCallbacks`: The​ ​pointer​ ​to​ ​an​ ​array​ ​of​ ​TLS​ ​callback​ ​functions. The​ ​array​ ​is​ ​null-terminated,​ ​so​ if​ no​ ​callback function​ is​ ​supported,​ this​ ​field​ points​ to​ ​4 or 8 bytes​ ​set to​ ​zero.​
- `SizeOfZeroFill`: The​ size​ ​in​ ​bytes​ ​of​​ the​ ​template,​ ​beyond​ the initialized​ ​data​ ​delimited​ ​by​ ​the​ ​Raw​ ​Data​ ​Start​ ​Virtual Address and​ ​Raw​ ​Data​ ​End​ ​Virtual Address​ ​fields (rarely used).
- `Characteristics`: Rarely used.

`StartAddressOfRawData`, `EndAddressOfRawData`, `EndAddressOfRawData`, and `AddressOfIndex` are all virtual addresses **not RVAs**. To get the file offset, we have to subtract the `ImageBase` field in the optional image header to get an RVA and then convert this RVA to a file offset. Also, the array of addresses pointed to by `AddressOfCallbacks` are all virtual addresses as well.

This TLS storage area can be used for other, often malicious, activities. Code can be put into this TLS section and can be run. The interesting thing about this is that the TLS code will run BEFORE the main entry point of the binary is run. When the Windows loader first loads the binary into memory, right after it loads in the DLLs needed, it checks a location in the PE header to see if there is a TLS section set up, and if there is, it looks for a callback address. If one is provided, this address is called, and the code in this section is run. After this runs, the loader then hands control over to the main application.

##### ~~~ Data Directory: Delay Imports ~~~

Supports​ a ​uniform​ mechanism​ for applications​ to​ delay​ the​ loading​ of​ a ​ DLL​ until​ the​ first​ call​ into​ that​ DLL.​ The delay import RVA in the data directory points to an null terminated array of `IMAGE_DELAYLOAD_DESCRIPTOR` (`WINNT.H`). Here is the break down of this struct:

- `Attributes`: Must​ be​ zero.
- `Name`: The​ RVA​ of​ the​ name​ of​ the​ DLL​ to​ be​ loaded.​ The name​ resides​ in​ the​ read-only​ data​ section​ of​ the image.
- `ModuleHandle`: The​ RVA​ of​ the​ module​ handle​ (in​ the​ data​ section of​ the​ image)​ of​ the​ DLL​ to​ be​ delay-loaded.​ It​ is used​ for​ storage​ by​ the​ routine​ that​ is​ supplied​ to manage​ delay-loading.
- `ImportAddressTable`: The​ RVA​ of​ the​ delay-load​ import​ address​ table (IAT).
- `ImportNameTable`: The​ RVA​ of​ the​ delay-load​ name​ table (INT),​ which contains​ the​ names​ of​ the​ imports​ that​ might​ need​ to be​ loaded.​
- `BoundImportAddressTable`: The​ RVA​ of​ the​ bound​ delay-load​ address​ table,​ if​ it exists.
- `UnloadInformationTable`: The​ RVA​ of​ the​ unload​ delay-load​ address​ table,​ if​ it exists.​ This​ is​ an​ exact​ copy​ of​ the​ delay​ import address​ table.​ If​ the​ caller​ unloads​ the​ DLL,​ this table​ should​ be​ copied​ back​ over​ the​ delay​ import address​ table​ so​ that​ subsequent​ calls​ to​ the​ DLL continue​ to​ use​ the​ thunking​ mechanism​ correctly.
- `TimeDateStamp`: 0 or the​ timestamp​ of​ the​ DLL​ to​ which​ this​ image​ has been​ bound.

The​ delay-load​ directory​ table​ is​ the​ counterpart​ to​ the​ import​ directory​ table. It follows the same structure and naming conventions (IAT/INT). Therefore, it is parsed in the same way. See the Import data directory section above for more information. In summary, the internal `_parseINT` is used with the `ImportNameTable` value of a `IMAGE_DELAYLOAD_DESCRIPTOR` as the RVA argument. This parses the INT of all delay-loaded imports in the same way as standard imports are parsed.

##### ~~~ Data Directory: Load Configuration ~~~

The​ load​ configuration​ structure​ is called `IMAGE_LOAD_CONFIG_DIRECTORY` (`WINNT.H`). Current​ versions​ of​ the​ Microsoft​ linker​ and Windows XP​ and​ later​ versions​ of​ Windows​ use​ ​ this​ structure​ for 32-bit​ x86-based​ systems​ that​ include​ reserved​ SEH​ technology.​ This​ provides​ a list​ of​ safe​ structured​ exception​ handlers​ that​ the​ operating​ system​ uses​ during exception​ dispatching while an executable runs.​ If​ the​ handler​ address​ resides​ in​ an​ image's​ VA​ range​ during runtime and​ is marked​ as​ reserved​ SEH-aware​ (that​ is, `IMAGE_DLLCHARACTERISTICS_NO_SEH`​ is​ clear​ in​ the​ `DllCharacteristics​` field of​ the​ optional​ header,​ as​ described​ earlier),​ then​ the​ handler​ must​ be​ in​ the​ list​ of known​ safe​ handlers​ for​ that​ image.​ Otherwise,​ the​ operating​ system​ terminates​ the application.​ This​ helps​ prevent​ the​ “x86​ exception​ handler​ hijacking”​ exploit​ that​ has been​ used​ in​ the​ past​ to​ take​ control​ of​ the​ operating​ system. The​ Microsoft​ linker​ automatically​ provides​ a ​ default​ load​ configuration​ structure​ to include​ the​ reserved​ SEH​ data.​ If​ the​ user​ code​ already​ provides​ a ​ load configuration​ structure,​ it​ must​ include​ the​ SEH​ fields.​ Otherwise,​ the linker​ cannot​ include​ the​ reserved​ SEH​ data​ and​ the​ image​ is​ not​ marked​ as containing​ reserved​ SEH.

The​ data​ directory​ entry​ for​ a ​ pre-reserved​ SEH​ load​ configuration​ structure​ must specify​ a ​ particular​ size​ of​ the​ load​ configuration​ structure​ because​ the​ operating system​ loader​ always​ expects​ it​ to​ be​ a ​ certain​ value.​ In​ that​ regard,​ the​ size​ is really only​ a ​ version​ check.​ **For​ compatibility​ with​ Windows​ XP​ and​ earlier​ versions of Windows,​ the​ size​ must​ be​ 64​ for​ x86​ images**.

The​ load​ configuration​ structure​ has​ the​ following​ layout​ for​ 32-bit​ and​ 64-bit​ PE files:

- `Size`: Flags​ that​ indicate​ attributes​ of​ the file,​ currently​ unused.
- `TimeDateStamp`: Date​ and​ time​ stamp​ value.​ The value​ is​ represented​ in​ the​ number of​ seconds​ that​ have​ elapsed​ since epoch.
- `MajorVersion`: Major version number.
- `MinorVersion`: Minor version number.
- `GlobalFlagsClear`: The​ global​ loader​ flags​ to​ clear​ for this​ process​ as​ the​ loader​ starts the​ process.
- `GlobalFlagsSet`: The​ global​ loader​ flags​ to​ set​ for this​ process​ as​ the​ loader​ starts the​ process.
- `CriticalSectionDefaultTimeout`: The​ default​ timeout​ value​ to​ use for​ this​ process’s​ critical​ sections that​ are​ abandoned.
- `DeCommitFreeBlockThreshold`: Memory​ that​ must​ be​ freed​ before it​ is​ returned​ to​ the​ system,​ in bytes.
- `DeCommitTotalFreeThreshold`: Total amounf of free memory, in bytes
- `LockPrefixTable`: [x86​ only]​ The​ VA​ of​ a ​ list​ of addresses​ where​ the​ LOCK​ prefix is​ used​ so​ that​ they​ can​ be replaced​ with​ NOP​ on​ single processor​ machines.
- `MaximumAllocationSize`: Maximum​ allocation​ size,​ in​ bytes.
- `VirtualMemoryThreshold`: Maximum​ virtual memory size,​ in​ bytes.
- `ProcessAffinityMask`: Setting​ this​ field​ to​ a ​ non-zero value​ is​ equivalent​ to​ calling `SetProcessAffinityMask​​` with​ this value​ during​ process​ startup​ (.exe only)
- `ProcessHeapFlags`: Process​ heap​ flags​ that correspond​ to​ the​ first​ argument​ of the​ `HeapCreate​​` function.​ These flags​ apply​ to​ the​ process​ heap that​ is​ created​ during​ process startup.
- `CSDVersion`: The​ service​ pack​ version​ identifier.
- `Reserved1`: Must be 0.
- `EditList`: Reserved for system use.
- `SecurityCookie`: A​ pointer​ to​ a ​ cookie​ that​ is​ used by​ Visual​ C++​ or​ GS implementation.
- `SEHandlerTable`: [x86​ only]​ The​ VA​ of​ the​ sorted table​ of​ RVAs​ of​ each​ valid,​ unique SE​ handler​ in​ the​ image.
- `SEHandlerCount`: [x86​ only]​ The​ count​ of​ unique handlers​ in​ the​ table.

##### ~~~ Data Directory: Resources ~~~

The resource directory (.rsrc section) of a PE file is used to store supporting images, fonts, icons, strings, and a variety of similar elements. In the case of malware, PE resources are often used to store configuration data and code that assists with delivering the malicious functionality. The data directory index for the resource directory points to a `IMAGE_RESOURCE_DIRECTORY`. It contains several `IMAGE_RESOURCE_DIRECTORY_ENTRY`'s each of which in turn may point to another `IMAGE_RESOURCE_DIRECTORY`. This way, you get a tree of `IMAGE_RESOURCE_DIRECTORY`'s with `IMAGE_RESOURCE_DIRECTORY_ENTRY`'s as leaf nodes. These leafs point to the actual resource data. Here is a visual depiction of this relationship. Use this graphic as a reference when reading the breakdown of the data structures that follow:

![Screenshot_from_2017-09-21_12-31-02](/uploads/544e9a678904901e8948df1dbe49f388/Screenshot_from_2017-09-21_12-31-02.png)

A `IMAGE_RESOURCE_DIRECTORY` comprises of:

- `Characteristics` - Resource​ flags.​ This​ field​ is​ reserved​ for​ future​ use. It​ is​ currently​ set​ to​ zero.
- `TimeDateStamp` - The​ time​ that​ the​ resource​ data​ was​ created​ by​ the resource​ compiler.
- `MajorVersion` - The​ major​ version​ number,​ set​ by​ the​ user.
- `MinorVersion` - The​ minor​ version​ number,​ set​ by​ the​ user.
- `NumberOfNamedEntries` - The​ number​ of​ directory​ entries​ immediately following​ the​ table​ that​ use strings to reference an `IMAGE_RESOURCE_DIRECTORY_ENTRY`
- `NumberOfIdEntries` - The​ number​ of​ directory​ entries​ immediately following​ this structure that use IDs to reference an `IMAGE_RESOURCE_DIRECTORY_ENTRY`

An `IMAGE_RESOURCE_DIRECTORY_ENTRY` is comprised of the following:

- `Name`: This field can either be an ID or an RVA to a 2 byte string length field directly followed by the string after the 2 byte length. If the most significant bit is set, this field is an string RVA. If the most significant bit is not set, this field is an ID. To extract the data from the field (ID or RVA), you need to clear the most significant bit with a mask (1 << 31).
- `Offset`: This field can either be a directory offset to another `IMAGE_RESOURCE_DIRECTORY` or an offset to a `IMAGE_RESOURCE_DATA_ENTRY`. If the most significant bit is set, this field a directory offset to another `IMAGE_RESOURCE_DIRECTORY`. If the most significant bit is not set, this field is a directory offset to a `IMAGE_RESOURCE_DATA_ENTRY`. To extract the data from the field clear the most significant bit like the `Name` field.
  - a "directory offset" is another new kind of offset... Its not an RVA or a raw file offset. Instead its a raw file offset from the RVA of the root `IMAGE_RESOURCE_DIRECTORY` (found from the resource entry in the data directory) to the base of the next `IMAGE_RESOURCE_DIRECTORY` or `IMAGE_RESOURCE_DATA_ENTRY` (depending on the most significant bit).

A `IMAGE_RESOURCE_DATA_ENTRY` is comprised of the following fields:

- `Data`: A **directory offset** to the raw data.
- `Size`: The​ size,​ in​ bytes,​ of​ the​ resource​ data​ that​ is​ pointed to​ by​ `Data​`
- `Codepage`: The​ code​ page​ that​ is​ used​ to​ decode​ values​ within​ the​ resource​ data.​ Typically,​ the​ code page​ would​ be​ the​ Unicode​ code​ page.

This filesystem kind of format has a recommended layout according to the Microsoft spec. There should normally be 3 levels of `IMAGE_RESOURCE_DIRECTORY`s each with a `IMAGE_RESOURCE_DIRECTORY_ENTRY` underneath it. The `IMAGE_RESOURCE_DIRECTORY_ENTRY` at each level should specify a certain piece of information starting from the root node pointed to by the resource entry in the data directory. So depending on which level of the rseource directory you are at, the `Name` field of the `IMAGE_RESOURCE_DIRECTORY_ENTRY` changes meaning as follows:

1. Type: This identifies what kind of resource is in this resource directory. The defined values are as follows:
  - 1 = cursor
  - 2 = bitmap
  - 3 = icon
  - 4 = menu
  - 5 = dialog
  - 6 = string table
  - 7 = font directory
  - 8 = font
  - 9 = accelerators
  - 10 = unformatted resource data
  - 11 = message table
  - 12 = group cursor
  - 14 = group icon
  - 16 = version information
2. ID/Name: This identifies the ASCII name or number (ID) used to reference a resource of the specified type above.
3. Language: This identifies the language of the resource. There are a lot of identifiers for this. The complete list can be found here: https://msdn.microsoft.com/en-us/library/windows/desktop/dd318693(v=vs.85).aspx
  - **NOTE:** Even if this layout is not followed, the `Name` field of the `IMAGE_RESOURCE_DIRECTORY_ENTRY` that points to the `IMAGE_RESOURCE_DATA_ENTRY` on a leaf node will always be interpeted as the language identifier for the `IMAGE_RESOURCE_DATA_ENTRY`.

Now, an application does not need to follow this layout. An executable can specify 2^31 levels of `IMAGE_RESOURCE_DIRECTORY`s with random ID numbers. Because of this, the `PE` class in `pe.py` parses the resource directory without applying this recommended layout. Interpreting the data parsed in this layout is left up to the user to implement with a rule.

This is by far the most complex data directory. To help illustrate this, a few images have been included the relationships between these structures:

(Source: http://www.felix-colibri.com/papers/colibri_utilities/exe_dll_pe_explorer/exe_dll_pe_explorer.html)
![pe_23_rsrc_resouce_section](/uploads/cb36b1f4419efa77d9e1381c21c8d90a/pe_23_rsrc_resouce_section.png)

(Source: https://lief.quarkslab.com/doc/tutorials/07_pe_resource.html)
![07_pe_resource_manager](/uploads/a718ca0cabf29c7989a4e100d61ad9ed/07_pe_resource_manager.png)

### Section Headers

After the data directories array (NOT the data directories themselves. Remember, those are inside the sections) we find an array of `NumberOfSections` (See optional header) section headers. Each section header is of type `IMAGE_SECTION_HEADER`. The fields are spelled out below:

- `Name` - An 8-byte, null-padded UTF-8 string. There is no terminating null character if the string is exactly eight characters long. For longer names, this member contains a forward slash (/) followed by an ASCII representation of a decimal number that is an offset into the string table. Executable images do not use a string table and do not support section names longer than eight characters.
- `VirtualSize` - The total size of the section when loaded into memory, in bytes. If this value is greater than the `SizeOfRawData` member, the section is filled with zeroes. This field is valid only for executable images and should be set to 0 for object files.
- `VirtualAddress` - The address of the first byte of the section when loaded into memory, relative to the image base. For object files, this is the address of the first byte before relocation is applied.
- `SizeOfRawData` - The size of the initialized data on disk, in bytes. This value must be a multiple of the FileAlignment member of the `IMAGE_OPTIONAL_HEADER` structure. If this value is less than the VirtualSize member, the remainder of the section is filled with zeroes. If the section contains only uninitialized data, the member is zero.
- `PointerToRawData` - A file pointer to the first page within the PE file. This value must be a multiple of the FileAlignment member of the `IMAGE_OPTIONAL_HEADER` structure. If a section contains only uninitialized data, set this member is zero.
- `PointerToRelocations` - A file pointer to the beginning of the relocation entries for the section. If there are no relocations, this value is zero.
- `PointerToLinenumbers` - A file pointer to the beginning of the line-number entries for the section. If there are no PE line numbers, this value is zero.
- `NumberOfRelocations` - The number of relocation entries for the section. This value is zero for executable images.
- `NumberOfLinenumbers` - The number of line-number entries for the section.
- `Characteristics` - The characteristics of the image. The following values are defined (a few omitted and only important ones showed):
  - `IMAGE_SCN_MEM_DISCARDABLE` (0x02000000) - The section can be discarded as needed.
  - `IMAGE_SCN_MEM_NOT_CACHED` (0x04000000) - The section cannot be cached.
  - `IMAGE_SCN_MEM_NOT_PAGED` (0x08000000) - The section cannot be paged.
  - `IMAGE_SCN_MEM_SHARED` (0x10000000) - The section can be shared in memory.
  - `IMAGE_SCN_MEM_EXECUTE` (0x20000000) - The section can be executed as code.
  - `IMAGE_SCN_MEM_READ` (0x40000000) - The section can be read.
  - `IMAGE_SCN_MEM_WRITE` (0x80000000) - The section can be written to.
  - `IMAGE_SCN_CNT_CODE` (0x00000020) - The section contains executable code.
  - `IMAGE_SCN_CNT_INITIALIZED_DATA` (0x00000040) - The section contains initialized data.
  - `IMAGE_SCN_CNT_UNINITIALIZED_DATA` (0x00000080) - The section contains uninitialized data.

These headers are the last part of the PE file format! They point to the actual application data for parsing by the loader at runtime.

# Conclusion

As you can see, there is a **TON** of information here in the file that is just not captured by running strings. Understanding this format will greatly increase your ability to reverse engineer executables and identify malicious functionality.

# Resources

- [Wine's implementation of WINNT.H](https://source.winehq.org/source/include/winnt.h)
- [Microsoft PE/COFF specification](http://www.microsoft.com/whdc/system/platform/firmware/PECOFF.mspx)
- [Old interpretation of 1999 PE/COFF specification](http://www.pelib.com/resources/luevel.txt)
- [Good walk through of import/export data directory formats](http://www.stonedcoder.org/%7Ekd/lib/CBJ-2005-74.pdf)
- [Decent implementation of the PE/COFF specification](https://en.wikibooks.org/wiki/X86_Disassembly/Windows_Executable_Files#PE_Optional_Header)
- [Good walk through of some PE data directories](http://www.brokenthorn.com/Resources/OSDevPE.html)
- [Decent walk through of PE/COFF specification](http://www.stonedcoder.org/~kd/lib/CBJ-2005-74.pdf)
- [Good explanation of the TLS data directory](http://octopuslabs.io/legend/blog/archives/2418/2418.htm)
- [Good walkthrough of the bound import process](https://archive.org/details/LoB2013D1P14)
