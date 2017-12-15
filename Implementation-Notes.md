**NOTE: all examples in Python**

# Introduction

This page discusses how to use the `PE` class in `pe.py` in order to write your own rules or to extend the functionality of the `PE` class. For information on how to add your rule to the library so it can be run, see [usage](usage).

# Writing Your Own Rule (basics)

Each rule has a `run` function that is called by `main.py`. This `run` function is passed an instance of the `PE` class in `pe.py` (called `peobject`) that you can use to interact with the PE headers of the file being parsed. The `peobject` variable is interacted with by calling methods defined by the `PE` class in `pe.py`. A method is a term used to describe a function that can be used on an object. An object is a computer science term used to describe an instance of a class. If you use the `rule_template.py` (found here: https://gitlab.ares.lan/850-CPT/static_malware_analysis/blob/master/rules/rule_template.py) as your starting template for your rule, then the variable `peobject` passed as an argument to the `run` function would be an object (an instance of the `PE` class in `pe.py`). An object has certain methods that you can use to interact with it. You would use a method of the `peobject` object in the following way:

```python
x = peobject.parse_imports()
```

The above example calls a method called `parse_imports` of the `PE` class and stores the result in `x`. The next section will walk through all the methods defined in the `PE` class for you to use to interact with the PE headers of the file being parsed.

**Each rule must return a python list of strings**. These strings are the alerts that will displayed to the user when running `main.py`. If your rule does not generate any alerts or your rule found nothing to alert on, then the rule must return an empty list. Each string in the list must be formatted to how you want the alert to look like to the user. `main.py` does not format alerts for you and instead just prints them to the terminal for the user to see. The `alerts` variable in `rule_template.py` is an example of creating an alert and returning it as a string inside a list.

Here is a full example of a simple rule:

```python
ALERT_FMT = """
Possible Malware Obfuscation:

Section {0} has a disk size of {1} bytes but a virtual size of {2} bytes.
This indicates a packer using this section to hold unpacked code at runtime.
"""

def run(peobject):
  alerts = []
  # loop through each section
  for s in peobject.dict()['SECTIONS']:
    # check for a raw size of 0 on disk but a non-zero size in virtual memory
    if (s['SizeOfRawData'] == 0) and (s['VirtualSize'] > 0):
      alerts.append(ALERT_FMT.format(s['Name'], s['SizeOfRawData'], s['VirtualSize']))
  return alerts
```

Lets walk through the above example:

- In the `run` function, we define the variable `alerts` as an empty list. This variable will hold all the alerts our rule generates.
- Next, we loop through all the sections defined in the file being parsed. This is done by calling the `dict()` method of the `PE` class. This method returns a dictionary and one of the keys is `SECTIONS`, which holds a list of `IMAGE_SECTION_HEADER` (as defined in `WINNT.H`). See [PE file format](pe-file-format) for a breakdown of this struct. 
- We then use the fields `SizeOfRawData` and `VirtualSize` of each section header to identify sections with a raw size of zero but a virtual size that is greater than zero.
- For sections that meet the above criteria, we add an alert to the `alerts` array using python string formatting to format the string `ALERT_FMT` with the information we want the user to see.
- Lastly, we return the array of alerts that will contain any alerts we generated.

# PE Class API

### `read(addr, num_bytes)`

This method reads `num_bytes` bytes starting at file offset `addr` in the file specified to be parsed. 

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.read(0, 30)
```

The above example returns a string with the data from offset 0 to 30 in the file specified.

### `dict()`

This method returns a python dictionary with all PE parsed PE headers using fields specified in `WINNT.H` for each header. The dictionary returned is a deep copy of the internal dictionary of the `PE` class. So feel free to modify this dictionary without fear of messing with the internals of the `PE` class.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.dict()
```

Here is an example output for what this method returns:

```python
{ 'DATA_DIRECTORY': { 'ArchitectureSpecificData': 0,
                      'ArchitectureSpecificData_size': 0,
                      'BaseRelocationTable': 126976,
                      'BaseRelocationTable_size': 4800,
                      'BoundImport': 0,
                      'BoundImport_size': 0,
                      'CLRRuntimeHeader': 0,
                      'CLRRuntimeHeader_size': 0,
                      'CertificateTable': 0,
                      'CertificateTable_size': 0,
                      'Debug': 0,
                      'Debug_size': 0,
                      'DelayImportTable': 0,
                      'DelayImportTable_size': 0,
                      'Exception': 0,
                      'Exception_size': 0,
                      'Export': 0,
                      'Export_size': 0,
                      'GlobalPointerRegister': 0,
                      'GlobalPointerRegister_size': 0,
                      'Import': 101660,
                      'ImportAddressTable': 77824,
                      'ImportAddressTable_size': 520,
                      'Import_size': 140,
                      'LoadConfiguration': 100136,
                      'LoadConfiguration_size': 64,
                      'Reserved': 0,
                      'Reserved_size': 0,
                      'Resource': 122880,
                      'Resource_size': 480,
                      'ThreadLocalStorage': 0,
                      'ThreadLocalStorage_size': 0},
  'DOS_HEADER': { 'e_cblp': 144,
                  'e_cp': 3,
                  'e_cparhdr': 4,
                  'e_crlc': 0,
                  'e_cs': 0,
                  'e_csum': 0,
                  'e_ip': 0,
                  'e_lfanew': 240,
                  'e_lfarlc': 64,
                  'e_magic': 23117,
                  'e_maxalloc': 65535,
                  'e_minalloc': 0,
                  'e_oemid': 0,
                  'e_oeminfo': 0,
                  'e_ovno': 0,
                  'e_res': '\x00\x00\x00\x00\x00\x00\x00\x00',
                  'e_res2': '\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
                  'e_sp': 184,
                  'e_ss': 0},
  'DOS_STUB': '\x0e\x1f\xba\x0e\x00\xb4\t\xcd!\xb8\x01L\xcd!This program cannot be run in DOS mode.\r\r\n$\x00\x00\x00\x00\x00\x00\x00[\xb8l\x14\x1f\xd9\x02G\x1f\xd9\x02G\x1f\xd9\x02G\x12\x8b\xe3G4\xd9\x02G\x12\x8b\xddG\x0b\xd9\x02G\x12\x8b\xe2G\x9d\xd9\x02G\x16\xa1\x91G\x12\xd9\x02G\x1f\xd9\x03G\x8c\xd9\x02Gb\xa0\xe3G\x1a\xd9\x02G\x12\x8b\xd9G\x1e\xd9\x02G\x1f\xd9\x95G\x1e\xd9\x02Gb\xa0\xdcG\x1e\xd9\x02GRich\x1f\xd9\x02G\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00',
  'IMAGE_HEADER': { 'AddressOfEntryPoint': 19963,
                    'BaseOfCode': 4096,
                    'BaseOfData': 77824,
                    'CheckSum': 0,
                    'DllCharacteristics': 33088,
                    'FileAlignment': 512,
                    'ImageBase': 4194304,
                    'LoaderFlags': 0,
                    'Magic': 267,
                    'MajorImageVersion': 0,
                    'MajorLinkerVersion': 12,
                    'MajorOperatingSystemVersion': 5,
                    'MajorSubsystemVersion': 5,
                    'MinorImageVersion': 0,
                    'MinorLinkerVersion': 0,
                    'MinorOperatingSystemVersion': 1,
                    'MinorSubsystemVersion': 1,
                    'NumberOfRvaAndSizes': 16,
                    'SectionAlignment': 4096,
                    'SizeOfCode': 71168,
                    'SizeOfHeaders': 1024,
                    'SizeOfHeapCommit': 4096,
                    'SizeOfHeapReserve': 1048576,
                    'SizeOfImage': 135168,
                    'SizeOfInitializedData': 48640,
                    'SizeOfStackCommit': 4096,
                    'SizeOfStackReserve': 1048576,
                    'SizeOfUninitializedData': 0,
                    'Subsystem': 2,
                    'Win32VersionValue': 0},
  'IMPORT_DIRECTORY': [ { 'FirstThunk': 77884,
                          'ForwarderChain': 0,
                          'Name': 'KERNEL32.dll',
                          'OriginalFirstThunk': 101860,
                          'TimeDateStamp': 0},
                        { 'FirstThunk': 78248,
                          'ForwarderChain': 0,
                          'Name': 'USER32.dll',
                          'OriginalFirstThunk': 102224,
                          'TimeDateStamp': 0},
                        { 'FirstThunk': 77824,
                          'ForwarderChain': 0,
                          'Name': 'ADVAPI32.dll',
                          'OriginalFirstThunk': 101800,
                          'TimeDateStamp': 0},
                        { 'FirstThunk': 78256,
                          'ForwarderChain': 0,
                          'Name': 'WS2_32.dll',
                          'OriginalFirstThunk': 102232,
                          'TimeDateStamp': 0},
                        { 'FirstThunk': 77872,
                          'ForwarderChain': 0,
                          'Name': 'DNSAPI.dll',
                          'OriginalFirstThunk': 101848,
                          'TimeDateStamp': 0},
                        { 'FirstThunk': 78236,
                          'ForwarderChain': 0,
                          'Name': 'SHLWAPI.dll',
                          'OriginalFirstThunk': 102212,
                          'TimeDateStamp': 0}],
  'LOAD_CONFIG_DIRECTORY': { 'CSDVersion': 0,
                             'CriticalSectionDefaultTimeout': 0,
                             'DeCommitFreeBlockThreshold': 0,
                             'DeCommitTotalFreeThreshold': 0,
                             'EditList': 0,
                             'GlobalFlagsClear': 0,
                             'GlobalFlagsSet': 0,
                             'LockPrefixTable': 0,
                             'MajorVersion': 0,
                             'MaximumAllocationSize': 0,
                             'MinorVersion': 0,
                             'ProcessAffinityMask': 0,
                             'ProcessHeapFlags': 0,
                             'Reserved1': 0,
                             'SEHandlerCount': 3,
                             'SEHandlerTable': 4294736,
                             'SecurityCookie': 4301760,
                             'Size': 72,
                             'TimeDateStamp': 0,
                             'VirtualMemoryThreshold': 0},
  'PE_HEADER': { 'Characteristics': 258,
                 'Machine': 332,
                 'NumberOfSections': 5,
                 'NumberOfSymbols': 0,
                 'PointerToSymbolTable': 0,
                 'Signature': 17744,
                 'SizeOfOptionalHeader': 224,
                 'TimeDateStamp': 1431012558},
  'RELOCATION_DIRECTORY': [ { 'SizeOfBlock': 244, 'VirtualAddress': 4096},
                            { 'SizeOfBlock': 348, 'VirtualAddress': 8192},
                            { 'SizeOfBlock': 328, 'VirtualAddress': 12288},
                            { 'SizeOfBlock': 120, 'VirtualAddress': 16384},
                            { 'SizeOfBlock': 456, 'VirtualAddress': 20480},
                            { 'SizeOfBlock': 104, 'VirtualAddress': 24576},
                            { 'SizeOfBlock': 104, 'VirtualAddress': 28672},
                            { 'SizeOfBlock': 180, 'VirtualAddress': 32768},
                            { 'SizeOfBlock': 80, 'VirtualAddress': 36864},
                            { 'SizeOfBlock': 188, 'VirtualAddress': 40960},
                            { 'SizeOfBlock': 240, 'VirtualAddress': 45056},
                            { 'SizeOfBlock': 148, 'VirtualAddress': 49152},
                            { 'SizeOfBlock': 140, 'VirtualAddress': 53248},
                            { 'SizeOfBlock': 88, 'VirtualAddress': 57344},
                            { 'SizeOfBlock': 64, 'VirtualAddress': 61440},
                            { 'SizeOfBlock': 140, 'VirtualAddress': 65536},
                            { 'SizeOfBlock': 28, 'VirtualAddress': 69632},
                            { 'SizeOfBlock': 28, 'VirtualAddress': 73728},
                            { 'SizeOfBlock': 24, 'VirtualAddress': 77824},
                            { 'SizeOfBlock': 76, 'VirtualAddress': 81920},
                            { 'SizeOfBlock': 216, 'VirtualAddress': 86016},
                            { 'SizeOfBlock': 620, 'VirtualAddress': 90112},
                            { 'SizeOfBlock': 308, 'VirtualAddress': 94208},
                            { 'SizeOfBlock': 152, 'VirtualAddress': 98304},
                            { 'SizeOfBlock': 360, 'VirtualAddress': 106496},
                            { 'SizeOfBlock': 16, 'VirtualAddress': 110592}],
  'RESOURCE_DIRECTORY': { 'Characteristics': 0,
                          'MajorVersion': 0,
                          'MinorVersion': 0,
                          'NumberOfIdEntries': 1,
                          'NumberOfNamedEntries': 0,
                          'TimeDateStamp': 0},
  'SECTIONS': [ { 'Characteristics': 1610612768,
                  'Name': '.text',
                  'NumberOfLinenumbers': 0,
                  'NumberOfRelocations': 0,
                  'PointerToLinenumbers': 0,
                  'PointerToRawData': 1024,
                  'PointerToRelocations': 0,
                  'SizeOfRawData': 71168,
                  'VirtualAddress': 4096,
                  'VirtualSize': 70832},
                { 'Characteristics': 1073741888,
                  'Name': '.rdata',
                  'NumberOfLinenumbers': 0,
                  'NumberOfRelocations': 0,
                  'PointerToLinenumbers': 0,
                  'PointerToRawData': 72192,
                  'PointerToRelocations': 0,
                  'SizeOfRawData': 26624,
                  'VirtualAddress': 77824,
                  'VirtualSize': 26450},
                { 'Characteristics': 3221225536,
                  'Name': '.data',
                  'NumberOfLinenumbers': 0,
                  'NumberOfRelocations': 0,
                  'PointerToLinenumbers': 0,
                  'PointerToRawData': 98816,
                  'PointerToRelocations': 0,
                  'SizeOfRawData': 5120,
                  'VirtualAddress': 106496,
                  'VirtualSize': 16200},
                { 'Characteristics': 1073741888,
                  'Name': '.rsrc',
                  'NumberOfLinenumbers': 0,
                  'NumberOfRelocations': 0,
                  'PointerToLinenumbers': 0,
                  'PointerToRawData': 103936,
                  'PointerToRelocations': 0,
                  'SizeOfRawData': 512,
                  'VirtualAddress': 122880,
                  'VirtualSize': 480},
                { 'Characteristics': 1107296320,
                  'Name': '.reloc',
                  'NumberOfLinenumbers': 0,
                  'NumberOfRelocations': 0,
                  'PointerToLinenumbers': 0,
                  'PointerToRawData': 104448,
                  'PointerToRelocations': 0,
                  'SizeOfRawData': 5120,
                  'VirtualAddress': 126976,
                  'VirtualSize': 4800}]}
```

The possible keys for this dictionary are as follows. **NOTE that these are possible**. They may not be included if the file does not have a particular header. For example, the key `TLS_DIRECTORY` is only included if there is  TLS directory specified in the `DATA_DIRECTORY` key:

- `DOS_HEADER`: contains the fields specified by the `IMAGE_DOS_HEADER` struct in `WINNT.H`.
- `DOS_STUB`: contains the DOS program (as a string of bytes) in between the DOS header and the PE header.
- `PE_HEADER`: contains the fields specified by the `IMAGE_FILE_HEADER` struct in `WINNT.H`.
- `IMAGE_HEADER`: contains the fields specified by the `IMAGE_OPTIONAL_HEADER` struct in `WINNT.H`.
- `DATA_DIRECTORY`: contains the fields specified by the `IMAGE_DATA_DIRECTORY` struct in `WINNT.H` for each possible data directory currently defined.
- `SECTIONS`: contains an array of dictionaries where each dictionary contains the fields specified by the `IMAGE_SECTION_HEADER` struct in `WINNT.H`.
- `DEBUG_DIRECTORY`: contains the fields specified by the `IMAGE_DEBUG_DIRECTORY` struct in `WINNT.H`.
- `EXPORT_DIRECTORY`: contains the fields specified by the `IMAGE_EXPORT_DIRECTORY` struct in `WINNT.H`.
- `IMPORT_DIRECTORY`: contains an array of dictionaries where each dictionary contains the fields specified by the `IMAGE_IMPORT_DESCRIPTOR` struct in `WINNT.H`.
- `BOUND_IMPORTS_DIRECTORY`: contains an array of dictionaries where each dictionary contains the fields specified by the `IMAGE_BOUND_IMPORT_DESCRIPTOR` struct in `WINNT.H`.
- `RELOCATION_DIRECTORY`: contains an array of dictionaries where each dictionary contains the fields specified by the `IMAGE_BASE_RELOCATION` struct in `WINNT.H`.
- `EXCEPTION_DIRECTORY`: contains the fields specified by the `IMAGE_FUNCTION_ENTRY` struct in `WINNT.H`.
- `TLS_DIRECTORY`: contains the fields specified by the `IMAGE_TLS_DIRECTORY` struct in `WINNT.H`.
- `LOAD_CONFIG_DIRECTORY`: contains the fields specified by the `IMAGE_LOAD_CONFIG_DIRECTORY` struct in `WINNT.H`.
- `RESOURCE_DIRECTORY`: contains the fields specified by the `IMAGE_LOAD_CONFIG_DIRECTORY` struct in `WINNT.H` for the root node in the resource tree.


### `offset2str(offset)`

This method takes a raw file offset and tries to extract a null-terminated string available at that offset. 

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.offset2str(0x4560)
```

The above example returns the string pointed to by the file offset `0x4560`.

### `rva2offset(rva)`

This method takes an RVA offset (`rva`) and converts it to a raw file offset. See [PE file format](pe-file-format) for more information on RVAs.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.rva2offset(0x4560)
```

The above example returns an integer file offset for the RVA `0x4560`.

### `va2rva(va)`

This method takes a virtual address (`va`) and converts it to an RVA offset. See [PE file format](pe-file-format) for more information on RVAs.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.va2rva(0x4560)
```

The above example returns an integer RVA offset for the virtual address `0x4560`.

### `parse_exports()`

This method parses the export table of the file being parsed and returns a list of all exports. If a file has no exports, then an empty list is returned.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_exports()
```

Here is an example output for what this method returns:

```python
[ { 'name': 'InitializeChangeNotify', 'offset': 1177, 'ordinal': 1},
  { 'name': 'PasswordChangeNotify', 'offset': 1180, 'ordinal': 2},
  { 'name': 'SpLsaModeInitialize', 'offset': 1419, 'ordinal': 3},
  { 'name': 'startW', 'offset': 1024, 'ordinal': 4}]
```

The executable being parsed in the example above has 4 exported functions. Each export is represented as a python dictionary with 3 fields:

- `name`: The ASCII name for the export. This could be empty if the executable exports by ordinal only.
- `offset`: The raw file offset to the location in the file where the code for this exported function begins. This could be empty if the executable has a fowarded export.
- `ordinal`: The ordinal for this export.

### `parse_imports()`

This method parses the import table of the file being parsed and returns a list of all imports aligned to each DLL imported. If a file has no imports, then an empty list is returned.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_imports()
```

Here is an example output for what this method returns:

```python
[ { 'dll': 'advapi32.dll',
    'functions': [{ 'hint': 0, 'name': 'RegOpenKeyA', 'ordinal': ''}]},
  { 'dll': 'comctl32.dll',
    'functions': [{ 'hint': 0, 'name': 'InitCommonControlsEx', 'ordinal': ''}]},
  { 'dll': 'gdi32.dll',
    'functions': [{ 'hint': 0, 'name': 'ExtTextOutA', 'ordinal': ''}]},
  { 'dll': 'kernel32.dll',
    'functions': [{ 'hint': 0, 'name': 'GlobalFlags', 'ordinal': ''}]},
  { 'dll': 'oleaut32.dll',
    'functions': [ { 'hint': 0, 'name': 'SysAllocStringByteLen', 'ordinal': ''}]},
  { 'dll': 'shlwapi.dll',
    'functions': [{ 'hint': 0, 'name': 'PathFindFileNameA', 'ordinal': ''}]},
  { 'dll': 'user32.dll',
    'functions': [{ 'hint': 0, 'name': 'TabbedTextOutA', 'ordinal': ''}]},
  { 'dll': 'winspool.drv',
    'functions': [{ 'hint': 0, 'name': 'DocumentPropertiesA', 'ordinal': ''}]},
  { 'dll': 'ws2_32.dll',
    'functions': [{ 'hint': 0, 'name': 'WSARecv', 'ordinal': ''}]},
  { 'dll': 'comdlg32.dll',
    'functions': [{ 'hint': 0, 'name': 'GetFileTitleA', 'ordinal': ''}]},
  { 'dll': 'iphlpapi.dll',
    'functions': [{ 'hint': 0, 'name': 'GetAdaptersInfo', 'ordinal': ''}]},
  { 'dll': 'ole32.dll',
    'functions': [ { 'hint': 0, 'name': 'CoRegisterMessageFilter', 'ordinal': ''}]},
  { 'dll': 'oledlg.dll',
    'functions': [{ 'hint': 0, 'name': 'OleUIBusyA', 'ordinal': ''}]},
  { 'dll': 'MSVCRT.dll',
    'functions': [{ 'hint': 0, 'name': 'strncpy', 'ordinal': ''}]},
  { 'dll': 'PSAPI.DLL',
    'functions': [{ 'hint': 0, 'name': 'GetMappedFileNameW', 'ordinal': ''}]},
  { 'dll': 'SHELL32.dll',
    'functions': [{ 'hint': 0, 'name': 'SHGetFolderPathW', 'ordinal': ''}]}]
```

The executable being parsed in the example above has 16 imported functions accross 16 DLLs. Each imported DLL is represented as a python dictionary with 2 fields:

- `dll`: The ASCII name for the DLL imported.
- `functions`: A list of all imports for this DLL. Each imported function is a dictionary with 3 fields:
  - `hint`: The index given by the compiler as a guess to where the import is specified in the IAT.
  - `name`: The ASCII name for the import. May be empty if the function is imported by ordinal only.
  - `ordinal`: The ordinal for this import.

### `parse_relocations()`

This method parses the relocations table of the file being parsed and returns a list of all relocations aligned to the sections being relocated. If a file has no relocations, then an empty list is returned.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_relocations()
```

Here is an example output for what this method returns:

```python
[ { 'relocations': [ { 'rva': 8472, 'type': 10},
                     { 'rva': 8504, 'type': 10},
                     { 'rva': 8512, 'type': 10},
                     { 'rva': 8192, 'type': 0}],
    'section': '.rdata'},
  { 'relocations': [ { 'rva': 13136, 'type': 10},
                     { 'rva': 13144, 'type': 10},
                     { 'rva': 13152, 'type': 10},
                     { 'rva': 13160, 'type': 10}],
    'section': '.data'}]
```

The executable being parsed in the example above has 8 relocations accross 2 sections. Each relocated section is represented as a python dictionary with 2 fields:

- `section`: The ASCII name for the section being relocated.
- `relocations`: A list of all relocations for this section. Each relocation is a dictionary with 2 fields:
  - `rva`: The RVA for this relocation.
  - `type`: The type of relocation (types specified in `WINNT.H`).

### `parse_tls()`

This method parses the thread local storage table of the file being parsed and returns a list of all callbacks and data for the threads specified. If a file has no TLS callbacks or data then the following dictionary is returned:

```python
{ 'callback_offsets': [], 'data': ''}
```

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_tls()
```

Here is an example output for what this method returns:

```python
{ 'callback_offsets': [2128], 'data': ''}
```

The executable being parsed in the example above has 1 thread callback specified and no data. Here is the breakdown for the above dictionary:

- `callback_offsets`: A list of file offsets for all thread callbacks specified.
- `data`: A string containing any binary data made avaiable to threads.

### `parse_resources()`

This method parses the resources directory of the file being parsed and returns a list of all resources. If a file has no resources, then an empty list is returned.

Here is an example of calling this method:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_resources()
```

Here is an example output for what this method returns:

```python
[{ 'codepage': 0,
    'data': '\x01\x00\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00H\x08\xca\x80\x06\x00\x00\x00\x00\x00\x18\x01\xa2\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x01M\x00S\x00 \x00S\x00h\x00e\x00l\x00l\x00 \x00D\x00l\x00g\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03@\xab\x00\x8e\x002\x00\x0e\x00\x03\x00\x00\x00\xff\xff\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01P\xdf\x00\x8e\x002\x00\x0e\x00\x01\x00\x00\x00\xff\xff\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01P\x07\x00\x8e\x002\x00\x0e\x00\x02\x00\x00\x00\xff\xff\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x10\x00\x02P\x07\x00\x8a\x00\x0b\x01\x01\x00\xff\xff\xff\xffS\x00T\x00A\x00T\x00I\x00C\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x02@\x07\x00\x06\x00\n\x01\x82\x00\xfa\x03\x00\x00S\x00T\x00A\x00T\x00I\x00C\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x00X;\x00\x91\x00l\x00\x08\x00\x04\x04\x00\x00\xff\xff\x82\x00\x00\x00\x00\x00',
    'lang': 1033,
    'path': '/5/105/'},
  { 'codepage': 0,
    'data': '\x01\x00\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00H\x04\x00@\x05\x00\x00\x00\x00\x00\n\x01\x82\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x01M\x00S\x00 \x00S\x00h\x00e\x00l\x00l\x00 \x00D\x00l\x00g\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x80P\x18\x00\n\x00\xf1\x00\x0b\x00\xec\x03\x00\x00M\x00S\x00C\x00T\x00L\x00S\x00_\x00P\x00R\x00O\x00G\x00R\x00E\x00S\x00S\x003\x002\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x8c\x00\x00P\x18\x00\x00\x00\xf1\x00\x08\x00\xee\x03\x00\x00S\x00T\x00A\x00T\x00I\x00C\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x05@\x81@\x00\x00\x19\x00\t\x01h\x00\xf8\x03\x00\x00S\x00Y\x00S\x00L\x00I\x00S\x00T\x00V\x00I\x00E\x00W\x003\x002\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x03\x00\x00P\x00\x00\x00\x00\x00\x00\x00\x00\x07\x04\x00\x00\xff\xff\x82\x00\xff\xffg\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00P\x00\x00\x1c\x00<\x00\x0e\x00\x03\x04\x00\x00\xff\xff\x80\x00\x00\x00\x00\x00',
    'lang': 1033,
    'path': '/5/106/'},
  { 'codepage': 0,
    'data': '\x01\x00\xff\xff\x00\x00\x00\x00\x00\x00\x00\x00\xc8\x08\x00\x80\x01\x00\x00\x00\x00\x00\xa2\x00\x16\x00\x00\x00\x00\x00\x00\x00\x08\x00\x00\x00\x00\x01M\x00S\x00 \x00S\x00h\x00e\x00l\x00l\x00 \x00D\x00l\x00g\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x00\x02P\x07\x00\x07\x00\x94\x00\x08\x00\x06\x04\x00\x00\xff\xff\x82\x00\x00\x00\x00\x00',
    'lang': 1033,
    'path': '/5/111/'},
  { 'codepage': 0,
    'data': '\x00\x00\x01\x00\x03\x00\x10\x10\x00\x00\x01\x00 \x00h\x04\x00\x00\x03\x00  \x00\x00\x01\x00 \x00\xa8\x10\x00\x00\x02\x0000\x00\x00\x01\x00 \x00\xa8%\x00\x00\x01\x00',
    'lang': 1033,
    'path': '/14/103/'},
  { 'codepage': 0,
    'data': '\xdc\x014\x00\x00\x00V\x00S\x00_\x00V\x00E\x00R\x00S\x00I\x00O\x00N\x00_\x00I\x00N\x00F\x00O\x00\x00\x00\x00\x00\xbd\x04\xef\xfe\x00\x00\x00\x00\x02\x00\x02\x00\x00\x001\x00\x02\x00\x02\x00\x00\x001\x00\x00\x00\x00\x00\x00\x00\x00\x00\x04\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00<\x01\x00\x00\x00\x00S\x00t\x00r\x00i\x00n\x00g\x00F\x00i\x00l\x00e\x00I\x00n\x00f\x00o\x00\x00\x00\x18\x01\x00\x00\x00\x000\x000\x000\x000\x000\x004\x00e\x004\x00\x00\x00<\x00\n\x00\x01\x00F\x00i\x00l\x00e\x00D\x00e\x00s\x00c\x00r\x00i\x00p\x00t\x00i\x00o\x00n\x00\x00\x00\x00\x00m\x00c\x00p\x00a\x00t\x00c\x00h\x00e\x00r\x00\x00\x002\x00\t\x00\x01\x00F\x00i\x00l\x00e\x00V\x00e\x00r\x00s\x00i\x00o\x00n\x00\x00\x00\x00\x002\x00.\x002\x00.\x004\x009\x00.\x000\x00\x00\x00\x00\x00\\\x00\x1c\x00\x01\x00L\x00e\x00g\x00a\x00l\x00C\x00o\x00p\x00y\x00r\x00i\x00g\x00h\x00t\x00\x00\x00(\x00c\x00)\x00 \x002\x000\x001\x000\x00 \x00(\x002\x000\x001\x002\x00-\x001\x002\x00-\x002\x008\x00 \x001\x007\x00:\x005\x007\x00)\x00\x00\x004\x00\n\x00\x01\x00P\x00r\x00o\x00d\x00u\x00c\x00t\x00N\x00a\x00m\x00e\x00\x00\x00\x00\x00m\x00c\x00p\x00a\x00t\x00c\x00h\x00e\x00r\x00\x00\x00D\x00\x00\x00\x00\x00V\x00a\x00r\x00F\x00i\x00l\x00e\x00I\x00n\x00f\x00o\x00\x00\x00\x00\x00$\x00\x04\x00\x00\x00T\x00r\x00a\x00n\x00s\x00l\x00a\x00t\x00i\x00o\x00n\x00\x00\x00\x00\x00\x00\x00\xe4\x04',
    'lang': 0,
    'path': '/16/1/'},
  { 'codepage': 0,
    'data': '<?xml version="1.0" encoding="UTF-8" standalone="yes"?><assembly xmlns="urn:schemas-microsoft-com:asm.v1" manifestVersion="1.0"><assemblyIdentity version="1.0.0.0" processorArchitecture="X86" name="installerNov" type="win32"/><description>20121126 installer</description><trustInfo xmlns="urn:schemas-microsoft-com:asm.v3"><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator" uiAccess="false"/></requestedPrivileges></security></trustInfo><compatibility xmlns="urn:schemas-microsoft-com:compatibility.v1"><application><supportedOS Id="{35138b9a-5d96-4fbd-8e2d-a2440225f93a}"/><supportedOS Id="{e2011457-1546-43c5-a5fe-008deee3d3f0}"/></application></compatibility></assembly>',
    'lang': 1033,
    'path': '/24/1/'}]
```

The executable being parsed in the example above has 6 resources. Each resource is represented as a python dictionary with 4 fields:

- `codepage`: An integer that specifies the codepage for this resource (see https://msdn.microsoft.com/en-us/library/windows/desktop/dd317756(v=vs.85).aspx)
- `data`: A string containing the raw data of this resource.
- `lang`: The language specifier for this resource (see https://msdn.microsoft.com/en-us/library/windows/desktop/dd318693(v=vs.85).aspx)
- `path`: The directory path taken to get to this resource from the root node.

### `parse_strings(start=0, size=0, min_length=4)`

This method parses the strings in the file being parsed. ASCII and Unicode strings are parsed across all Unicode language sets (latin, cyrillic, arabic, hebrew, chinese, japanese, korean). The `start` argument specifies the starting file offset to begin searching. `size` specifies how many bytes from `start` to read and search for strings in. If `size` is -1, then this method parses strings from the offset `start` to the end of the file. `min_length` specifies the minimum length that is considered a string. By default, this is 4. If no strings are found, the following dictionary is returned:

```python
{
'ascii': [],
'latin': [],
'cyrillic': [],
'arabic': [],
'hebrew': [],
'cjk': [],
}
```

Here is an example of calling this method to parse the strings for the whole file using the default string legnth of 4:

```python
import pe
peobject = pe.PE('bad.exe', True)
x = peobject.parse_strings(0, -1)
```

Here is an example output for what this method returns (`min_length` set to 10 to avoid a long example output):

```python
{ 'arabic': [],
  'ascii': [ '!This program cannot be run in DOS mode.',
             'EBwU;L@;p0',
             'G;b/fl a$Gt2',
             'rocessorFeaturePresent KERNE',
             '__GLOBAL_HEAP_SELECTED',
             '8runtime err',
             '- unable to initialize heapF',
             "'7not enough space ",
             'f{lowi8ation7@',
             '5p* virtual func[`',
             'O_onexit/at',
             'device+#.!',
             'ltithread lock/',
             'program terming8',
             "02'flonng point ",
             'Microsoft Vi',
             'user32.dll',
             '222.39.47.5 d',
             '.3T38.98CTs',
             '88.42.E192.11',
             '9.6@+1s2!?',
             'GET %s HTTP/',
             'ept: image/gif,',
             'pplicaj/x-shockwave-',
             'vnd.ms-excel{',
             'msword, */*',
             'User-Agent:M',
             'ozilla/4.0 (comp',
             'ble; MSIE %',
             ': Keep-Alivg',
             '?WSAStartup ',
             'opt IP_HDRINCL',
             'rvu-n01i/aj',
             'tsv,i67e,gje;3605',
             'gag!uaa!Rlstm`d',
             'hm#Cmn&Qfqthba&',
             'VgcQ}qqfihst#Jkoi"Eni(Vdp',
             'Iphlpapi.5',
             '_InterfaceInfo6',
             "rawip.ini'",
             'Priority>Curren',
             'lstrcatSExit',
             'hortPathName',
             'ModuleFile',
             'LCMapStringW',
             'leObject"=G(',
             'oryRGlobalAlloc',
             'Free:loseHandl',
             '<MultiByteToWide0',
             'IsBadCodePt-',
             'CtrlDispatcherL',
             '9<91)()c)()',
             ')(){141JBAB',
             '98919<9sJMJ',
             'BABs9899BAB',
             'KERNEL32.DLL',
             'ADVAPI32.dll',
             'iphlpapi.dll',
             'USER32.dll',
             'WS2_32.dll',
             'LoadLibraryA',
             'GetProcAddress',
             'VirtualProtect',
             'VirtualAlloc',
             'VirtualFree',
             'ExitProcess',
             'RegOpenKeyA',
             'GetIfEntry'],
  'cjk': [ u'\u8b5e\u788d\u8d0b\u7bf0\u9f3e\u95cf\u954c\u85f4\u8550\u8dec',
           u'\u95f9\u85f4\u8538\u8df0\u8d3c\u7cf9\u9f3e\u95e4\u9510\u85e8\u8514',
           u'\u958b\u592c\u5ff7\u7b84\u6a08\u8d01\u9c85\u5073\u5726\u66c4',
           u'\u5f8c\u8e45\u902f\u6363\u6363\u921d\u9417\u960b\u981d\u6323\u6363\u9a05\u9c41\u9e1d',
           u'\u6f72\u6563\u7373\u726f\u6546\u7461\u7275\u5065\u6572\u6573\u746e',
           u'\u6d72\u7000\u6f72\u7267\u6d61\u7420\u7265\u696d\u676e\u8138',
           u'\u50df\u70fc\u6c70\u6369\u6a61\u782f\u732d\u6f68\u6b63\u6177\u6576',
           u'\u63ad\u6365\u7bce\u7b7d\u84de\u8486\u8cef\u8c8a\u7bef\u7b7d\u6bde\u6b6d\u52ce\u5255',
           u'\u637b\u6365\u7bbd\u7b7d\u8cde\u8c8a\u84ef\u8482\u6be7\u6b6d\u52d6\u5255',
           u'\u6f00\u6d00\u7000\u6100\u6e00\u7900\u4e00\u6100\u6d00\u6500',
           u'\u6500\u7300\u6300\u7200\u6900\u7000\u7400\u6900\u6f00\u6e00',
           u'\u6900\u6c00\u6500\u5600\u6500\u7200\u7300\u6900\u6f00\u6e00',
           u'\u6e00\u7400\u6500\u7200\u6e00\u6100\u6c00\u4e00\u6100\u6d00\u6500',
           u'\u6700\u6f00\u6f00\u6700\u6c00\u6500\u7400\u6100\u6c00\u6b00',
           u'\u5000\u7200\u6f00\u6400\u7500\u6300\u7400\u4e00\u6100\u6d00\u6500',
           u'\u5000\u7200\u6f00\u6400\u7500\u6300\u7400\u5600\u6500\u7200\u7300\u6900\u6f00\u6e00',
           u'\u5400\u7200\u6100\u6e00\u7300\u6c00\u6100\u7400\u6900\u6f00\u6e00'],
  'cyrillic': [],
  'hebrew': [],
  'latin': [ u'VS_VERSION_INFO',
             u'StringFileInfo',
             u'CompanyName',
             u'FileDescription',
             u'Google Talk',
             u'FileVersion',
             u'InternalName',
             u'Google Talk',
             u'LegalCopyright',
             u'OriginalFilename',
             u'googletalk.exe',
             u'ProductName',
             u'Google Talk',
             u'ProductVersion',
             u'VarFileInfo',
             u'Translation']}
```

The executable being parsed in the example above has no arabic, cyrillic, and hebrew strings. However, there are ASCII, latin, and possibly `cjk` strings (`cjk` stands for chinese japanese and korean). Here is a breakdown of the above dictionary:

- `ascii`: A list of ascii strings
- `latin`: A list of unicode latin strings
- `cyrillic`: A list of unicode cyrillic strings
- `hebrew`: A list of unicode hebrew strings
- `arabic`: A list of unicode arabic strings
- `cjk`: A list of unicode chinese, japanese, and korean strings

**NOTE: The `cjk` unicode language set is quite large. This leads to more false positives than true positives. Take this into consideration when looking at the strings output for this language set.**

# PE Class Developer Notes
The `PE` class uses python's `struct` library to unpack the binary according to the offsets in the [PE file format](pe-file-format). This image is an interpretation of the `WININIT.H` windows source code file which defines the actual C structs used by the Windows OS to interpret windows binaries for execution. 

The `PE` class defines a quite a few internal dictionaries similar to the following inside a dictionary called `_h`:
```python
SECTION_HEADER = {
    'len': 40, # in bytes
    'fmt': [
      ('Name',                '8s'),
      ('VirtualSize',         'I'),
      ('VirtualAddress',      'I'),
      ('SizeOfRawData',       'I'),
      ('PointerToRawData',    'I'),
      ('PointerToRelocations','I'),
      ('PointerToLinenumbers','I'),
      ('NumberOfRelocations', 'H'),
      ('NumberOfLinenumbers', 'H'),
      ('Characteristics',     'I'),
    ]
  }
```

These classes are a custom interpretation of the C structs in `WINNT.H`. They define the fields and size (in bytes) of those fields. For example, `VirtualSize` in the `_SECTION_HEADER` example above is listed as an `I`, which is an _unsigned int_ (4 bytes) according to Python's struct lib documentation [here](https://docs.python.org/2/library/struct.html#format-characters). The internal PE class method `_unpack` takes these custom python dictionaries and uses them to unpack C structs from the raw bytes in the executable file specified to the class by the user. Also, note that x86 is little endian so `_unpack` uses the `<` alignment character from the Python struct lib (documented [here](https://docs.python.org/2/library/struct.html#byte-order-size-and-alignment)).

Overall, the `__init__` method of the class does all the work. The user specifies the path to an executable file to parse and `__init__` walks through the executable from beginning to end, parsing data according to the layout in the PE specification image above. As each header is unpacked, the resulting data is placed into a dictionary called `self._d`. This holds all the unpacked headers. Up until parsing data directories, everything is pretty simple. Just define the Python implementation of the C struct in `WINNT.H` and call `_unpack` with the internal format dictionary to specifiy what to unpack into `self._d`.

For debugging, I find the commercial PE parser [CFF Explorer](http://www.ntcore.com/exsuite.php) to be the most reliable source of PE parsing. To help with debugging, the function `_fmt2hex` was made to format the internals of `self._d` as hex strings so that the data more closely matches GUI parsers like CFF Explorer. 

The PE class tries to offload any RVA parsing to seperate methods. This is to avoid any crashes due to invalid PE files. Instead, `__init__` parses the known static headers and leaves any dynamic parsing to the methods made avaiable to the user and described above. The class is also designed as robustly as possible. Instead of failing at an improperly formatted executable, the class tries to continue parsing the file. This helps get around malicious authors that mess with the headers of a file in order to prevent static analysis.
