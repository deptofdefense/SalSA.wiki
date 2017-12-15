**NOTE:** For any terms that are unclear, please see [PE File Format](pe-file-format) for more information

# Table of Contents

- [ `check_imported_dlls.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_imported_dllspy)
- [ `check_dos_stub.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_dos_stubpy)
- [ `check_section_permissions.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_section_permissionspy)
- [ `check_entropy.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_entropypy)
- [ `check_section_names.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_section_namespy)
- [ `check_section_sizes.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_section_sizespy)
- [ `check_section_strings.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/wikis/rules#check_section_stringspy)

---

## `check_imported_dlls.py`

The overall idea with this rule is to align certain DLLs with the functionality of malware. For example, there are only a few windows DLLs and functions that can be used by an application to perform key-logging, process-injection, etc. This rule documents the relationships between imported DLL functions and overall executable functionality in order to predict what the executable does.

The relationships implemented currently have been taken from the following resources:
- http://resources.infosecinstitute.com/windows-functions-in-malware-analysis-cheat-sheet-part-1/#article
- https://zeltser.com/media/docs/reverse-engineering-malicious-code-tips.pdf
- http://www-users.math.umn.edu/~math-sa-sara0050/space16/slides/space2016121708-06.pdf

There are definitely more than what is currently specified. To add your own relationships, edit the `targets` python dictionary with the name of the import and a description of the function's operation and how it could be malicious.

The code in the `run` routine loops through the output from the `PE` class `parse_imports` method (See [Implementation Notes](implementation-notes) for a breakdown of what this method returns). The routine checks each import returned by the previosuly mentioned method to see if it is in the `targets` dictionary. If the import is imported by ordinal, then this rule tries to resolve the ordinal by using the dictionary `common_ord_mappings`. Sometimes compilers will use ordinals for DLLs that are commonly imported and will likely never change (like `ws2_32.dll`). If the import cannot be resolved by ordinal, then an alert is generated because ordinal importing is a way to obfuscate an executable's functionality. 

Only 1 alert is ever generated from this rule. The alert will contains all imports that matched in the `targets` dictionary and all ordinal imports not resolved in `common_ord_mappings`. Here is an example output alert:

```
--------------------------------------------------------------------------------

Suspicious Imports:

  [KERNEL32.dll] LoadResource: This function loads a resource from a PE file into memory. Malware sometimes uses resources to store strings, configuration information, or other malicious files.
  [KERNEL32.dll] MapViewOfFile: This function is used to map a file into memory and makes the contents of the file accessible via memory addresses. Launchers, loaders, and injectors use this function to read and modify PE files. By using MapViewOfFile, the malware can avoid using WriteFile to modify the contents of a file.
  [KERNEL32.dll] GetProcAddress: This function is used to retrieve the address of a function in a DLL loaded into memory. This is used to import functions from other DLLs in addition to the functions imported in the PE file header.
  [KERNEL32.dll] IsDebuggerPresent: Determines whether the calling process is being debugged by a user-mode debugger. Used by malware to detect and evade reversing.
  [KERNEL32.dll] WideCharToMultiByte: This function is used to convert a Unicode string into an ASCII string.
  [SHLWAPI.dll] ordinal(0xb0): Ordinal is decoded at runtime. To see ordinal mapping, Download the DLL and use the parse_exports() method of the PE class.
  [Cabinet.dll] ordinal(0x17): Ordinal is decoded at runtime. To see ordinal mapping, Download the DLL and use the parse_exports() method of the PE class.
  [Cabinet.dll] ordinal(0x16): Ordinal is decoded at runtime. To see ordinal mapping, Download the DLL and use the parse_exports() method of the PE class.
  [Cabinet.dll] ordinal(0x14): Ordinal is decoded at runtime. To see ordinal mapping, Download the DLL and use the parse_exports() method of the PE class.
  [WS2_32.dll] WSAStartup: This function is used to initialize low-level network functionality. Finding calls to WSAStartup can often be an easy way to locate the start of network related functionality.
  [WS2_32.dll] recv: This function is used to receive data from a remote machine. Malware often uses this function to receive data from a remote command-and-control server.
  [WS2_32.dll] connect: This function is used to connect to a remote socket. Malware often uses low-level functionality to connect to a command-and-control server. It is mostly used by malware to communicate with their Command and Communication server.
  [WS2_32.dll] send: This function is used to send data to a remote machine. It is often used by malwares to send data to a remote command-and-control server.
  [WS2_32.dll] inet_addr: This function converts an IP address string like 127.0.0.1 so that it can be used by functions such as connect. The string specified can sometimes be used as a network-based signature.
  [WS2_32.dll] gethostbyname: This function is used to perform a DNS lookup on a particular hostname prior to making an IP connection to a remote host. Hostnames that serve as command and- control servers often make good network-based signatures.
  [WININET.dll] InternetReadFile: This function reads data from a previously opened URL.

--------------------------------------------------------------------------------
```

## `check_dos_stub.py`

This rule checks to see if the executable uses the standard DOS stub and Rich header generated by the Microsoft linker/compiler. Almost all executables are compiled and linked with these tools. If an executable is not, then it likely warrants further investigation. Malware has been known to use the DOS stub as a place to store configuration data since this section is skipped by the Windows executable loader for all non-DOS systems. 

The standard Microsoft DOS stub is set to the variable `STANDARD_STUB` in `check_dos_stub.py`. The `run` function converts the `PE` class object into a dictionary with the `dict` method and then extracts the DOS stub using the `DOS_STUB` key value. The routine then checks the DOS stub to see if it contains `STANDARD_STUB` and if it contains the string `Rich`. The string `Rich` marks the footer of the Rich header included by the Microsoft linker. If the DOS stub program is invalid, the following alert is generated (see `STUB_ALERT` variable):

```
--------------------------------------------------------------------------------

Malware Obfuscation:

Executable does not contain the standard DOS stub program included by the
microsoft linker. This is uncommon and may indicate malware obfuscation
or attempts to store data in the DOS stub by the malware since it is
overlooked by the Windows loader at runtime.

DOS Stub (displayed as a python byte string so ASCII chars are converted):

--------------------------------------------------------------------------------
```

If the Rich header is missing/corrupted, the following alert is generated:

```
--------------------------------------------------------------------------------

Malware Obfuscation:

Executable does not contain a standard 'Rich' header for the DOS stub
program. This is uncommon and may indicate malware obfuscation or
attempts to store data in the DOS stub by the malware since it is
overlooked by the Windows loader at runtime.

DOS Stub (displayed as a python byte string so ASCII chars are converted):

--------------------------------------------------------------------------------
``` 

Resources for rule:
- https://www.sec.in.tum.de/assets/Uploads/RichHeader.pdf
- http://www.reverse-engineering.info/PE_Information/dosstub.htm

## `check_section_permissions.py`

This rule checks for code section in the executable that are marked as writeable and executable. This indicates self-modifying code that changes executable functionality at runtime through self-injection. Most executables don't do this, which is why its an indicator.

The `run` function loops through the sections in the executable by converting the `PE` class object into a dictionary with the `dict` method and using the key `SECTIONS` into that dictionary. Next, the rule checks the `Characteristics` field of each section using the constants `IMAGE_SCN_MEM_WRITE` and `IMAGE_SCN_MEM_EXECUTE` defined in Microsoft's `WINNT.H`. If these bits are set, the rule then checks the type of section. There are 4 that are checked:

- A shared section is marked with the `IMAGE_SCN_MEM_SHARED` bit set in `Characteristics` and indicates that this section can be shared among other processes. If this section is writeable and executable, then a program can modify code that runs in multiple processes sharing the same section. This is especially bad for DLLs.
- An initialised section is marked with the `IMAGE_SCN_CNT_INITIALIZED_DATA` bit set in `Characteristics`. This indicates a section that should contain initialized data. If it is marked executable, then this file may be modifying configuration at runtime.
- An uninitialised section is marked with the `IMAGE_SCN_CNT_UNINITIALIZED_DATA` bit set in `Characteristics`. This indicates a section with uninitialized data that will probably be filled with executable code at runtime. This is a dead give-away for a packer being used.
- A shared section is marked with the `IMAGE_SCN_CNT_CODE` bit set in `Characteristics` and indicates that this section contains code. This just further indicates the executable modifies functionality at runtime.

There is an alert string format for each of the types just described defined in `check_section_permissions.py`. The `run` function checks the section type and appends the string format for each section type found in the section marked as writeable and executable. For example, the following alert generated from this rule indicates that the `.rsrc` section is marked as executable/writeable and also has the section types `IMAGE_SCN_CNT_CODE` and `IMAGE_SCN_CNT_INITIALIZED_DATA`:

```
--------------------------------------------------------------------------------

Self-Modifying Code:

PE file section .rsrc has been marked as executable and writable.
Malware can use this to change functionality or self-inject code at
runtime. Section begins at file offset 479232 and is 45056 bytes long.

  Section Type:
  - Section marked as containing code. Executable may
    be changing functionality at runtime.
  - Section marked as containing initalized data.
    Executable may be modifying important configuration data at runtime.

--------------------------------------------------------------------------------
```

Resources for this rule:
- https://malwaremusings.com/2012/10/15/self-modifying-code-changing-exe-file-section-characteristics/
- https://storage.googleapis.com/google-code-archive-downloads/v2/code.google.com/dll-shared-sections/DLL%20shared%20sections%20(update%201).pdf

## `check_entropy.py`

This rule measures the entropy of the sections defined in the file. Entropy, defines the randomness of the data in the section. This rule uses Shannon's formula to measure entropy (https://en.wikipedia.org/wiki/Information_theory). Here is the equation:

![shannon](/uploads/0dc3da062b6135b8ddfb98ead220ff80/shannon.png)

Where `i` is the event with probability `p`, and the `log` is in base 2. This equation will always produce a result between 0 to 8. A result closer to 0 means that the probability of the event occurring is likely. A result closer to 8 means the probability is less likely. The event we are trying to predict is the probability that the next byte will be the same as the current byte. This means `p` is the count for each possible byte that occurs in the dataset divided by the length in bytes of the dataset for all bytes in the dataset (see the `byte_entropy` function in `check_entropy.py`).

We use entropy to detect packed/encrypted sections in the application file. This likely indicates a packer. This rule will be more efficient at finding non-standard packers while also aiding in identifying commercial packers. The threshold for the alert to be generated is set at `6.5`. This is based off of reading various white-papers and blogs on detecting packers/encrypted malware using entropy alone.

**This rule will produce false positives** for sections that look random but are that way on purpose. For example, the `.text` section contains code and will commonly trip this alert. The operator can easily disregard the alert by cross-referencing this rule with others like `check_section_permissions.py`.

The alert generated will look like the following for each section that has entropy above the threshold:

```
--------------------------------------------------------------------------------

Possible Malware Obfuscation:

Entropy for section UPX1 is 98.9985987015%. This indicates that this section
may contain encrypted/packed data that will be decrypted or
unpacked at runtime.

--------------------------------------------------------------------------------
```

The entropy value reported is the entropy (a value from 0 to 8) divided by 8 and multiplied by 100 to give a percentage of entropy. 

Resources:
- http://citeseerx.ist.psu.edu/viewdoc/download?doi=10.1.1.120.9861&rep=rep1&type=pdf
- https://www.talentcookie.com/2016/02/file-entropy-in-malware-analysis/
- https://www.csee.umbc.edu/courses/graduate/CMSC691am/student%20talks/CMSC%20691%20Malware%20-%20Entropy%20Analysis%20Presentation.pdf
- http://n10info.blogspot.com/2014/06/entropy-and-distinctive-signs-of-packed.html

## `check_section_names.py`

This rule is meant to help ID packers, both known and unknown. This is done by using a known bad and good dictionary of section names and checking to see what the application file has that's inside either of these 2 lists. These lists are defined as `packers` and `common` in `check_section_names.py`. **This rule will always generate an alert**. This rule is meant to be informative rather than an alert. Functionality can be gleamed from looking at just known good section names (some section names are only included for driver files). 

If a section is unknown, it may be an indicator of a packer. Some OSINT will be helpful here. If the section name turns out to be a known good, then please update the dictionary `common` to help improve this rule. 

The rule overall just creates 3 lists for known good, unknown, and known bad section names and puts all section names in the file in one of these lists to be displayed in one alert.

The alert generated will look like the following:

```
--------------------------------------------------------------------------------

Application Section Names:

  Known good section names (can indicate functionality):
    .rsrc : Resource section

  Known bad section names:
    UPX0 : UPX packer
    UPX1 : UPX packer

  Unknown section names (can indicate an unknown packer):
    yC : ???

--------------------------------------------------------------------------------
```

Resources:
- http://www.hexacorn.com/blog/2016/12/15/pe-section-names-re-visited/
- https://isc.sans.edu/forums/diary/PE+Section+Name+Descriptions/22576/

## `check_section_sizes.py`

This rule is meant to help ID unknown packers. Packers will usually specify a particular section to hold the unpacked data. This section will likely have a `SizeOfRawData` in the section header of 0 but a `VirtualSize` greater than 0 (both fields taken from the section header). This indicates a section that takes up no space on disk but will take up space in virtual memory when the process runs.

The alert generated will look like the following:

```
--------------------------------------------------------------------------------

Possible Malware Obfuscation:

Section UPX0 has a disk size of 0 bytes but a virtual size of 53248 bytes.
This indicates a packer using this section to hold unpacked code at runtime.

--------------------------------------------------------------------------------
```

Resources:
- http://vxsecurity.blogspot.com/2013/01/rce-unpacking-primer.html
- http://what-when-how.com/computational-intelligence-in-security-for-information-systems-cisis-2011/structural-feature-based-anomaly-detection-for-packed-executable-identification-applications-of-intelligent-methods-for-security/
- http://www.iosrjournals.org/iosr-jce/papers/Vol16-issue1/Version-1/L016117177.pdf

## `check_section_strings.py`

This rule is meant to quickly ID important strings accross different sections of the executable. The benifit here of aligning strings to a particular section is to correlate functionality with other alerts for a given section. Also, this rule parses strings outside all defined sections in the executable to detect possible disk persistence. To be clear, **this rule extracts all strings from the file**. However, it is done section by section to provide context for the strings extracted.

In addition to just extracting strings, this rule applies a few regular expression patterns to find critical strings for further analysis. The currently supported regular expressions are as follows:

- Local and Remote Filepaths 
- IP Addresses
- Filenames
- URLs and Protocols
- Email Addresses

The `run` routine calls the `parse_strings` method of the `PE` class in `pe.py` on each section. Since only latin regular expressions are used, only the string results for `ascii` and `latin` are used (see the `PE` class API if you are confused). After parsing the strings in each section, this rule then parses the strings of all other sections of the file not specified/covered from the sections outlined in the section headers. This is how the rule gets full coverage of the file. The motivation for parsing these sections is to find disk persistence since these sections of the executable will not be loaded into memory when the application runs. Only sections specified by the section headers are loaded into memory at runtime.

This rule will generate an alert for each section (specified by a header or not) that contains a string that matches one of the patterns. Here are some example alerts:

```
--------------------------------------------------------------------------------

Section CODE Possible Strings of Interest:

ADVAPI32.dll
KERNEL32.dll
USER32.dll
SHLWAPI.dll
MSVCRT.dll
WS2_32.dll

--------------------------------------------------------------------------------

Section .data Possible Strings of Interest:

drprov.dll
1.2.3
USER32.dll
KERNEL32.dll
GDI32.dll
ADVAPI32.dll
SHLWAPI.dll
SHELL32.dll
ole32.dll
OLEAUT32.dll
MSVCRT.dll
WINMM.dll
iphlpapi.dll
PSAPI.DLL
USERENV.dll
IMM32.dll
WTSAPI32.dll
WININET.dll
MSVFW32.dll
WS2_32.dll
8.233-_3
TUVW.0t
i9.8MNO9?
2.2k2
0.181
7.848v8
k- exe.tsoh
exe.tsoh
msvcrt.dll

--------------------------------------------------------------------------------

Section .rsrc Possible Strings of Interest:

6.3.0004.1
SPUNINST.EXE

--------------------------------------------------------------------------------

Section .idata2 Possible Strings of Interest:

kernel32.dll
msvcrt.dll
SHLWAPI.dll
USER32.dll
WS2_32.dll

--------------------------------------------------------------------------------

Non-Section (File Offset Range 0x31000 - 0x33200) Possible Strings of Interest:
NOTE: These are not mapped into memory at runtime. Malware could place
      disk persistence here to be referenced by some other executable.

Inc.1402
JcEG.k
http://ocsp.verisign.com0
http://crl.verisign.com/tss-ca.crl0
http://crl.verisign.com/ThawteTimestampingCA.crl0
Inc.1705
https://www.verisign.com/rpa
https://www.verisign.com/rpa01
http://crl.verisign.com/pca3.crl0
http://CSC3-2004-crl.verisign.com/CSC3-2004.crl0D
https://www.verisign.com/rpa0
http://ocsp.verisign.com0?
http://CSC3-2004-aia.verisign.com/CSC3-2004-aia.cer0
http://crl.microsoft.com/pki/crl/products/MicrosoftCodeVerifRoot.crl0
n.aAHu

--------------------------------------------------------------------------------

Non-Section (File Offset Range 0x33a00 - EOF) Possible Strings of Interest:
NOTE: These are not mapped into memory at runtime. Malware could place
      disk persistence here to be referenced by some other executable.

V8wB.Q
F8.O
t.k.
GP.Q
a.SLD
b.tH?
tX.a
P.vB
v1j.J
V3.z
I.Pdu
t.Cg6Y8
wF.CQ
Xu.n
N-.K
Bp.H
v.zt.fiE5
4.xw
bK.x

--------------------------------------------------------------------------------
```
