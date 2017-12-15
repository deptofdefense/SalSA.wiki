# tl;dr

If you just feel like running some code and not reading about it what it does, then download the repo and `cd` into the directory where `main.py` is. Then run the following command.

```Bash
python main.py <path to file to parse>
```

This will run all rules against the file and display any rules that flagged during parsing.

# Basic Usage

`main.py` is a simple script that uses the `PE` class implemented in `pe.py` to parse the file you supply at the command line. Then, `main.py` loops through all the rules in the `rules` directory and runs each rule's `run` function on the result from the `PE` parser class and displays any alerts generated from the rules.

To run all rules against a file, `cd` into the directory containing `main.py` and run the following command:

```bash
python main.py <path to file to parse>
```

Here is some example output from the above command:

```
################################################################################
File: 15.exe
################################################################################

Possible Malware Packer Used:

  This indicates a packer may be using the following sections to hold
  unpacked code at runtime:

  - Section .bss has a disk size of 0 bytes but a virtual size of 7936 bytes
  - Section .adata has a disk size of 0 bytes but a virtual size of 4096 bytes

--------------------------------------------------------------------------------

Application Section Names:

  Known common section names (can indicate functionality):
    .text : Code Section
    .bss : Uninitialized Data Section
    .rsrc : Resource section
    .reloc : Relocations Section

  Known bad section names:
    .aspack : Aspack packer
    .adata : Aspack packer/Armadillo packer

  Unknown section names (can indicate an unknown packer):
    VPC : ???

--------------------------------------------------------------------------------

Self-Modifying Code:

  The following sections are marked as executable and writeable.
  Malware can use this to change functionality or self-inject code at
  runtime:

    - Section .text at file offset 0x400 (33280 bytes long):
      - Marked as containing code. Executable may be changing
        functionality at runtime.
      - Marked as containing initialized data. Executable may be
        modifying important configuration data at runtime.

    - Section .aspack at file offset 0xac00 (6144 bytes long):
      - Marked as containing code. Executable may be changing
        functionality at runtime.
      - Marked as containing initialized data. Executable may be
        modifying important configuration data at runtime.

    - Section .adata at file offset 0xc400 (0 bytes long):
      - Marked as containing initialized data. Executable may be
        modifying important configuration data at runtime.

--------------------------------------------------------------------------------

Section .text Possible Strings of Interest:

j.e8
CB\
\.-L
RC.c
6.sCY
iX\r
gfe\9
fI\pK
WQ\e
\qy
RC\U
j.uf
v\d
A:\
\ZN

--------------------------------------------------------------------------------

Section VPC Possible Strings of Interest:

bO.x
y.K3

--------------------------------------------------------------------------------

Section .aspack Possible Strings of Interest:

kernel32.dll
user32.dll
psapi.dll
ws2_32.dll
advapi32.dll
urlmon.dll
wininet.dll
shell32.dll
asm.v1
asm.v3
15.0.0.221
asm.exe
 asm.exe

--------------------------------------------------------------------------------

Possible Malware Obfuscation:

  The following sections may contain encrypted/packed data that will be
  decrypted or unpacked at runtime since they have entropy over 81.25%:

  - Entropy for section .text is 99.75%
  - Entropy for section VPC is 99.01%
  - Entropy for section .reloc is 92.50%

--------------------------------------------------------------------------------

Suspicious Imports:

  [kernel32.dll] GetProcAddress:
    This function is used to retrieve the address of a function in a DLL
    loaded into memory. This is used to import functions from other DLLs
    in addition to the functions imported in the PE file header.

  [ws2_32.dll] WSAStartup:
    This function is used to initialize low-level network functionality.
    Finding calls to WSAStartup can often be an easy way to locate the
    start of network related functionality.

--------------------------------------------------------------------------------
```

In the above example, the file parsed was named `15.EXE`. Each alert generated is separated by a line of `-` characters. Alerts are displayed in the order they are ran so there is no priority to alerts to say that one is more critical than another. Each alert is based off of some malware heuristic with industry backing. See the [Rules](rules) page for a detailed look at what each rule is searching for.

# Specifying Which Rules To Run

[`rules/__init__.py`](https://gitlab.ares.lan/850-CPT/static_malware_analysis/blob/master/rules/__init__.py) contains an array called `__all__`. This array has a list of strings for each rule to run. For example, the following definition of the `__all__` array will run the rules `a`, `b`, and `c` (which would be found in files `rules/a.py`, `rules/b.py` , and `rules/c.py`  respectively). 

```python
__all__ = [
  'a',
  'b',
  'c',
]
```

To not run a specific rule, instead of modifying the entire `__all__` array, simply comment out the rule you don't want to run. Continuing with the above example, the following definition of the `__all__` array will run the rules `a` and `c` (which would be found in files `rules/a.py`, and `rules/c.py`  respectively). 

```python
__all__ = [
  'a',
  # 'b', this rule is commented out
  'c',
]
```

# Running Your Own Rule

The following instructions will use this example:
```python
__all__ = [
  'rule1',
  'rule2',
  'my_super_awesome_rule',
]
```

1. Copy the `rule_template.py` file in the `rules` directory into a new file inside the `rules` directory and name it `<put your descriptive rule name here>.py`
2. Edit the `__init__.py` in the `rules` directory and add the name of your new rule to the `__all__` array. 
  - The above example shows what a modification to `__init__.py` would look like when adding the rule `my_super_awesome_rule` to the rules list
  - For the rule added in the example above, the file `my_super_awesome_rule.py` would be in the `rules` directory
3. Now, when you execute `python main.py <path to file to parse>`, your rule will run and you should see the output from the rule template if you didn't edit the rule template's functionality:

```
my custom alert
```

4. Lastly, **DOCUMENT YOUR RULE**. Edit the [rules wiki page](rules) to have a description of your rule's functionality. An analyst will use this documentation when trying to understand what your alert output or rule functionality is. Poor documentation will probably lead an analyst to disregard your rule! Documentation should include:
  - Basic code overview
  - Industry motivation (links to whitepapers/blogs)
  - Description of the alert output 

**NOTE:** See the [implementation notes](implementation-notes) page for a breakdown of the `PE` class from `pe.py` and how to use it to write your rule. Also, use the [PE FIle Format](pe-file-format) breakdown page to help fill in any gaps of understanding.
