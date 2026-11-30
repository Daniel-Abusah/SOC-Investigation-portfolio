# Threat Hunting with YARA

## Overview

This TryHackMe lab explored file-based threat hunting using YARA in a Windows VM. The room introduced APT29-related intelligence as a hunting trigger; the four practical exercises used synthetic patterns, not confirmed APT29 malware. I wrote and tested rules, inspected matches and refined detection logic when the initial scan failed.

## Methodology

I located the scanner, verified rule files, recursively scanned the specified directories and inspected matching strings and offsets. The exercises covered regular expressions, multiple strings, wide characters, Base64 and single-byte XOR.

## Exercise 1

```yara
rule Exercise1_Find_Flag
{
    strings:
        $flag = /THM\{[^}]+\}/
    condition:
        $flag
}
```

```cmd
"C:\Program Files\Yara\yara64.exe" -r -s C:\TMP\exercise1.yar C:\TMP\Exercise1\
```

**Observed result:** file26.txt — THM{Threathuntingisawesome}.

![Exercise 1 scan output](screenshots/exercise1.png)

## Exercise 2

```yara
rule Exercise2_Find_Strings
{
    strings:
        $s1 = "Yet another" ascii wide nocase
        $s2 = "Ridiculous acronym" ascii wide nocase
    condition:
        all of them
}
```

```cmd
"C:\Program Files\Yara\yara64.exe" -r -s C:\TMP\exercise2.yar C:\TMP\Exercise2\
```

**Observed result:** file10.txt.

![Exercise 2 scan output](screenshots/exercise2.png)

## Exercise 3

```yara
rule Exercise3_Find_Base64
{
    strings:
        $flag = "THM{This was a really fun exercise}" base64
    condition:
        $flag
}
```

```cmd
"C:\Program Files\Yara\yara64.exe" -r -s C:\TMP\exercise3.yar C:\TMP\Exercise3\
```

**Observed result:** file13.txt.

![Exercise 3 scan output](screenshots/exercise3.png)

## Exercise 4

```yara
rule Exercise4_Find_XOR
{
    strings:
        $flag = "THM{FoundSomethingHidden}" xor
    condition:
        $flag
}
```

```cmd
"C:\Program Files\Yara\yara64.exe" -r -s -X C:\TMP\exercise4.yar C:\TMP\
```

**Observed result:** 10test.txt — key 0x01; ciphertext `UILzGntoeRnlduihofIheedo|`.

![Exercise 4 scan output](screenshots/exercise4.png)

## Troubleshooting and validation

The initial `yara -r -s C:\TMP\exercise1.yar C:\TMP\Exercise1\` command failed because `yara` was not recognised. I ran `where /r C:\ yara*.exe` and located `yara64.exe` under `C:\Program Files\Yara`. I verified the rule with `dir C:\TMP\exercise1*` and used the full executable path.

![Command failure](screenshots/command-error.png)
![Executable discovery](screenshots/locate-yara.png)
![Rule verification](screenshots/verify-rule.png)

Exercise 2 initially used `"Yet another" nocase` and `"Ridiculous acronym" nocase` with `all of them`. It returned no matches. Adding `ascii wide` to both strings resolved the issue; the output showed interleaved null bytes consistent with UTF-16LE.

![Initial scan without matches](screenshots/ascii-no-match.png)

Exercise 4 also matched the rule file itself with key `0x00`. The actual target used `0x01`. Keeping rules outside scan targets or using `xor(1-255)` would reduce this self-match; these improvements were not tested in the lab.

## Recommendations

Test rules against known benign and suspicious files, account for encoding differences, exclude rule storage from scan targets and correlate matches with other evidence before declaring an incident. No real compromise or attribution was established in these exercises.
