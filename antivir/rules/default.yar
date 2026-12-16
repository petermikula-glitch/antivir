/*
  Výchozí YARA pravidla programu Antivir.

  Vlastní pravidla (.yar / .yara) můžete přidat do složky
  %LOCALAPPDATA%\Antivir\rules – načtou se při dalším spuštění.

  meta.severity = "malware"    -> soubor je označen jako škodlivý
  meta.severity = "suspicious" -> soubor je jen podezřelý
*/

rule HackTool_Mimikatz
{
    meta:
        description = "Nástroj Mimikatz pro krádež hesel"
        severity = "malware"
    strings:
        $a1 = "sekurlsa::logonpasswords" ascii wide nocase
        $a2 = "gentilkiwi" ascii wide
        $a3 = "mimikatz" ascii wide nocase
        $a4 = "lsadump::sam" ascii wide nocase
        $a5 = "privilege::debug" ascii wide nocase
    condition:
        3 of them
}

rule Ransom_Note_Generic
{
    meta:
        description = "Text připomínající výkupné ransomwaru"
        severity = "suspicious"
    strings:
        $e1 = "your files have been encrypted" ascii wide nocase
        $e2 = "all your files are encrypted" ascii wide nocase
        $e3 = "vaše soubory byly zašifrovány" ascii wide nocase
        $p1 = "bitcoin" ascii wide nocase
        $p2 = "monero" ascii wide nocase
        $t1 = ".onion" ascii wide nocase
        $t2 = "tor browser" ascii wide nocase
        $t3 = "decrypt" ascii wide nocase
    condition:
        filesize < 1MB and 1 of ($e*) and 1 of ($p*) and 1 of ($t*)
}

rule Defender_Tamper_Script
{
    meta:
        description = "Pokus o vypnutí Microsoft Defenderu"
        severity = "suspicious"
    strings:
        $s1 = "Set-MpPreference" ascii wide nocase
        $d1 = "DisableRealtimeMonitoring" ascii wide nocase
        $d2 = "DisableBehaviorMonitoring" ascii wide nocase
        $d3 = "DisableIOAVProtection" ascii wide nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and $s1 and 1 of ($d*)
}
