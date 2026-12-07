rule detect_powershell_PSHOME_iex_obfuscation {
   meta:
      description = "detects buildup of IEX command for in-memory execution"
      author = "malhawk"
      reference = "https://www.malhawk.xyz/blog/blog9"

   strings:
      $iex = /\$pshome\s*\[\s*\d+\s*\]\s*\+\s*\$pshome\s*\[\s*\d+\s*\]\s*\+\s*['"]x['"]/ nocase
   
   condition:
      $iex
}

rule detect_powershell_formatting
{
    meta:
        description = "detects PowerShell format operator filled with [char] codes, repeated in one script"
        author = "malhawk"
        reference = "https://www.malhawk.xyz/blog/blog9"

    strings:
        $ps_format = /-f\s*\[char\]\d+(\s*,\s*\[char\]\d+)+/ nocase

    condition:
        $ps_format
}

rule detect_bitsadmin_script_download_execution
{
    meta:
        description = "detects BITSAdmin download job chained to cscript execution"
        author = "malhawk"
        reference = "https://www.malhawk.xyz/blog/blog9"

    strings:
        $bits = "bitsadmin /transfer" ascii wide nocase
        $options = "/download /priority foreground" ascii wide nocase
        $cs   = "cscript /B /Nologo" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        $bits and $options and $cs and
        @cs[1] > @bits[1] and (@cs[1] - @bits[1]) < 500
}
