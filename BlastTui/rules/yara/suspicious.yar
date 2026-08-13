/*
 * Suspicious Files and Behaviors YARA Rules
 * Detects suspicious file characteristics and behaviors.
 *
 * NOTE: Valid YARA 4.5 syntax. The scan roots are already restricted to
 * /tmp, /var/tmp, /dev/shm, /home, /opt via yara.allowed_scan_roots, so
 * path-based checks (filepath/filename) are intentionally omitted.
 */

import "math"

rule suspicious_executable_in_temp {
    meta:
        description = "Executable file in temporary directory"
        severity = "high"
        author = "BLAST"
    strings:
        $elf = { 7f 45 4c 46 }
        $mz = { 4d 5a }
        $shebang = "#!"
    condition:
        (any of ($elf, $mz, $shebang) at 0)
}

rule suspicious_large_file_in_temp {
    meta:
        description = "Unusually large file in temp directory"
        severity = "medium"
        author = "BLAST"
    condition:
        filesize > 100MB
}

rule suspicious_entropy {
    meta:
        description = "High entropy file (possible packed/encrypted malware)"
        severity = "medium"
        author = "BLAST"
    condition:
        math.entropy(0, filesize) > 7.5 and filesize > 1KB and filesize < 10MB
}

rule suspicious_packed_binary {
    meta:
        description = "Known packer signatures"
        severity = "high"
        author = "BLAST"
    strings:
        $upx = "UPX!"
        $upx1 = "UPX0"
        $upx2 = "UPX1"
        $aspack = "aPACK"
        $petite = "Petite"
        $fsg = "FSG!"
        $mp = "MPRESS"
        $yoda = "Yoda"
    condition:
        any of ($upx, $upx1, $upx2, $aspack, $petite, $fsg, $mp, $yoda) at 0
}

rule suspicious_powershell_encoded {
    meta:
        description = "PowerShell encoded command"
        severity = "high"
        author = "BLAST"
    strings:
        $encoded = /-e[nc]?\s*[A-Za-z0-9+\/=]{50,}/
        $bypass = "-exec bypass"
        $noprofile = "-nop"
        $windowstyle = "-w hidden"
    condition:
        $encoded and any of ($bypass, $noprofile, $windowstyle)
}

rule suspicious_certutil {
    meta:
        description = "Certutil used for downloading/encoding (LOLBIN)"
        severity = "high"
        author = "BLAST"
    strings:
        $certutil = "certutil"
        $decode = "-decode"
        $urlcache = "-urlcache"
        $split = "-split"
    condition:
        $certutil and any of ($decode, $urlcache, $split)
}

rule suspicious_mshta {
    meta:
        description = "Mshta used for executing remote code (LOLBIN)"
        severity = "high"
        author = "BLAST"
    strings:
        $mshta = "mshta"
        $http = "http://"
        $javascript = "javascript:"
        $vbscript = "vbscript:"
    condition:
        $mshta and any of ($http, $javascript, $vbscript)
}

rule suspicious_regsvr32 {
    meta:
        description = "Regsvr32 used for script execution (LOLBIN)"
        severity = "high"
        author = "BLAST"
    strings:
        $regsvr32 = "regsvr32"
        $scrobj = "scrobj.dll"
        $http = "http://"
        $s = "/s"
        $n = "/n"
        $u = "/u"
        $i = "/i"
    condition:
        $regsvr32 and any of ($scrobj, $http) and any of ($s, $n, $u, $i)
}

rule suspicious_rundll32 {
    meta:
        description = "Rundll32 used for executing DLL exports (LOLBIN)"
        severity = "high"
        author = "BLAST"
    strings:
        $rundll32 = "rundll32"
        $dll = ".dll"
        $entry = ","
        $http = "http://"
    condition:
        $rundll32 and $dll and $entry and (any of ($http))
}

rule suspicious_wmic {
    meta:
        description = "WMIC used for process creation (LOLBIN)"
        severity = "high"
        author = "BLAST"
    strings:
        $wmic = "wmic"
        $process = "process"
        $call = "call"
        $create = "create"
        $command = "command"
    condition:
        $wmic and $process and $call and $create and $command
}
