/*
 * Webshell Detection YARA Rules
 * Detects common PHP, ASP, JSP webshells
 */

rule webshell_php_generic {
    meta:
        description = "Generic PHP webshell detection"
        severity = "critical"
        author = "BLAST"
    strings:
        $eval = "eval("
        $assert = "assert("
        $preg_replace = "preg_replace"
        $create_function = "create_function"
        $system = "system("
        $exec = "exec("
        $shell_exec = "shell_exec("
        $passthru = "passthru("
        $proc_open = "proc_open("
        $popen = "popen("
        $pcntl_exec = "pcntl_exec("
        $backticks = "`"
        $base64_decode = "base64_decode"
        $gzuncompress = "gzuncompress"
        $gzinflate = "gzinflate"
        $str_rot13 = "str_rot13"
        $strrev = "strrev"
        $request = "$_REQUEST"
        $post = "$_POST"
        $get = "$_GET"
        $files = "$_FILES"
    condition:
        any of ($eval, $assert, $preg_replace, $create_function, $system, $exec, $shell_exec, $passthru, $proc_open, $popen, $pcntl_exec) and
        any of ($base64_decode, $gzuncompress, $gzinflate, $str_rot13, $strrev, $backticks) and
        any of ($request, $post, $get, $files)
}

rule webshell_php_c99 {
    meta:
        description = "C99 PHP webshell signature"
        severity = "critical"
        author = "BLAST"
    strings:
        $c99 = "c99shell"
        $c99_v = "c99"
        $login = "login"
        $pass = "pass"
    condition:
        all of ($c99, $c99_v, $login, $pass)
}

rule webshell_php_r57 {
    meta:
        description = "R57 PHP webshell signature"
        severity = "critical"
        author = "BLAST"
    strings:
        $r57 = "r57shell"
        $safe_mode = "safe_mode"
        $disable_functions = "disable_functions"
    condition:
        all of ($r57, $safe_mode, $disable_functions)
}

rule webshell_asp_generic {
    meta:
        description = "Generic ASP/ASP.NET webshell"
        severity = "critical"
        author = "BLAST"
    strings:
        $wscript = "WScript.Shell"
        $shell = "Shell.Application"
        $exec = "Exec("
        $run = "Run("
        $cmd = "cmd.exe"
        $request = "Request."
        $server = "Server."
    condition:
        any of ($wscript, $shell) and any of ($exec, $run, $cmd) and any of ($request, $server)
}

rule webshell_jsp_generic {
    meta:
        description = "Generic JSP webshell"
        severity = "critical"
        author = "BLAST"
    strings:
        $runtime = "Runtime.getRuntime()"
        $exec = "exec("
        $process = "Process"
        $inputstream = "InputStream"
        $buffered = "BufferedReader"
        $request = "request.getParameter"
        $session = "session.getAttribute"
    condition:
        $runtime and $exec and $process and any of ($inputstream, $buffered) and any of ($request, $session)
}

rule webshell_perl_generic {
    meta:
        description = "Generic Perl webshell"
        severity = "high"
        author = "BLAST"
    strings:
        $open = "open("
        $pipe = "|"
        $system = "system("
        $exec = "exec("
        $backticks = "`"
        $cgi = "CGI"
        $param = "param("
    condition:
        any of ($open, $system, $exec) and $pipe and any of ($backticks, $cgi, $param)
}

rule webshell_python_generic {
    meta:
        description = "Generic Python webshell"
        severity = "high"
        author = "BLAST"
    strings:
        $subprocess = "subprocess"
        $popen = "Popen("
        $os_system = "os.system"
        $os_popen = "os.popen"
        $commands = "commands"
        $getstatusoutput = "getstatusoutput"
        $getoutput = "getoutput"
        $request = "request."
        $flask = "Flask"
        $django = "Django"
    condition:
        any of ($subprocess, $os_system, $os_popen, $commands) and any of ($popen, $getstatusoutput, $getoutput) and any of ($request, $flask, $django)
}