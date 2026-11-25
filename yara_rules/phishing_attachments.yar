rule Phish_HTML_Credential_Harvesting
{
    meta:
        description = "Detects HTML attachment containing credential harvesting form patterns"
        severity = "High"
        mitre = "T1566.001"
    strings:
        $form = "<form" nocase
        $pass = "type=\"password\"" nocase
        $pass2 = "type='password'" nocase
        $login1 = "verify your account" nocase
        $login2 = "sign in" nocase
        $login3 = "password" nocase
        $obf1 = "atob(" nocase
        $obf2 = "eval(" nocase
        $obf3 = "document.write(" nocase
    condition:
        ($form and ($pass or $pass2)) or (($pass or $pass2) and any of ($login*)) or (any of ($obf*) and ($pass or $pass2))
}

rule Suspicious_Office_Macro_Indicators
{
    meta:
        description = "Detects VBA macro auto-execution and shell invocation strings in attachments"
        severity = "Critical"
        mitre = "T1566.001"
    strings:
        $auto1 = "AutoOpen" nocase
        $auto2 = "Document_Open" nocase
        $auto3 = "Workbook_Open" nocase
        $vba = "vbaProject.bin" nocase
        $exec1 = "WScript.Shell" nocase
        $exec2 = "ShellExecute" nocase
        $exec3 = "powershell" nocase
        $exec4 = "cmd.exe" nocase
    condition:
        ($vba and any of ($auto*, $exec*)) or (any of ($auto*) and any of ($exec*))
}

rule Suspicious_Script_Dropper
{
    meta:
        description = "Detects suspicious PowerShell/VBScript/JS download and execution cradles"
        severity = "Critical"
        mitre = "T1059"
    strings:
        $ps1 = "Invoke-WebRequest" nocase
        $ps2 = "DownloadString" nocase
        $ps3 = "DownloadFile" nocase
        $ps4 = "-EncodedCommand" nocase
        $ps5 = "FromBase64String" nocase
        $vbs1 = "CreateObject(\"WScript.Shell\")" nocase
        $vbs2 = "MSXML2.XMLHTTP" nocase
        $vbs3 = "ADODB.Stream" nocase
    condition:
        any of ($ps*) or 2 of ($vbs*)
}

rule Suspicious_PE_Executable_Header
{
    meta:
        description = "Detects Windows PE executable header"
        severity = "High"
        mitre = "T1204.002"
    strings:
        $mz = { 4D 5A }
        $pe = "This program cannot be run in DOS mode" ascii
    condition:
        $mz at 0 and $pe
}

rule Suspicious_PDF_Active_Content
{
    meta:
        description = "Detects PDF files containing embedded JavaScript, Launch actions, or OpenAction"
        severity = "High"
        mitre = "T1566.001"
    strings:
        $pdf = "%PDF-"
        $js = "/JavaScript"
        $js2 = "/JS"
        $open = "/OpenAction"
        $launch = "/Launch"
        $aa = "/AA"
    condition:
        $pdf at 0 and ($launch or ($open and ($js or $js2)) or ($aa and ($js or $js2)))
}
