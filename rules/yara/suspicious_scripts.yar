rule Suspicious_PowerShell_Download
{
    meta:
        description = "PowerShell download cradle patterns"
        author = "APTIR"
        severity = "high"
    strings:
        $a = "Invoke-WebRequest" nocase
        $b = "Net.WebClient" nocase
        $c = "Start-BitsTransfer" nocase
        $d = "wget" nocase
        $e = "curl" nocase
    condition:
        any of them
}

rule Windows_PE_Executable
{
    meta:
        description = "Windows PE executable file"
        author = "APTIR"
    strings:
        $mz = { 4D 5A }
    condition:
        $mz at 0
}

rule ELF_Executable
{
    meta:
        description = "ELF executable file"
        author = "APTIR"
    strings:
        $elf = { 7F 45 4C 46 }
    condition:
        $elf at 0
}

rule PDF_Document
{
    meta:
        description = "PDF document"
        author = "APTIR"
    strings:
        $pdf = "%PDF-"
    condition:
        $pdf at 0
}

rule PDF_With_JavaScript
{
    meta:
        description = "PDF with embedded JavaScript"
        author = "APTIR"
        severity = "medium"
    strings:
        $pdf = "%PDF-"
        $js = "/JavaScript"
        $js2 = "/JS"
    condition:
        $pdf at 0 and any of ($js, $js2)
}

rule UPX_Packed
{
    meta:
        description = "UPX packed executable"
        author = "APTIR"
    strings:
        $upx0 = "UPX0"
        $upx1 = "UPX1"
        $upx2 = "UPX!"
    condition:
        any of them
}

rule Base64_Encoded_Payload
{
    meta:
        description = "Possible base64 encoded payload"
        author = "APTIR"
    strings:
        $b64 = "base64_decode"
        $atob = "atob("
    condition:
        any of them
}

rule Credential_Theft_Reference
{
    meta:
        description = "Credential theft tool reference"
        author = "APTIR"
        severity = "critical"
    strings:
        $mimikatz = "mimikatz" nocase
        $lsass = "lsass" nocase
        $sam = "\\SAM" nocase
    condition:
        any of them
}
