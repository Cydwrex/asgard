/*
 * Harmless sample rules shipped with Asgard for learning and for checking that
 * YARA works. They describe file formats, not malware. A match is an
 * observation, not a verdict.
 */

rule Sample_PE_File : format
{
    meta:
        description = "Windows PE file (MZ header and PE signature)"
        author = "Asgard"
        severity = "info"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}

rule Sample_ELF_File : format
{
    meta:
        description = "Linux/Unix ELF executable or library"
        author = "Asgard"
        severity = "info"
    condition:
        uint32(0) == 0x464C457F
}

rule Sample_ZIP_Archive : format
{
    meta:
        description = "ZIP container (also DOCX, XLSX, JAR, APK)"
        author = "Asgard"
        severity = "info"
    condition:
        uint32(0) == 0x04034B50
}

rule Sample_PDF_Document : format
{
    meta:
        description = "PDF document"
        author = "Asgard"
        severity = "info"
    strings:
        $header = "%PDF-"
    condition:
        $header at 0
}

rule Sample_EICAR_Test_String : test
{
    meta:
        description = "EICAR anti-virus test string (harmless, used to test scanners)"
        author = "Asgard"
    strings:
        $eicar = "EICAR-STANDARD-ANTIVIRUS-TEST-FILE"
    condition:
        $eicar
}
