rule Asgard_Test_Marker : lab test
{
    meta:
        description = "Plain-text marker used by Asgard tests"
        author = "Asgard tests"
        score = 50
    strings:
        $marker = "ASGARD-TEST-MARKER"
        $hex = { 41 53 47 41 52 44 2D 48 45 58 }
    condition:
        any of them
}

rule Asgard_Test_PE
{
    meta:
        description = "Any PE file (MZ header and PE signature)"
    condition:
        uint16(0) == 0x5A4D and uint32(uint32(0x3C)) == 0x00004550
}
