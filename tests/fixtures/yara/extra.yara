rule Asgard_Test_Greeting
{
    strings:
        $v2 = "version two"
    condition:
        $v2
}
