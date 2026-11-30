rule Exercise1_Find_Flag
{
    strings:
        $flag = /THM\{[^}]+\}/
    condition:
        $flag
}
