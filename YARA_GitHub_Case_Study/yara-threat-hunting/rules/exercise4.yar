rule Exercise4_Find_XOR
{
    strings:
        $flag = "THM{FoundSomethingHidden}" xor
    condition:
        $flag
}
