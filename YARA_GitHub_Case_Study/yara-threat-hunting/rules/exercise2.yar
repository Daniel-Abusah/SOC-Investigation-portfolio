rule Exercise2_Find_Strings
{
    strings:
        $s1 = "Yet another" ascii wide nocase
        $s2 = "Ridiculous acronym" ascii wide nocase
    condition:
        all of them
}
