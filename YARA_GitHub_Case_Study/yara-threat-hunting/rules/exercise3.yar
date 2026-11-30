rule Exercise3_Find_Base64
{
    strings:
        $flag = "THM{This was a really fun exercise}" base64
    condition:
        $flag
}
