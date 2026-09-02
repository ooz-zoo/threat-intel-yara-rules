rule SnakeKeyLogger_Remington_Specific
{
    meta:
        description = "Detects corrupt snake keylogger Remington version"
        author = "malhawk"
        date = "2026-09-01"
        reference = "https://www.malhawk.xyz/blog/blog8"

    strings:
        $productname = "Remington.exe" ascii wide nocase
        $brand = "VIP Recovery" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        $productname and $brand
}

rule SnakeKeyLogger_Remington_Generic
{
    meta:
        description = "Detects snake keylogger on a broader baseline"
        author = "malhawk"
        date = "2026-09-01"
        reference = "https://www.malhawk.xyz/blog/blog8"

    strings:
        $productname = "Remington.exe" ascii wide nocase
        $brand = "VIP Recovery" ascii wide nocase
        $php_password = "P1.php" ascii wide nocase
        $php_keylogger = "P2.php" ascii wide
        $php_screenshot = "P3.php" ascii wide
        $php_cookies = "P4.php" ascii wide
        $php_autofill = "P5.php" ascii wide
        $php_history = "P6.php" ascii wide
        $php_downloads = "P8.php" ascii wide
        $php_creditcard = "P9.php" ascii wide
        $device_wifi_key_fetch_regex = "Key Content * : (?<after>.*)" ascii wide nocase
        $timer1 = "Keyboard_TimerTo_Send" ascii wide nocase
        $timer2 = "Repeat_PW_Timer" ascii wide nocase
        $timer3 = "Clip_TimerTo_Collect" ascii wide nocase
        $timer4 = "Screen_TimerTo_Collect" ascii wide nocase
        $antibot_sandbox = "EnabledAntiBot" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and
        ($productname or $brand) and
        ( 4 of ($php*) or 3 of ($timer*) or $device_wifi_key_fetch_regex or $antibot_sandbox )
}
