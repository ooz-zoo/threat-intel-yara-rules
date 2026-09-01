rule SnakeKeyLogger_Remington_Specific 
{
    meta:
        description = "Detects corrupt snake keylogger corrupt Remington version"
        author = "malhawk"
        date = "2026-09-01"

    strings:
        $productname = "Remington.exe" ascii wide nocase
        $pattern = "VIP Recovery" ascii wide nocase
    
    condition:
        uint16(0) == 0x5A4D and
        $filename and 
        $pattern
}

rule SnakeKeyLogger_Remington_Generic
{
    meta:
        description = "Detects snake keylogger on a broader baseline"
        author = "malhawk"
        date = "2026-09-01"

    strings:
        $productname = "Remington.exe" ascii wide nocase
        $pattern = "VIP Recovery" ascii wide nocase
        $password_php = "P1.php" ascii wide
        $keylogger_php = "P2.php" ascii wide
        $screenshot_php = "P3.php" ascii wide
        $cookies_php = "P4.php" ascii wide
        $autofill_php = "P5.php" ascii wide
        $history_php = "P6.php" ascii wide
        $downloads = "P8.php" ascii wide
        $creditcard_php = "P9.php" ascii wide
        $device_wifi_history_creds = "netsh wlan show profile key=clear" ascii wide nocase
        $timer1 = "Keyboard_TimerTo_Send" ascii wide nocase
        $timer2 = "Repeat_PW_Timer" ascii wide nocase
        $timer3 = "Clip_TimerTo_Collect" ascii wide nocase
        $timer4 = "Screen_TimerTo_Collect" ascii wide nocase
        $antibot = "EnabledAntiBot" ascii wide nocase
        $botclean = "$BotClean$" ascii wide nocase
        $waitingforempty = "$waitingforempty$" ascii wide nocase

    condition:
        uint16(0) == 0x5A4D and 
        ($filename or $pattern) and
        (
            4 of ($php*) or 
            3 of ($timer*) or
            $device_wifi_history_creds
        )
}

