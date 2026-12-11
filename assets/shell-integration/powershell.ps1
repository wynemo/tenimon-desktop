# Prompt wrapping approach adapted from ELYTerminal (MIT); see licenses/elyterminal-MIT.txt.
# Installed only in this new session, after the user's normal profiles have run.
# Keep the existing prompt, including Starship/Oh My Posh, and its return value.
# Older PSReadLine restores the console background between tokens, then its
# stock default-token color changes only the foreground. Reset both channels
# for plain arguments so they do not inherit a black console background.
# Do this in the session, after profiles, without replacing custom token colors.
try {
    if (Get-Command Get-PSReadLineOption -ErrorAction Ignore) {
        $tenimonReadLineOptions = Get-PSReadLineOption
        $tenimonEscape = [string][char]27
        if ($tenimonReadLineOptions.DefaultTokenColor -eq ($tenimonEscape + '[37m') -or
            $tenimonReadLineOptions.DefaultTokenColor -eq ($tenimonEscape + '[97m')) {
            Set-PSReadLineOption -Colors @{ Default = ($tenimonEscape + '[39;49m') } -ErrorAction Stop
        }
    }
} catch { }
$global:TenimonDirectoryOriginalPrompt = $function:prompt
$global:TenimonDirectoryToken = '__TENIMON_DIRECTORY_TOKEN__'
function global:prompt {
    $tenimonPreviousSuccess = $?
    # Restore the preceding failure status before invoking the user's prompt.
    if (-not $tenimonPreviousSuccess) { Write-Error '' -ErrorAction Ignore }
    $tenimonPromptText = & $global:TenimonDirectoryOriginalPrompt
    $tenimonUri = 'file:///'
    $tenimonSuffix = ':unavailable'
    try {
        $tenimonLocation = $executionContext.SessionState.Path.CurrentLocation
        if ($tenimonLocation.Provider.Name -eq 'FileSystem') {
            $tenimonFileUri = [System.Uri]($tenimonLocation.ProviderPath)
            if ($tenimonFileUri.IsAbsoluteUri -and $tenimonFileUri.IsFile) {
                $tenimonUri = $tenimonFileUri.AbsoluteUri
                $tenimonSuffix = ''
            }
        }
    } catch { }
    try {
        # A shell prompt does not consume VT mouse reports. ConPTY or a child
        # application can leave tracking enabled, even when PSReadLine clears
        # ENABLE_MOUSE_INPUT without changing the native console mode. Reset
        # tracking explicitly on every return to the prompt, before ReadLine.
        # Applications launched by the user can enable it again as needed.
        $tenimonMouseReset = ([string][char]27 + '[?1000l') +
            ([string][char]27 + '[?1002l') +
            ([string][char]27 + '[?1003l') +
            ([string][char]27 + '[?1005l') +
            ([string][char]27 + '[?1006l') +
            ([string][char]27 + '[?1015l') +
            ([string][char]27 + '[?1016l')
        # The fragment is session-local metadata, never part of the file path.
        # Do not export the token to child programs (in particular ssh).
        [Console]::Write($tenimonMouseReset + ('{0}]7;{1}#tenimon-cwd={2}{3}{4}' -f [char]27, $tenimonUri, $global:TenimonDirectoryToken, $tenimonSuffix, [char]7))
    } catch { }
    $tenimonPromptText
}
