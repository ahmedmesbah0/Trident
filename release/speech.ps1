Add-Type -AssemblyName System.Speech
$speaker=New-Object System.Speech.Synthesis.SpeechSynthesizer
$speaker.SelectVoice('Microsoft Zira Desktop')
$speaker.Rate=-1
$i=0
foreach ($part in ((Get-Content release/narration.txt -Raw).Trim() -split '\r?\n\r?\n')) {
$i++
$speaker.SetOutputToWaveFile("$PWD\local\page$i.wav")
$speaker.Speak($part)
$speaker.SetOutputToNull()
}
$speaker.Dispose()
