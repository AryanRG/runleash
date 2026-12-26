# From the repository root, run vhs assets/demo.tape with runleash on PATH.
Output assets/demo.gif
# Linux recording tools: VHS 2.0.1, ttyd, Chromium, FFmpeg, DejaVu Sans Mono, Python 3 and GNU grep.
Set Shell bash
Set FontFamily "DejaVu Sans Mono"
Set FontSize 26
Set Width 776
Set Height 416
Set Padding 28
Set LineHeight 1.2
Set Framerate 15
Set CursorBlink false
Set Theme { "name": "Dispatch", "background": "#111416", "foreground": "#F6F5F1", "yellow": "#FFCC00", "brightYellow": "#FFCC00", "red": "#FF8278", "brightRed": "#FF8278", "cursor": "#FFCC00" }
Hide
Set TypingSpeed 1ms
Type "export PS1='\[\e[1;33m\]$ \[\e[0m\]'; set +m; source assets/demo.sh || exit 1"
Enter
Sleep 1s
Ctrl+L
Show
Set TypingSpeed 39ms
Type "runleash status | slots"
Enter
Sleep 3s
Hide
Set TypingSpeed 1ms
Type `touch "$work/grow"; wait "$compile"; code=$?`
Enter
Sleep 1s
Ctrl+L
Show
Set TypingSpeed 45ms
Type "stop_reason"
Enter
Sleep 1s
Type `echo "exit $code"`
Enter
Sleep 1.8s
Type "runleash status | slots"
Enter
Sleep 3.4s
Hide
Set TypingSpeed 1ms
Type "finish_demo"
Enter
Sleep 10s
