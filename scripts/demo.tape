# vhs tape — records the tamper demo as a GIF.
# Install vhs (https://github.com/charmbracelet/vhs), then: vhs scripts/demo.tape
# Produces scripts/demo.gif.
Output scripts/demo.gif

Set FontSize 18
Set Width 1100
Set Height 700
Set Padding 18

Type "cargo build --release --quiet" Enter
Sleep 3s

Type "VERITRACE_BIN=./target/release/veritrace bash scripts/demo.sh" Enter
Sleep 6s
