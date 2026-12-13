Output docs/assets/vmcrate-demo.gif
Set Shell zsh
Set FontSize 16
Set Width 1600
Set Height 900
Set Theme "Catppuccin Mocha"
Set TypingSpeed 45ms

Type `export DEMO="$HOME/Dev/vmcrate-readme-demo"`
Enter
Type `mkdir -p "$DEMO/home" "$DEMO/project"`
Enter
Type `echo 'hello from an isolated guest' > "$DEMO/project/README.txt"`
Enter
Type `export HOME="$DEMO/home" VMCRATE_STATE_DIR="$DEMO/state" VMCRATE_ALLOWED_MOUNT_ROOTS="$DEMO" VMCRATE_LOCALE=en`
Enter
Type `./target/release/vmcrate init`
Enter
Sleep 2s
Type `./target/release/vmcrate create demo --os macos --mount "$DEMO/project:work"`
Enter
Sleep 2s
Type `./target/release/vmcrate start demo`
Enter
Sleep 8s
Type `./target/release/vmcrate keyinstall demo`
Enter
Sleep 2s
Type `./target/release/vmcrate exec demo uname -m`
Enter
Sleep 2s
Type `./target/release/vmcrate stop demo`
Enter
Sleep 2s
Type `./target/release/vmcrate rm demo -f`
Enter
Sleep 2s
Sleep 4s
