# Ghostlybuffer
A tuned and modified implementation of the process injection PhantomBuffer technique shown by [Zero Salarium](https://www.zerosalarium.com/) by using the `SendMessage` WinAPI

This is my first try to make a full loader in rust, the code is bit messy, but it works....
Feedback is greatly appreciated

> [!NOTE]
> This technique was tested against 3 EDRs and none of the responded correctly as of 12/1/2026

## Changes from the original PhantomBuffer
- Embedded encrypted payload option [embed_shellcode.rs](https://github.com/dovelus/ghostlybuffer-rs/blob/master/src/embed_shellcode.rs)
- Fix for large payload by firstly signaling the GUI app with `EM_SETLIMITTEXT` to increase the Edit Control buffer [message.rs:29](https://github.com/dovelus/ghostlybuffer-rs/blob/01d64b5e0dadcc2736810dd56d7dce05e48769bd/src/message.rs#L29)
- Chunked write for large payloads [message.rs:52](https://github.com/dovelus/ghostlybuffer-rs/blob/01d64b5e0dadcc2736810dd56d7dce05e48769bd/src/message.rs#L52)
- Better identification of the remotely allocated payload by page type and size [src/inject.rs:140](https://github.com/dovelus/ghostlybuffer-rs/blob/01d64b5e0dadcc2736810dd56d7dce05e48769bd/src/inject.rs#L140)
- Automatic identification of HWID

## Build
For better portability always build with `RUSTFLAGS="-C target-feature=+crt-static"` or just define it `.cargo/config.toml`: 
```toml
[build]
rustflags = ["-C", "target-feature=+crt-static"]
```
## Payload Embedding
In the `build.rs` you can find a variable named `DEFAULT_PAYLOAD` that is used by `shelly` (Thanks MalDev Accademy) to encrypt the payload and write the `src/embed_shellcode.rs` that as you may have guessed holds the payload embedded in the executable.

The payload is under `payloads` the one used by default is a shellcode built with [Stardust](https://github.com/Cracked5pider/Stardust) you can find its source code in `payloads/main.cc` then encoded with with `msfvenom` with the command:
```bash
cat stardust_calc.bin | msfvenom -p - --arch x64 --platform windows -e x64/xor_dynamic -b '\x00' -i 2 -f raw >
stardust_calc_nullfree.bin
```

### Interactive build
This build a full command line interface that allows current windows enum, inject in an already existing process or spawn a new one. 
This even allows to pass using the `--shellcode` or `-s` flag a `.bin` file having the null-free shellcode, or you can pass `--embedded` to use the embedded one in the executable
```bash
cargo build --release
```

### Non-interactive build
This build a non-interactive version where you simply run it with the embedded shellcode
```bash
cargo build --release --no-default-features
```

## Showroom

### Sliver staged (NO EDR only Defender)
![](./assets/SliverSendMessage_Staged_pt1.png)
![](./assets/SliverSendMessage_Staged.png)

## Acknowledgements
- [Maldev Academy](https://maldevacademy.com/) - Thanks for all the resources and learning material
- [Zero Salarium](https://www.zerosalarium.com/) - For the research about `SendMessage`
- [5pider](https://github.com/Cracked5pider) - For Stardust PIC template used during testing
