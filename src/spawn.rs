use std::error::Error;
use std::os::raw::c_void;

use windows::{
    Win32::{
        Foundation::{CloseHandle, GetLastError},
        System::{
            Environment::{FreeEnvironmentStringsW, GetEnvironmentStringsW},
            Threading::{
                CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, PROCESS_INFORMATION,
                STARTF_USESHOWWINDOW, STARTUPINFOW,
            },
        },
        UI::WindowsAndMessaging::SW_HIDE,
    },
    core::PWSTR,
};

fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

unsafe fn dump_env_block(mut p: *const u16) {
    loop {
        let mut len: usize = 0;
        while unsafe {*p.add(len)} != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        eprintln!(
            "{}",
            unsafe {String::from_utf16_lossy(std::slice::from_raw_parts(p, len))}
        );
        p = unsafe {p.add(len + 1)};
    }
}

unsafe fn append_to_env(block: *const u16, name: &str, value: &str) -> Vec<u16> {
    // Find where the block ends (the empty string before the final null)
    let mut end: usize = 0;
    loop {
        let start: usize = end;
        while unsafe {*block.add(end)} != 0 {
            end += 1;
        }
        if end == start {
            break;
        }
        end += 1; // include null
    }

    // Copy existing entries, drop the final terminator
    let mut env: Vec<u16> = unsafe { std::slice::from_raw_parts(block, end).to_vec() };
    env.extend(format!("{name}={value}").encode_utf16());
    env.push(0); // terminates the new entry
    env.push(0); // terminates the block
    env
}
pub fn start_hidden_process(command_string: &str) -> Result<u32, Box<dyn Error>> {
    unsafe {
        let current_env: PWSTR = GetEnvironmentStringsW();
        if current_env.is_null() {
            return Err("GetEnvironmentStringsW failed".into());
        }

        let new_env: Vec<u16> = append_to_env(current_env.0, "__COMPAT_LAYER", "RunAsInvoker");
        FreeEnvironmentStringsW(current_env).expect("Failed to Free Environment String");
        dump_env_block(new_env.as_ptr());
        println!("COMMAND: {}", command_string);

        let startup_info: STARTUPINFOW = STARTUPINFOW {
            cb: Default::default(),
            lpReserved: Default::default(),
            lpDesktop: Default::default(),
            lpTitle: Default::default(),
            dwX: 0,
            dwY: 0,
            dwXSize: 0,
            dwYSize: 0,
            dwXCountChars: 0,
            dwYCountChars: 0,
            dwFillAttribute: 0,
            dwFlags: STARTF_USESHOWWINDOW,
            wShowWindow: SW_HIDE.0 as u16,
            cbReserved2: 0,
            lpReserved2: Default::default(),
            hStdInput: Default::default(),
            hStdOutput: Default::default(),
            hStdError: Default::default(),
        };
        let mut process_info: PROCESS_INFORMATION = PROCESS_INFORMATION::default();

        println!("Launching hidden process {}", command_string);

        //let command_string_w = widestring::u16cstr!(command_string);

        let mut fixed_command_line: Vec<u16> = to_wide(command_string);

        let success: Result<(), windows::core::Error> = CreateProcessW(
            None,
            Some(PWSTR(fixed_command_line.as_mut_ptr())),
            None,
            None,
            false,
            CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT,
            Some(new_env.as_ptr() as *const c_void),
            None,
            &startup_info,
            &mut process_info,
        );

        if success.is_err() {
            println!("Failed to create hidden process {:?}", GetLastError());
            return Err("Failed to create hidden process".into());
        }

        println!("Successfully create process");
        CloseHandle(process_info.hProcess).expect("Failed to close handle to process");
        CloseHandle(process_info.hThread).expect("Failed to close handle to thread");
        Ok(process_info.dwProcessId)
    }
}