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
        let mut len = 0;
        while *p.add(len) != 0 {
            len += 1;
        }
        if len == 0 {
            break;
        }
        eprintln!(
            "{}",
            String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
        );
        p = p.add(len + 1);
    }
}

unsafe fn append_to_env(block: *const u16, name: &str, value: &str) -> Vec<u16> {
    // Find where the block ends (the empty string before the final null)
    let mut end = 0;
    loop {
        let start = end;
        while *block.add(end) != 0 {
            end += 1;
        }
        if end == start {
            break;
        }
        end += 1; // include null
    }

    // Copy existing entries, drop the final terminator
    let mut env = std::slice::from_raw_parts(block, end).to_vec();
    env.extend(format!("{name}={value}").encode_utf16());
    env.push(0); // terminates the new entry
    env.push(0); // terminates the block
    env
}
pub fn start_hidden_process(command_string: &str) -> bool {
    unsafe {
        let current_env = GetEnvironmentStringsW();
        if current_env.is_null() {
            return false;
        }

        let new_env = append_to_env(current_env.0, "__COMPAT_LAYER", "RunAsInvoker");
        FreeEnvironmentStringsW(current_env).expect("Failed to Free Envirorment String");
        dump_env_block(new_env.as_ptr());
        println!("COMMAND: {}", command_string);

        let mut startup_info: STARTUPINFOW = unsafe { core::mem::zeroed() };
        let mut process_info: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        startup_info.dwFlags = STARTF_USESHOWWINDOW;
        startup_info.wShowWindow = SW_HIDE.0 as u16;

        println!("Lanching hidden process {}", command_string);

        //let command_string_w = widestring::u16cstr!(command_string);

        let mut fixed_command_line = to_wide(command_string);

        let success = CreateProcessW(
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
            return false;
        }

        println!("Successfully create process");
        CloseHandle(process_info.hProcess).expect("Failed to close handle to process");
        CloseHandle(process_info.hThread).expect("Failed to close handle to thread");
    }
    true
}