use widestring::U16CString;
use windows::Win32::Foundation::{CloseHandle, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows::Win32::System::Threading::{
    CREATE_NO_WINDOW, CreateProcessW, GetExitCodeProcess, PROCESS_INFORMATION,
    STARTF_USESHOWWINDOW, STARTUPINFOW, TerminateProcess, WaitForSingleObject,
};
use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;
use windows::core::{HSTRING, PWSTR};


// Uses cdb.exe to change RIP registry of a give PID and TID
pub fn change_thread_rip(
    cdb_path: U16CString,
    process_id: u32,
    main_thread_id: u32,
    new_rip: usize,
    timeout: u32,
) -> bool {
    let body: String = format!("~~[{:x}]s; r rip=0x{:X}; qd", main_thread_id, new_rip);
    let cmd_line: String = format!(
        "\"{}\" -p {} -c \"{}\"",
        cdb_path.display(),
        process_id,
        body
    );
    
    println!("[+] CMD LINE: {}", cmd_line);

    let startup_info: STARTUPINFOW = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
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

    let cmd_line_buff: HSTRING = HSTRING::from(cmd_line);

    unsafe {
        let result: Result<(), windows::core::Error> = CreateProcessW(
            None,
            Some(PWSTR(cmd_line_buff.as_ptr() as *mut u16)),
            None,
            None,
            false,
            CREATE_NO_WINDOW,
            None,
            None,
            &startup_info,
            &mut process_info,
        );
        if result.is_err() {
            return false;
        }
        let wait_result: windows::Win32::Foundation::WAIT_EVENT =
            WaitForSingleObject(process_info.hProcess, timeout);
        if wait_result == WAIT_TIMEOUT {
            println!("[!] cdb.exe timeout reached");
            TerminateProcess(process_info.hProcess, 1)
                .expect("!!!!! Can't terminate process !!!!!");
        }
        let mut exit_code: u32 = 0;
        GetExitCodeProcess(process_info.hProcess, &mut exit_code)
            .expect("!!!!! Can't get exit code !!!!!");

        CloseHandle(process_info.hProcess).expect("CloseHandle failed!");
        CloseHandle(process_info.hThread).expect("CloseHandle failed!");
        
        println!("[+] cdb.exe exit code: {}", exit_code);

        wait_result == WAIT_OBJECT_0
    }
}
