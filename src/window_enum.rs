use windows::Win32::Foundation::{CloseHandle, HWND, LPARAM, MAX_PATH};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
};

use crate::thread_enum::get_main_thread_id;
use windows::core::{BOOL, PWSTR};

#[derive(Debug, Clone)]
pub struct GUIWindow {
    pub process_name: String,
    pub window_title: String,
    pub process_id: u32,
    pub main_thread_id: u32,
    pub control_text: String,
    pub hwnd: usize,
}


// Gets window text
fn get_window_text(hwnd: HWND) -> Option<String> {
    // GetWindowTextLengthW returns the length without the null terminator
    let len: i32 = unsafe { GetWindowTextLengthW(hwnd) };
    if len == 0 {
        return None; // empty title or failure
    }

    let mut buffer: Vec<u16> = vec![0u16; len as usize + 1]; // +1 for the null terminator
    let copied: i32 = unsafe { GetWindowTextW(hwnd, &mut buffer) };

    (copied > 0).then(|| String::from_utf16_lossy(&buffer[..copied as usize]))
}

// Gets from a HWND it's image name and PID
fn get_process_name_and_pid(hwnd: HWND) -> (String, u32) {
    let mut pid: u32 = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };

    if pid == 0 {
        return ("Unknown Process".to_string(), 0);
    }

    // OpenProcess returns Result<HANDLE>, so failure is the Err case
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return ("System/Protected Process".to_string(), pid);
    };

    let mut buffer: [u16; 260] = [0u16; MAX_PATH as usize];
    let mut size: u32 = buffer.len() as u32;

    let result: Result<(), windows::core::Error> = unsafe {
        QueryFullProcessImageNameW(
            process,
            PROCESS_NAME_WIN32, // equivalent to passing 0
            PWSTR(buffer.as_mut_ptr()),
            &mut size,
        )
    };

    // Close the handle on both the success and failure paths
    unsafe {
        let _ = CloseHandle(process);
    }

    if result.is_err() {
        return ("System/Protected Process".to_string(), pid);
    }

    // On success, size holds the number of characters written, excluding the null
    let full_path: String = String::from_utf16_lossy(&buffer[..size as usize]);

    // Equivalent to find_last_of(L"\\/") + substr
    let name: String = full_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&full_path)
        .to_string();

    (name, pid)
}


// Find all the Windows with Edit Controll
fn inspect_and_modify_control(hwnd: HWND, top_level_parent: HWND, windows: &mut Vec<GUIWindow>) {
    let mut class_name: [u16; 256] = [0u16; 256];

    let len: i32 = unsafe { GetClassNameW(hwnd, &mut class_name) };
    if len == 0 {
        return; // fail
    }

    let class_name: &[u16] = &class_name[..len as usize];

    // Filter strictly for "Edit"
    if !class_name.iter().copied().eq("Edit".encode_utf16()) {
        return;
    }

    let (process_name, pid) = get_process_name_and_pid(top_level_parent);
    let Some(main_thread) = get_main_thread_id(pid) else {
        eprintln!("[-] Could not find main thread for PID {pid}");
        return;
    };

    let parent_title: String =
        get_window_text(top_level_parent).unwrap_or_else(|| "Untitled Window".to_string());

    let control_text: String = get_window_text(hwnd).unwrap_or_default();

    windows.push(GUIWindow {
        process_name,
        window_title: parent_title,
        process_id: pid,
        main_thread_id: main_thread,
        control_text,
        hwnd: hwnd.0 as usize,
    })
}

struct EnumCtx<'a> {
    parent: HWND,
    windows: &'a mut Vec<GUIWindow>,
}
#[allow(clippy::missing_safety_doc)]
pub unsafe extern "system" fn enum_top_level_windows_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    unsafe {
        let windows: &mut Vec<GUIWindow> = &mut *(lparam.0 as *mut Vec<GUIWindow>);
        inspect_and_modify_control(hwnd, hwnd, windows);
        enumerate(hwnd, windows);
        BOOL(1)
    }
}


// Recursive search for Windows with Edit Control
fn enumerate(parent: HWND, windows: &mut Vec<GUIWindow>) {
    unsafe {
        let mut ctx: EnumCtx<'_> = EnumCtx { parent, windows };
        let _ = EnumChildWindows(
            Some(parent),
            Some(enum_proc),
            LPARAM(&mut ctx as *mut EnumCtx as isize), // pack the struct pointer
        );
    }
}

unsafe extern "system" fn enum_proc(hwnd: HWND, lparam: LPARAM) -> BOOL {
    unsafe {
        // Recover the context instead of just the HWND
        let ctx: &mut EnumCtx<'_> = &mut *(lparam.0 as *mut EnumCtx);
        inspect_and_modify_control(hwnd, ctx.parent, ctx.windows);
        BOOL(1)
    }
}
