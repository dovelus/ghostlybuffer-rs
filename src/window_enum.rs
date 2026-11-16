use windows::Win32::Foundation::{CloseHandle, FILETIME, HWND, LPARAM, MAX_PATH};
use windows::Win32::System::Threading::{GetThreadTimes, OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION, OpenThread, THREAD_QUERY_LIMITED_INFORMATION};
use windows::Win32::UI::WindowsAndMessaging::{
    EnumChildWindows, GetClassNameW, GetWindowTextLengthW, GetWindowTextW, GetWindowThreadProcessId,
};
use windows::core::{BOOL, PWSTR};
use windows::Win32::System::Diagnostics::ToolHelp::{Thread32First, Thread32Next, THREADENTRY32, CreateToolhelp32Snapshot, TH32CS_SNAPTHREAD};

#[derive(Debug)]
pub struct GUIWindow {
    pub process_name: String,
    pub window_title: String,
    pub process_id: u32,
    pub main_thread_id: u32,
    pub control_text: String,
    pub hwnd: usize,
}

fn get_window_text(hwnd: HWND) -> Option<String> {
    // GetWindowTextLengthW returns the length without the null terminator
    let len = unsafe { GetWindowTextLengthW(hwnd) };
    if len == 0 {
        return None; // empty title or failure
    }

    let mut buffer = vec![0u16; len as usize + 1]; // +1 for the null terminator
    let copied = unsafe { GetWindowTextW(hwnd, &mut buffer) };

    (copied > 0).then(|| String::from_utf16_lossy(&buffer[..copied as usize]))
}

pub fn get_main_thread_id(pid: u32) -> Option<u32> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0).ok()?;
        let mut entry = THREADENTRY32 {
            dwSize: size_of::<THREADENTRY32>() as u32,
            ..Default::default()
        };

        let mut first: Option<u32> = None;          // fallback if times can't be read
        let mut best: Option<(u64, u32)> = None;    // (creation time, thread id)

        if Thread32First(snapshot, &mut entry).is_ok() {
            loop {
                if entry.th32OwnerProcessID == pid {
                    let tid = entry.th32ThreadID;
                    first.get_or_insert(tid);
                    if let Some(time) = thread_creation_time(tid) {
                        if best.map_or(true, |(t, _)| time < t) {
                            best = Some((time, tid));
                        }
                    }
                }
                if Thread32Next(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
        best.map(|(_, tid)| tid).or(first)
    }
}

unsafe fn thread_creation_time(tid: u32) -> Option<u64> {
    let handle = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, false, tid).ok()?;
    let mut creation = FILETIME::default();
    let (mut exit, mut kernel, mut user) = (FILETIME::default(), FILETIME::default(), FILETIME::default());
    let result = GetThreadTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user);
    let _ = CloseHandle(handle);
    result.ok()?;
    Some(((creation.dwHighDateTime as u64) << 32) | creation.dwLowDateTime as u64)
}

fn get_process_name_and_pid(hwnd: HWND) -> (String, u32) {
    let mut pid = 0u32;
    unsafe { GetWindowThreadProcessId(hwnd, Some(&mut pid)) };

    if pid == 0 {
        return ("Unknown Process".to_string(), 0);
    }

    // OpenProcess returns Result<HANDLE>, so failure is the Err case
    let Ok(process) = (unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) })
    else {
        return ("System/Protected Process".to_string(), pid);
    };

    let mut buffer = [0u16; MAX_PATH as usize];
    let mut size = buffer.len() as u32;

    let result = unsafe {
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
    let full_path = String::from_utf16_lossy(&buffer[..size as usize]);

    // Equivalent to find_last_of(L"\\/") + substr
    let name = full_path
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(&full_path)
        .to_string();

    (name, pid)
}

fn inspect_and_modify_control(hwnd: HWND, top_level_parent: HWND, windows: &mut Vec<GUIWindow>) {
    let mut class_name = [0u16; 256];

    let len = unsafe { GetClassNameW(hwnd, &mut class_name) };
    if len == 0 {
        return; // fail
    }

    let class_name = &class_name[..len as usize];

    // Filter strictly for "Edit"
    if !class_name.iter().copied().eq("Edit".encode_utf16()) {
        return;
    }

    let (process_name, pid) = get_process_name_and_pid(top_level_parent);
    let main_thread_id = get_main_thread_id(pid).unwrap();

    let parent_title =
        get_window_text(top_level_parent).unwrap_or_else(|| "Untitled Window".to_string());

    let control_text = get_window_text(hwnd).unwrap_or_default();

    windows.push(GUIWindow {
        process_name: process_name,
        window_title: parent_title,
        process_id: pid,
        main_thread_id: main_thread_id,
        control_text: control_text,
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
        let windows = &mut *(lparam.0 as *mut Vec<GUIWindow>);
        inspect_and_modify_control(hwnd, hwnd, windows);
        enumerate(hwnd, windows);
        BOOL(1)
    }
}

fn enumerate(parent: HWND, windows: &mut Vec<GUIWindow>) {
    unsafe {
        let mut ctx = EnumCtx { parent, windows };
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
        let ctx = &mut *(lparam.0 as *mut EnumCtx);
        inspect_and_modify_control(hwnd, ctx.parent, ctx.windows);
        BOOL(1)
    }
}
