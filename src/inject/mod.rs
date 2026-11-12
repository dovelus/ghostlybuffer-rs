use std::ffi::c_void;
use std::mem;
use widestring::U16CString;
use windows::Win32::Foundation::{GetLastError, HANDLE};
use windows::Win32::System::Memory::{
    MEM_COMMIT, MEM_PRIVATE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READ, PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY, PAGE_READWRITE,
    PAGE_WRITECOPY, VirtualQueryEx,
};
use windows::Win32::System::SystemInformation::{GetNativeSystemInfo, SYSTEM_INFO};
use windows::Win32::System::Threading::{
    OpenProcess, PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION,
    PROCESS_VM_OPERATION, PROCESS_VM_READ,
};

const CHUNK_SIZE: usize = 1 * 1024 * 1024;

fn execute_shellcode(process_id: u32, shellcode: Vec<u8>, cdb_path: U16CString) -> bool {
    let Ok(process_handle) = (unsafe {
        OpenProcess(
            PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION,
            false,
            process_id,
        )
    }) else {
        unsafe {
            println!("OpenProcess Failed with error {:?}", GetLastError());
        }
        return false;
    };

    println!("[+] OpenProces OK (handle = {:?}", process_handle);

    true
}

fn find_pattern_in_remote_process(process_handle: HANDLE, pattern: Vec<u8>) -> usize {
    if pattern.is_empty() {
        return 0;
    }
    let mut sys_info = SYSTEM_INFO::default();
    unsafe { GetNativeSystemInfo(&mut sys_info) };

    let min_addr = sys_info.lpMinimumApplicationAddress as usize;
    let max_addr = sys_info.lpMaximumApplicationAddress as usize;
    let pattern_size = pattern.len();

    let mut buffer: Vec<u8> = Vec::with_capacity(CHUNK_SIZE + pattern_size);
    let mut address = min_addr;
    let mut mem_info = MEMORY_BASIC_INFORMATION::default();

    while address < max_addr {
        // let _ = (unsafe {
        //     VirtualQueryEx(
        //         process_handle,
        //         Some(address as *const c_void),
        //         &mut mem_info,
        //         mem::size_of::<MEMORY_BASIC_INFORMATION>(),
        //     )
        // });
        unsafe {
            if VirtualQueryEx(
                process_handle,
                Some(address as *const c_void),
                &mut mem_info,
                mem::size_of::<MEMORY_BASIC_INFORMATION>(),
            ) == 0
            {
                address += sys_info.dwPageSize as usize;
                continue;
            }
            let mut region_base = mem_info.BaseAddress as usize;
            let mut region_end = region_base + mem_info.RegionSize;

            let is_private = (mem_info.Type == MEM_PRIVATE);
            let is_committed = (mem_info.State == MEM_COMMIT);
            let is_readable = (mem_info.Protect
                & (PAGE_READONLY
                    | PAGE_READWRITE
                    | PAGE_EXECUTE_READ
                    | PAGE_EXECUTE_READWRITE
                    | PAGE_WRITECOPY
                    | PAGE_EXECUTE_WRITECOPY))
                .0
                != 0;
            let is_guarded = (mem_info.Protect & (PAGE_GUARD | PAGE_NOACCESS)).0 != 0;

            if is_private
                && is_committed
                && is_readable
                && !is_guarded
                && mem_info.RegionSize >= pattern_size
            {
                
            }
        }
    }
    10
}
