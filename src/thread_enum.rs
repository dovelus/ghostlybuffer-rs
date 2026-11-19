use std::{ffi::c_void, sync::OnceLock};

use ntapi::{
    ntexapi::{SYSTEM_INFORMATION_CLASS, SYSTEM_PROCESS_INFORMATION, SystemProcessInformation},
    ntkeapi::{Waiting, WrQueue},
};
use windows_sys::{
    Win32::{
        Foundation::{GetLastError, STATUS_INFO_LENGTH_MISMATCH, STATUS_SUCCESS},
        System::LibraryLoader::{GetModuleHandleA, GetProcAddress},
    },
    s,
};

type NtQuerySystemInformationType = extern "system" fn(
    system_information_class: SYSTEM_INFORMATION_CLASS,
    system_information: *mut c_void,
    system_information_length: u32,
    return_length: *mut u32,
) -> i32;

fn get_nt_query_system_information() -> Option<NtQuerySystemInformationType> {
    static NT_QUERY_SYSTEM_INFORMATION: OnceLock<Option<NtQuerySystemInformationType>> =
        OnceLock::new();

    *NT_QUERY_SYSTEM_INFORMATION.get_or_init(|| unsafe {
        match GetProcAddress(
            GetModuleHandleA(s!("ntdll")),
            s!("NtQuerySystemInformation"),
        ) {
            Some(addr) => Some(std::mem::transmute::<_, NtQuerySystemInformationType>(addr)),
            None => {
                eprintln!("[!] GetProcAddress Failed With Error: {}", GetLastError());
                None
            }
        }
    })
}

pub fn get_main_thread_id(pid: u32) -> Option<u32> {
    let nt_query_system_information = get_nt_query_system_information()?;

    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let mut return_length = 0u32;
        let status = unsafe {
            nt_query_system_information(
                SystemProcessInformation,
                buffer.as_mut_ptr() as *mut c_void,
                buffer.len() as u32,
                &mut return_length,
            )
        };

        if status == STATUS_INFO_LENGTH_MISMATCH {
            buffer.resize(buffer.len() * 2, 0);
            continue;
        }

        if status != STATUS_SUCCESS {
            eprintln!(
                "[!] NtQuerySystemInformation Failed With Error: 0x{:08X}",
                status
            );
            return None;
        }

        break;
    }

    let mut ptr = buffer.as_ptr() as *const SYSTEM_PROCESS_INFORMATION;

    unsafe {
        loop {
            let spi = &*ptr;

            if spi.UniqueProcessId as usize as u32 == pid {
                for i in 0..spi.NumberOfThreads as usize {
                    let thread = &*spi.Threads.as_ptr().add(i);
                    // Thread State
                    if thread.ThreadState as i32 == Waiting as i32
                        && thread.WaitReason as i32 == WrQueue as i32
                    {
                        return Some(thread.ClientId.UniqueThread as usize as u32);
                    }
                }
                return None;
            }

            if spi.NextEntryOffset == 0 {
                break;
            }

            ptr = (ptr as *const u8).add(spi.NextEntryOffset as usize)
                as *const SYSTEM_PROCESS_INFORMATION;
        }
    }

    None
}
