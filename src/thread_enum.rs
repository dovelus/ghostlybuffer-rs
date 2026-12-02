#![allow(dead_code)]

use ntapi::ntexapi::{
    SYSTEM_INFORMATION_CLASS, SYSTEM_PROCESS_INFORMATION, SystemProcessInformation,
};
use ntapi::ntkeapi::{Waiting, WrQueue};
use std::mem::transmute;
use std::{ffi::c_void, sync::OnceLock};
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

// The one and only NtQuerySystemInformation
fn get_nt_query_system_information() -> Option<NtQuerySystemInformationType> {
    static NT_QUERY_SYSTEM_INFORMATION: OnceLock<Option<NtQuerySystemInformationType>> =
        OnceLock::new();

    *NT_QUERY_SYSTEM_INFORMATION.get_or_init(|| unsafe {
        match GetProcAddress(
            GetModuleHandleA(s!("ntdll")),
            s!("NtQuerySystemInformation"),
        ) {
            Some(addr) => Some(transmute::<
                unsafe extern "system" fn() -> isize,
                extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32,
            >(addr)),
            None => {
                eprintln!("[!] GetProcAddress Failed With Error: {}", GetLastError());
                None
            }
        }
    })
}


// Gets the main thread by looking who was create first
pub fn get_main_thread_id(pid: u32) -> Option<u32> {
    let nt_query_system_information: extern "system" fn(u32, *mut c_void, u32, *mut u32) -> i32 =
        get_nt_query_system_information()?;

    let mut buffer: Vec<u8> = vec![0u8; 1 << 20];
    loop {
        let mut return_length: u32 = 0u32;
        let status: i32 = nt_query_system_information(
            SystemProcessInformation,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len() as u32,
            &mut return_length,
        );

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

    let mut ptr: *const SYSTEM_PROCESS_INFORMATION =
        buffer.as_ptr() as *const SYSTEM_PROCESS_INFORMATION;

    unsafe {
        loop {
            let spi: &SYSTEM_PROCESS_INFORMATION = &*ptr;

            if spi.UniqueProcessId as usize as u32 == pid {
                // The first thread a process creates is its main thread, so the oldest
                // one wins. Its wait reason says nothing about that: a GUI thread parked
                // in GetMessage waits with WrUserRequest, while worker threads that sit
                // in WrQueue come and go.
                let mut main_thread: Option<(i64, u32)> = None;

                for i in 0..spi.NumberOfThreads as usize {
                    let thread: &ntapi::ntexapi::SYSTEM_THREAD_INFORMATION =
                        &*spi.Threads.as_ptr().add(i);
                    let created: i64 = *thread.CreateTime.QuadPart();

                    match main_thread {
                        Some((oldest, _)) if oldest <= created => {}
                        _ => {
                            main_thread =
                                Some((created, thread.ClientId.UniqueThread as usize as u32))
                        }
                    }
                }

                return main_thread.map(|(_, thread_id)| thread_id);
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


// Unused function it's a copy of the function used by PhantomBuffer to find a thread in
// Waiting && WrQueue, this was use initially but I found out that using the main thread works better in this case
pub fn get_wait_thread_id(pid: u32) -> Option<u32> {
    let nt_query_system_information = get_nt_query_system_information()?;

    let mut buffer = vec![0u8; 1 << 20];
    loop {
        let mut return_length = 0u32;
        let status = nt_query_system_information(
            SystemProcessInformation,
            buffer.as_mut_ptr() as *mut c_void,
            buffer.len() as u32,
            &mut return_length,
        );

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
