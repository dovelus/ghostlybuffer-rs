use std::path::PathBuf;
use widestring::U16CString;
pub fn change_thread_rip(
    cdb_path: U16CString,
    process_id: u32,
    main_thread_id: u32,
    new_rip: usize,
    timeout: u32,
) -> bool {

    //TODO: Create CDB execution for RIP change
    let body = format!("~~[{:x}]s; r rip=0x{:X}; qd", main_thread_id, new_rip);
    let cmd_line = format!("\"{}\" -p {} -c \"{}\"", cdb_path.display(), process_id, body);
    println!("{}", cmd_line);
    true
}
