use std::path::PathBuf;

fn change_thread_rip(
    cdb_path: PathBuf,
    process_id: u32,
    main_thread_id: u32,
    new_rip: usize,
    timeout: u32,
) -> bool {

    //TODO: Create CDB execution for RIP change

    true
}
