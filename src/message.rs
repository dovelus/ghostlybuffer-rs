use windows::Win32::Foundation::{HWND, LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{IsWindow, SendMessageW, WM_SETTEXT};

pub fn send_message(target_window: HWND, raw_data: &mut Vec<u8>) -> bool {
    unsafe {
        if !IsWindow(Some(target_window)).as_bool() {
            println!("Error sending message HWND is not an active window");
            return false;
        }
        let w_param: WPARAM = WPARAM(0);
        let l_param: LPARAM = LPARAM(raw_data.as_mut_ptr() as isize);

        println!("[+] Sending message....");

        let result: windows::Win32::Foundation::LRESULT = SendMessageW(target_window, WM_SETTEXT, Some(w_param), Some(l_param));

        if result.0 != 0 {
            println!("[+] Successfully sent message...");
        } else {
            println!("[-] Error sending message...");
            return false;
        }
        true
    }
}
