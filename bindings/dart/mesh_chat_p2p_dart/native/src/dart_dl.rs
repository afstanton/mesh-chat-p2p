use std::ffi::{CStr, c_char, c_void};
use std::sync::atomic::{AtomicPtr, Ordering};

const DART_API_DL_MAJOR_VERSION: i32 = 2;
const DART_C_OBJECT_K_TYPED_DATA: i32 = 7;
const DART_TYPED_DATA_K_UINT8: i32 = 2;

#[repr(C)]
struct DartApiEntry {
    name: *const c_char,
    function: *const c_void,
}

#[repr(C)]
struct DartApi {
    major: i32,
    minor: i32,
    functions: *const DartApiEntry,
}

#[repr(C)]
#[derive(Copy, Clone)]
struct DartCObjectTypedData {
    ty: i32,
    length: isize,
    values: *const u8,
}

#[repr(C)]
union DartCObjectValue {
    as_typed_data: DartCObjectTypedData,
    _padding: [u64; 5],
}

#[repr(C)]
struct DartCObject {
    ty: i32,
    value: DartCObjectValue,
}

type DartPostCObjectFn = unsafe extern "C" fn(port_id: i64, message: *mut DartCObject) -> bool;

static DART_POST_COBJECT: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

/// Initialize the Dart dynamic-linking API table from
/// `NativeApi.initializeApiDLData`.
///
/// # Safety
/// `data` must be the valid pointer returned by `NativeApi.initializeApiDLData`.
pub unsafe fn init_dart_api_dl(data: *mut c_void) -> i32 {
    if data.is_null() {
        return -1;
    }
    // SAFETY: Caller passes `NativeApi.initializeApiDLData`.
    let api = unsafe { &*(data as *const DartApi) };
    if api.major != DART_API_DL_MAJOR_VERSION || api.functions.is_null() {
        return -1;
    }
    let mut entry = api.functions;
    loop {
        // SAFETY: `api.functions` is null-terminated by Dart VM.
        let current = unsafe { &*entry };
        if current.name.is_null() {
            break;
        }
        // SAFETY: `current.name` is a valid C string.
        let name = unsafe { CStr::from_ptr(current.name) };
        if name == c"Dart_PostCObject" {
            DART_POST_COBJECT.store(current.function as *mut c_void, Ordering::Release);
            return 0;
        }
        // SAFETY: Advance to next entry in null-terminated array.
        entry = unsafe { entry.add(1) };
    }
    -1
}

/// Post `bytes` as a `Uint8List` to `port_id` via `Dart_PostCObject`.
///
/// Returns `false` if the Dart API is uninitialized, `port_id <= 0`, or the
/// target port is closed.
pub fn post_bytes_to_port(port_id: i64, bytes: &[u8]) -> bool {
    if port_id <= 0 {
        return false;
    }
    let fn_ptr = DART_POST_COBJECT.load(Ordering::Acquire);
    if fn_ptr.is_null() {
        return false;
    }
    let mut obj = DartCObject {
        ty: DART_C_OBJECT_K_TYPED_DATA,
        value: DartCObjectValue {
            as_typed_data: DartCObjectTypedData {
                ty: DART_TYPED_DATA_K_UINT8,
                length: bytes.len() as isize,
                values: bytes.as_ptr(),
            },
        },
    };
    // SAFETY: `fn_ptr` was resolved from `DartApi` for `"Dart_PostCObject"`.
    let post: DartPostCObjectFn = unsafe { std::mem::transmute(fn_ptr) };
    // SAFETY: `obj` points to `bytes` which stays alive for the synchronous copy.
    unsafe { post(port_id, &mut obj) }
}
