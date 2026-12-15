// SPDX-License-Identifier: GPL-3.0-or-later
//! The C interface: `C_GetFunctionList` and the functions it lists. Each
//! checks its pointers, then calls the safe token in `state.rs`. The
//! token's lock is never held while the phone is asked.
#![allow(non_snake_case, clippy::missing_safety_doc)]

use std::sync::{Mutex, MutexGuard};

use cryptoki_sys::*;

use crate::client::{self, Paths, SignError};
use crate::state::{EC_MECHS, RSA_MECHS, SLOT, Token};
use crate::stubs;

struct Module {
    token: Token,
    paths: Option<Paths>,
}

static MODULE: Mutex<Option<Module>> = Mutex::new(None);

fn lock() -> MutexGuard<'static, Option<Module>> {
    MODULE
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// Runs `f` on the initialised module.
fn with<T>(f: impl FnOnce(&mut Module) -> Result<T, CK_RV>) -> Result<T, CK_RV> {
    match lock().as_mut() {
        Some(m) => f(m),
        None => Err(CKR_CRYPTOKI_NOT_INITIALIZED),
    }
}

fn rv(r: Result<(), CK_RV>) -> CK_RV {
    r.err().unwrap_or(CKR_OK)
}

/// A text field padded with spaces, as PKCS#11 info structures want.
fn pad<const N: usize>(s: &str) -> [CK_UTF8CHAR; N] {
    let mut out = [b' '; N];
    for (o, b) in out.iter_mut().zip(s.bytes()) {
        *o = b;
    }
    out
}

const VERSION: CK_VERSION = CK_VERSION { major: 0, minor: 1 };

/// Writes a list the PKCS#11 way: the count alone when `out` is null,
/// CKR_BUFFER_TOO_SMALL when it does not fit.
unsafe fn write_list<T: Copy>(items: &[T], out: *mut T, count: *mut CK_ULONG) -> CK_RV {
    if count.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let have = unsafe { *count } as usize;
    unsafe { *count = items.len() as CK_ULONG };
    if out.is_null() {
        return CKR_OK;
    }
    if have < items.len() {
        return CKR_BUFFER_TOO_SMALL;
    }
    unsafe { std::ptr::copy_nonoverlapping(items.as_ptr(), out, items.len()) };
    CKR_OK
}

unsafe extern "C" fn C_Initialize(args: *mut std::os::raw::c_void) -> CK_RV {
    if !args.is_null() {
        let a = unsafe { &*(args as *const CK_C_INITIALIZE_ARGS) };
        if !a.pReserved.is_null() {
            return CKR_ARGUMENTS_BAD;
        }
    }
    let mut m = lock();
    if m.is_some() {
        return CKR_CRYPTOKI_ALREADY_INITIALIZED;
    }
    let paths = Paths::discover();
    let keys = paths
        .as_ref()
        .map(|p| crate::token::load_all(&p.config))
        .unwrap_or_default();
    *m = Some(Module {
        token: Token::new(keys),
        paths,
    });
    CKR_OK
}

unsafe extern "C" fn C_Finalize(reserved: *mut std::os::raw::c_void) -> CK_RV {
    if !reserved.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    match lock().take() {
        Some(_) => CKR_OK,
        None => CKR_CRYPTOKI_NOT_INITIALIZED,
    }
}

unsafe extern "C" fn C_GetInfo(info: *mut CK_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    unsafe {
        *info = CK_INFO {
            cryptokiVersion: CK_VERSION {
                major: 2,
                minor: 40,
            },
            manufacturerID: pad("nutus"),
            flags: 0,
            libraryDescription: pad("nutus: keys on your phone"),
            libraryVersion: VERSION,
        };
    }
    CKR_OK
}

unsafe extern "C" fn C_GetSlotList(
    _present: CK_BBOOL,
    list: *mut CK_SLOT_ID,
    count: *mut CK_ULONG,
) -> CK_RV {
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    unsafe { write_list(&[SLOT], list, count) }
}

unsafe extern "C" fn C_GetSlotInfo(slot: CK_SLOT_ID, info: *mut CK_SLOT_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot != SLOT {
        return CKR_SLOT_ID_INVALID;
    }
    unsafe {
        *info = CK_SLOT_INFO {
            slotDescription: pad("nutus phone"),
            manufacturerID: pad("nutus"),
            flags: CKF_TOKEN_PRESENT,
            hardwareVersion: VERSION,
            firmwareVersion: VERSION,
        };
    }
    CKR_OK
}

unsafe extern "C" fn C_GetTokenInfo(slot: CK_SLOT_ID, info: *mut CK_TOKEN_INFO) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot != SLOT {
        return CKR_SLOT_ID_INVALID;
    }
    unsafe {
        *info = CK_TOKEN_INFO {
            label: pad("nutus"),
            manufacturerID: pad("nutus"),
            model: pad("phone"),
            serialNumber: pad("1"),
            // No PIN: the phone asks its owner, under the key's policy.
            flags: CKF_TOKEN_INITIALIZED,
            ulMaxSessionCount: CK_EFFECTIVELY_INFINITE,
            ulSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxRwSessionCount: CK_EFFECTIVELY_INFINITE,
            ulRwSessionCount: CK_UNAVAILABLE_INFORMATION,
            ulMaxPinLen: 0,
            ulMinPinLen: 0,
            ulTotalPublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePublicMemory: CK_UNAVAILABLE_INFORMATION,
            ulTotalPrivateMemory: CK_UNAVAILABLE_INFORMATION,
            ulFreePrivateMemory: CK_UNAVAILABLE_INFORMATION,
            hardwareVersion: VERSION,
            firmwareVersion: VERSION,
            utcTime: pad(""),
        };
    }
    CKR_OK
}

unsafe extern "C" fn C_GetMechanismList(
    slot: CK_SLOT_ID,
    list: *mut CK_MECHANISM_TYPE,
    count: *mut CK_ULONG,
) -> CK_RV {
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot != SLOT {
        return CKR_SLOT_ID_INVALID;
    }
    let all: Vec<_> = EC_MECHS.iter().chain(&RSA_MECHS).copied().collect();
    unsafe { write_list(&all, list, count) }
}

unsafe extern "C" fn C_GetMechanismInfo(
    slot: CK_SLOT_ID,
    mech: CK_MECHANISM_TYPE,
    info: *mut CK_MECHANISM_INFO,
) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if lock().is_none() {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    }
    if slot != SLOT {
        return CKR_SLOT_ID_INVALID;
    }
    let value = if EC_MECHS.contains(&mech) {
        CK_MECHANISM_INFO {
            ulMinKeySize: 256,
            ulMaxKeySize: 256,
            flags: CKF_HW | CKF_SIGN | CKF_EC_F_P | CKF_EC_NAMEDCURVE | CKF_EC_UNCOMPRESS,
        }
    } else if RSA_MECHS.contains(&mech) {
        CK_MECHANISM_INFO {
            ulMinKeySize: 2048,
            ulMaxKeySize: 4096,
            flags: CKF_HW | CKF_SIGN,
        }
    } else {
        return CKR_MECHANISM_INVALID;
    };
    unsafe { *info = value };
    CKR_OK
}

unsafe extern "C" fn C_OpenSession(
    slot: CK_SLOT_ID,
    flags: CK_FLAGS,
    _app: *mut std::os::raw::c_void,
    _notify: CK_NOTIFY,
    session: *mut CK_SESSION_HANDLE,
) -> CK_RV {
    if session.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    if flags & CKF_SERIAL_SESSION == 0 {
        return CKR_SESSION_PARALLEL_NOT_SUPPORTED;
    }
    match with(|m| {
        if slot != SLOT {
            return Err(CKR_SLOT_ID_INVALID);
        }
        Ok(m.token.open(flags & CKF_RW_SESSION != 0))
    }) {
        Ok(h) => {
            unsafe { *session = h };
            CKR_OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn C_CloseSession(session: CK_SESSION_HANDLE) -> CK_RV {
    rv(with(|m| {
        if m.token.close(session) {
            Ok(())
        } else {
            Err(CKR_SESSION_HANDLE_INVALID)
        }
    }))
}

unsafe extern "C" fn C_CloseAllSessions(slot: CK_SLOT_ID) -> CK_RV {
    rv(with(|m| {
        if slot != SLOT {
            return Err(CKR_SLOT_ID_INVALID);
        }
        m.token.close_all();
        Ok(())
    }))
}

unsafe extern "C" fn C_GetSessionInfo(
    session: CK_SESSION_HANDLE,
    info: *mut CK_SESSION_INFO,
) -> CK_RV {
    if info.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    match with(|m| {
        let user = m.token.logged_in;
        let rw = m.token.session(session)?.rw;
        Ok((rw, user))
    }) {
        Ok((rw, user)) => {
            let state = match (rw, user) {
                (true, true) => CKS_RW_USER_FUNCTIONS,
                (true, false) => CKS_RW_PUBLIC_SESSION,
                (false, true) => CKS_RO_USER_FUNCTIONS,
                (false, false) => CKS_RO_PUBLIC_SESSION,
            };
            unsafe {
                *info = CK_SESSION_INFO {
                    slotID: SLOT,
                    state,
                    flags: CKF_SERIAL_SESSION | if rw { CKF_RW_SESSION } else { 0 },
                    ulDeviceError: 0,
                };
            }
            CKR_OK
        }
        Err(e) => e,
    }
}

/// Accepted with any PIN: the token has none (no CKF_LOGIN_REQUIRED), but
/// some applications log in anyway.
unsafe extern "C" fn C_Login(
    session: CK_SESSION_HANDLE,
    user: CK_USER_TYPE,
    _pin: *mut CK_UTF8CHAR,
    _len: CK_ULONG,
) -> CK_RV {
    rv(with(|m| {
        m.token.session(session)?;
        if user != CKU_USER {
            return Err(CKR_USER_TYPE_INVALID);
        }
        m.token.logged_in = true;
        Ok(())
    }))
}

unsafe extern "C" fn C_Logout(session: CK_SESSION_HANDLE) -> CK_RV {
    rv(with(|m| {
        m.token.session(session)?;
        m.token.logged_in = false;
        Ok(())
    }))
}

unsafe extern "C" fn C_GetAttributeValue(
    session: CK_SESSION_HANDLE,
    object: CK_OBJECT_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if template.is_null() && count > 0 {
        return CKR_ARGUMENTS_BAD;
    }
    let guard = lock();
    let Some(m) = guard.as_ref() else {
        return CKR_CRYPTOKI_NOT_INITIALIZED;
    };
    // Sessions are only checked for existence: every object is public.
    let attrs = if count == 0 {
        &mut []
    } else {
        unsafe { std::slice::from_raw_parts_mut(template, count as usize) }
    };
    let mut result = CKR_OK;
    for a in attrs {
        match m.token.attribute(object, a.type_) {
            Err(CKR_OBJECT_HANDLE_INVALID) => return CKR_OBJECT_HANDLE_INVALID,
            Err(e) => {
                a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                result = e;
            }
            Ok(None) => {
                a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                if result == CKR_OK {
                    result = CKR_ATTRIBUTE_TYPE_INVALID;
                }
            }
            Ok(Some(v)) => {
                if a.pValue.is_null() {
                    a.ulValueLen = v.len() as CK_ULONG;
                } else if (a.ulValueLen as usize) < v.len() {
                    a.ulValueLen = CK_UNAVAILABLE_INFORMATION;
                    if result == CKR_OK {
                        result = CKR_BUFFER_TOO_SMALL;
                    }
                } else {
                    unsafe {
                        std::ptr::copy_nonoverlapping(v.as_ptr(), a.pValue.cast::<u8>(), v.len());
                    }
                    a.ulValueLen = v.len() as CK_ULONG;
                }
            }
        }
    }
    let _ = session;
    result
}

unsafe extern "C" fn C_FindObjectsInit(
    session: CK_SESSION_HANDLE,
    template: *mut CK_ATTRIBUTE,
    count: CK_ULONG,
) -> CK_RV {
    if template.is_null() && count > 0 {
        return CKR_ARGUMENTS_BAD;
    }
    let attrs = if count == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(template, count as usize) }
    };
    let mut wanted = Vec::with_capacity(attrs.len());
    for a in attrs {
        if a.pValue.is_null() && a.ulValueLen > 0 {
            return CKR_ATTRIBUTE_VALUE_INVALID;
        }
        let v = if a.ulValueLen == 0 {
            Vec::new()
        } else {
            unsafe { std::slice::from_raw_parts(a.pValue.cast::<u8>(), a.ulValueLen as usize) }
                .to_vec()
        };
        wanted.push((a.type_, v));
    }
    rv(with(|m| m.token.find_init(session, &wanted)))
}

unsafe extern "C" fn C_FindObjects(
    session: CK_SESSION_HANDLE,
    out: *mut CK_OBJECT_HANDLE,
    max: CK_ULONG,
    found: *mut CK_ULONG,
) -> CK_RV {
    if found.is_null() || (out.is_null() && max > 0) {
        return CKR_ARGUMENTS_BAD;
    }
    match with(|m| m.token.find(session, max as usize)) {
        Ok(list) => {
            unsafe {
                std::ptr::copy_nonoverlapping(list.as_ptr(), out, list.len());
                *found = list.len() as CK_ULONG;
            }
            CKR_OK
        }
        Err(e) => e,
    }
}

unsafe extern "C" fn C_FindObjectsFinal(session: CK_SESSION_HANDLE) -> CK_RV {
    rv(with(|m| m.token.find_final(session)))
}

unsafe extern "C" fn C_SignInit(
    session: CK_SESSION_HANDLE,
    mech: *mut CK_MECHANISM,
    key: CK_OBJECT_HANDLE,
) -> CK_RV {
    if mech.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let mech = unsafe { (*mech).mechanism };
    rv(with(|m| m.token.sign_init(session, mech, key)))
}

/// Ends the operation: asks the phone, without the lock, and writes the
/// signature. A null `sig`, or one too small, only reports the length.
unsafe fn finish(
    session: CK_SESSION_HANDLE,
    data: Option<&[u8]>,
    sig: *mut CK_BYTE,
    sig_len: *mut CK_ULONG,
) -> CK_RV {
    if sig_len.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    let program = client::program();
    let prepared = with(|m| {
        let n = m.token.sign_len(session)?;
        if sig.is_null() || (unsafe { *sig_len } as usize) < n {
            return Ok(Err(n));
        }
        if let Some(d) = data {
            m.token.sign_update(session, d)?;
        }
        let req = m.token.sign_take(session, &program)?;
        let socket = m.paths.as_ref().map(|p| p.socket.clone());
        Ok(Ok((req, socket)))
    });
    let (req, socket) = match prepared {
        Err(e) => return e,
        Ok(Err(n)) => {
            unsafe { *sig_len = n as CK_ULONG };
            return if sig.is_null() {
                CKR_OK
            } else {
                CKR_BUFFER_TOO_SMALL
            };
        }
        Ok(Ok(r)) => r,
    };
    let Some(socket) = socket else {
        return CKR_DEVICE_ERROR;
    };
    let phone = client::sign(
        &socket,
        &req.key_hex,
        req.hash.name(),
        &req.digest,
        req.context.clone(),
    );
    let out = match phone {
        Ok(s) => match req.finish(&s) {
            Ok(out) => out,
            Err(e) => return e,
        },
        Err(SignError::Refused(_)) => return CKR_FUNCTION_REJECTED,
        Err(SignError::Unavailable(_)) => return CKR_DEVICE_ERROR,
    };
    unsafe {
        std::ptr::copy_nonoverlapping(out.as_ptr(), sig, out.len());
        *sig_len = out.len() as CK_ULONG;
    }
    CKR_OK
}

unsafe extern "C" fn C_Sign(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    len: CK_ULONG,
    sig: *mut CK_BYTE,
    sig_len: *mut CK_ULONG,
) -> CK_RV {
    if data.is_null() && len > 0 {
        return CKR_ARGUMENTS_BAD;
    }
    let data = if len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(data, len as usize) }
    };
    unsafe { finish(session, Some(data), sig, sig_len) }
}

unsafe extern "C" fn C_SignUpdate(
    session: CK_SESSION_HANDLE,
    data: *mut CK_BYTE,
    len: CK_ULONG,
) -> CK_RV {
    if data.is_null() && len > 0 {
        return CKR_ARGUMENTS_BAD;
    }
    let data = if len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(data, len as usize) }
    };
    rv(with(|m| m.token.sign_update(session, data)))
}

unsafe extern "C" fn C_SignFinal(
    session: CK_SESSION_HANDLE,
    sig: *mut CK_BYTE,
    sig_len: *mut CK_ULONG,
) -> CK_RV {
    unsafe { finish(session, None, sig, sig_len) }
}

static FUNCTIONS: CK_FUNCTION_LIST = CK_FUNCTION_LIST {
    version: CK_VERSION {
        major: 2,
        minor: 40,
    },
    C_Initialize: Some(C_Initialize),
    C_Finalize: Some(C_Finalize),
    C_GetInfo: Some(C_GetInfo),
    C_GetFunctionList: Some(C_GetFunctionList),
    C_GetSlotList: Some(C_GetSlotList),
    C_GetSlotInfo: Some(C_GetSlotInfo),
    C_GetTokenInfo: Some(C_GetTokenInfo),
    C_GetMechanismList: Some(C_GetMechanismList),
    C_GetMechanismInfo: Some(C_GetMechanismInfo),
    C_InitToken: Some(stubs::InitToken),
    C_InitPIN: Some(stubs::InitPIN),
    C_SetPIN: Some(stubs::SetPIN),
    C_OpenSession: Some(C_OpenSession),
    C_CloseSession: Some(C_CloseSession),
    C_CloseAllSessions: Some(C_CloseAllSessions),
    C_GetSessionInfo: Some(C_GetSessionInfo),
    C_GetOperationState: Some(stubs::GetOperationState),
    C_SetOperationState: Some(stubs::SetOperationState),
    C_Login: Some(C_Login),
    C_Logout: Some(C_Logout),
    C_CreateObject: Some(stubs::CreateObject),
    C_CopyObject: Some(stubs::CopyObject),
    C_DestroyObject: Some(stubs::DestroyObject),
    C_GetObjectSize: Some(stubs::GetObjectSize),
    C_GetAttributeValue: Some(C_GetAttributeValue),
    C_SetAttributeValue: Some(stubs::SetAttributeValue),
    C_FindObjectsInit: Some(C_FindObjectsInit),
    C_FindObjects: Some(C_FindObjects),
    C_FindObjectsFinal: Some(C_FindObjectsFinal),
    C_EncryptInit: Some(stubs::EncryptInit),
    C_Encrypt: Some(stubs::Encrypt),
    C_EncryptUpdate: Some(stubs::EncryptUpdate),
    C_EncryptFinal: Some(stubs::EncryptFinal),
    C_DecryptInit: Some(stubs::DecryptInit),
    C_Decrypt: Some(stubs::Decrypt),
    C_DecryptUpdate: Some(stubs::DecryptUpdate),
    C_DecryptFinal: Some(stubs::DecryptFinal),
    C_DigestInit: Some(stubs::DigestInit),
    C_Digest: Some(stubs::Digest),
    C_DigestUpdate: Some(stubs::DigestUpdate),
    C_DigestKey: Some(stubs::DigestKey),
    C_DigestFinal: Some(stubs::DigestFinal),
    C_SignInit: Some(C_SignInit),
    C_Sign: Some(C_Sign),
    C_SignUpdate: Some(C_SignUpdate),
    C_SignFinal: Some(C_SignFinal),
    C_SignRecoverInit: Some(stubs::SignRecoverInit),
    C_SignRecover: Some(stubs::SignRecover),
    C_VerifyInit: Some(stubs::VerifyInit),
    C_Verify: Some(stubs::Verify),
    C_VerifyUpdate: Some(stubs::VerifyUpdate),
    C_VerifyFinal: Some(stubs::VerifyFinal),
    C_VerifyRecoverInit: Some(stubs::VerifyRecoverInit),
    C_VerifyRecover: Some(stubs::VerifyRecover),
    C_DigestEncryptUpdate: Some(stubs::DigestEncryptUpdate),
    C_DecryptDigestUpdate: Some(stubs::DecryptDigestUpdate),
    C_SignEncryptUpdate: Some(stubs::SignEncryptUpdate),
    C_DecryptVerifyUpdate: Some(stubs::DecryptVerifyUpdate),
    C_GenerateKey: Some(stubs::GenerateKey),
    C_GenerateKeyPair: Some(stubs::GenerateKeyPair),
    C_WrapKey: Some(stubs::WrapKey),
    C_UnwrapKey: Some(stubs::UnwrapKey),
    C_DeriveKey: Some(stubs::DeriveKey),
    C_SeedRandom: Some(stubs::SeedRandom),
    C_GenerateRandom: Some(stubs::GenerateRandom),
    C_GetFunctionStatus: Some(stubs::GetFunctionStatus),
    C_CancelFunction: Some(stubs::CancelFunction),
    C_WaitForSlotEvent: Some(stubs::WaitForSlotEvent),
};

/// The module's entry point.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn C_GetFunctionList(list: *mut *mut CK_FUNCTION_LIST) -> CK_RV {
    if list.is_null() {
        return CKR_ARGUMENTS_BAD;
    }
    // Applications only read the table.
    unsafe { *list = (&raw const FUNCTIONS).cast_mut() };
    CKR_OK
}
