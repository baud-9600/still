//! Compiles and links the SQLite3MultipleCiphers amalgamation (pure C, zero OpenSSL)
//! so `rusqlite` (`in_gecko` mode) resolves `sqlite3_*` symbols directly against it
//! without colliding with `libsignal-net`'s BoringSSL.

unsafe extern "C" {
    fn sqlite3_libversion_number() -> core::ffi::c_int;
}

/// Ensures the linker retains the `sqlite3mc` static archive and returns SQLite's version number.
pub fn sqlite_version_number() -> i32 {
    // SAFETY: `sqlite3_libversion_number` is a pure read-only C function returning a compile-time constant.
    unsafe { sqlite3_libversion_number() }
}
