use std::env;

fn main() {
    let src_dir = sqlite3mc_src::source_dir();
    let c_file = src_dir.join(sqlite3mc_src::SOURCE_FILE);
    assert!(
        c_file.is_file(),
        "missing sqlite3mc amalgamation at {c_file:?}"
    );

    let mut build = cc::Build::new();
    build
        .file(&c_file)
        .include(src_dir)
        // Use GNU C99 so sqlite3mc uses __atomic_load_n/__atomic_store_n rather than C11
        // <stdatomic.h> (sqlite3mc 2.7.1 passes `volatile int *` for mcSecureMemoryFlag,
        // which Clang 18 rejects under C11 _Atomic rules).
        .flag_if_supported("-std=gnu99")
        // Enable SQLite3MultipleCiphers encryption codec (pure C, no OpenSSL dependency -> no BoringSSL symbol clash).
        .define("SQLITE_HAS_CODEC", "1")
        // Scrub deleted records and freed pages on disk, and zero freed heap allocations in SQLite.
        .define("SQLITE_SECURE_DELETE", "1")
        .define("SQLITE3MC_SECURE_MEMORY", "1")
        // Keep temporary tables/indices strictly in RAM so plaintext never spills to temp files.
        .define("SQLITE_TEMP_STORE", "3")
        .define("SQLITE_THREADSAFE", "1")
        .define("SQLITE_USE_URI", "1")
        .define("SQLITE_ENABLE_FTS5", "1")
        .define("SQLITE_ENABLE_JSON1", "1")
        .define("SQLITE_DQS", "0")
        .define("SQLITE_DEFAULT_FOREIGN_KEYS", "1")
        .define("SQLITE_OMIT_LOAD_EXTENSION", "1")
        .define("SQLITE_ENABLE_COLUMN_METADATA", "1")
        .define("HAVE_USLEEP", "1")
        .warnings(false);

    if env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("android") {
        // Android bionic includes pthread and math support cleanly; disable dynamic loading.
        build.define("SQLITE_OS_UNIX", "1");
    }

    build.compile("sqlite3mc");

    println!("cargo:rerun-if-changed={}", c_file.display());
}
