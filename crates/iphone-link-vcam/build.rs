fn main() {
    // Standard COM in-proc server exports (`DllGetClassObject`, `DllCanUnloadNow`,
    // `DllRegisterServer`, `DllUnregisterServer`) are loaded dynamically via GetProcAddress.
    println!("cargo:rustc-cdylib-link-arg=/IGNORE:4104");
}
