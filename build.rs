fn main() {
    // Without /CETCOMPAT Windows starts the process with no user shadow stack.
    println!("cargo:rustc-link-arg-bins=/CETCOMPAT");
}
