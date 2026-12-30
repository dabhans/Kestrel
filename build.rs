//! On Windows, gives the program its icon and the details shown in its properties.

fn main() {
    println!("cargo::rerun-if-changed=assets/icon.ico");
    #[cfg(windows)]
    winresource::WindowsResource::new()
        .set_icon("assets/icon.ico")
        .set("ProductName", "Kestrel")
        .set("FileDescription", "Kestrel")
        .compile()
        .expect("the icon and version details");
}
