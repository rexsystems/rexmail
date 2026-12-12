// The panel's pages are built by npm into web/admin/dist and embedded at
// compile time. Rebuild when they change, including when they first appear.
fn main() {
    println!("cargo:rerun-if-changed=../../web/admin/dist");
}
