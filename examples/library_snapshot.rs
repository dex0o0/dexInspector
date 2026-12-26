use dex_inspector::inspect;

fn main() {
    let report = inspect(None).expect("network inspection failed");

    println!("schema: {}", report.schema_version);
    println!("interfaces: {}", report.interfaces.len());
    println!("routes: {}", report.routes.len());
}
