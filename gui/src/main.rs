mod app;

use gtk::prelude::*;

fn main() -> gtk::glib::ExitCode {
    let application = gtk::Application::builder()
        .application_id("io.github.dex0o0.dexinspector")
        .build();

    application.connect_activate(app::activate);
    application.run()
}
