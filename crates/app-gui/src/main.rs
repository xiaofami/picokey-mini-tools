fn main() -> eframe::Result<()> {
    let args: Vec<String> = std::env::args().collect();
    if let Some(code) = app_gui::app::handle_cli_args(&args) {
        if code == 0 {
            return Ok(());
        }
        std::process::exit(code);
    }

    let demo = app_gui::app::demo_requested(&args);
    let options = app_gui::app::native_options();
    eframe::run_native(
        "PicoKey GUI",
        options,
        Box::new(move |cc| {
            let app = if demo {
                app_gui::app::PicoKeyApp::with_demo_probe(cc)
            } else {
                app_gui::app::PicoKeyApp::with_default_probe(cc)
            };
            Ok(Box::new(app))
        }),
    )
}
