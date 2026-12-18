fn main() -> eframe::Result<()> {
    if let Some(code) = app_gui::app::handle_cli_args(std::env::args()) {
        if code == 0 {
            return Ok(());
        }
        std::process::exit(code);
    }

    let options = app_gui::app::native_options();
    eframe::run_native(
        "PicoKey GUI",
        options,
        Box::new(|cc| Ok(Box::new(app_gui::app::PicoKeyApp::with_default_probe(cc)))),
    )
}
