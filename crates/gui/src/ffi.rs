pub(crate) fn clipboard() -> egui_winit::clipboard::Clipboard {

    unsafe { egui_winit::clipboard::Clipboard::new(None) }
}
