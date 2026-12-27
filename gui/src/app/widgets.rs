use super::*;

pub(super) fn page(stack: &Stack, name: &str, title: &str) -> GtkBox {
    let content = GtkBox::new(Orientation::Vertical, 10);
    content.set_margin_top(18);
    content.set_margin_bottom(18);
    content.set_margin_start(20);
    content.set_margin_end(20);
    add_page(stack, name, title, &content);
    content
}

pub(super) fn add_page(stack: &Stack, name: &str, title: &str, content: &GtkBox) {
    let scrolled = ScrolledWindow::new();
    scrolled.set_child(Some(content));
    scrolled.set_hexpand(true);
    scrolled.set_vexpand(true);
    stack.add_titled(&scrolled, Some(name), title);
}

pub(super) fn append_heading(container: &GtkBox, text: &str) {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.add_css_class("title-2");
    container.append(&label);
}

pub(super) fn append_body(container: &GtkBox, text: &str) {
    let label = Label::new(Some(text));
    label.set_xalign(0.0);
    label.set_wrap(true);
    label.set_selectable(true);
    container.append(&label);
}

pub(super) fn clear(container: &GtkBox) {
    while let Some(child) = container.first_child() {
        container.remove(&child);
    }
}

pub(super) fn append_empty(container: &GtkBox, message: &str) {
    append_body(container, message);
}

pub(super) fn optional(value: Option<&str>) -> &str {
    value.unwrap_or("—")
}
