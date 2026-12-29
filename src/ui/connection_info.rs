use super::*;

impl TerminalUi {
    pub(super) fn connection_info_panel(&self, window: &Window, cx: &ViewContext<Self>) -> gpui::AnyElement {
        let theme = self.app.theme;
        let sections = self.app.connection_sections();
        let mut panel = div()
            .id("connection-info-panel")
            .occlude()
            .w(px(660.))
            .max_w((window.viewport_size().width - px(32.)).max(px(1.)))
            .max_h((window.viewport_size().height - px(32.)).max(px(1.)))
            .overflow_y_scroll()
            .p(px(24.))
            .flex().flex_col().gap(px(16.))
            .bg(theme.surface()).text_color(theme.foreground())
            .border_1().border_color(theme.border()).rounded(px(10.)).shadow_lg()
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .child(div().text_size(rems(20. / 12.)).child(tr("Connection information")));
        let mut copy = format!("{}\n", tr("Connection information"));
        for section in sections {
            copy.push_str(&format!("\n{}\n", section.title));
            let mut group = div().flex().flex_col().gap(px(8.))
                .child(div().text_color(theme.tab_icon()).child(section.title));
            for (name, value) in section.rows {
                copy.push_str(&format!("{}: {value}\n", tr(name)));
                group = group.child(div().flex().gap(px(12.)).child(
                    div().w(px(210.)).flex_shrink_0().text_color(theme.tab_icon()).child(tr(name))
                ).child(div().flex_1().min_w_0().whitespace_normal().child(value)));
            }
            panel = panel.child(group);
        }
        panel = panel.child(div().text_size(rems(11. / 12.)).text_color(theme.tab_icon())
            .whitespace_normal().child(tr("Rates cover terminal data, not network overhead. Image counters count decoded tiles, not frames. Cache replays reuse cached pixels and carry no encoding; tile placements count layout operations, including the first placement of a fresh upload. Idle shows the last received encoding.")))
            .child(div().flex().justify_end().gap(px(8.))
                .child(self.button("copy-connection-info", tr("Copy"), cx, move |_, _, cx| {
                    cx.write_to_clipboard(gpui::ClipboardItem::new_string(copy.clone()));
                }))
                .child(self.button("close-connection-info", tr("Close"), cx, |this, window, cx| {
                    this.app.connection_info = None;
                    this.focus.focus(window, cx);
                })));
        div().absolute().inset_0().occlude().flex().items_center().justify_center()
            .bg(gpui::rgba(0x00000066))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
            .child(panel).into_any_element()
    }
}
