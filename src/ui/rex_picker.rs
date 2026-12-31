use super::*;

impl TerminalUi {
    pub(super) fn rex_panel(&self, window: &Window, cx: &ViewContext<Self>) -> gpui::AnyElement {
        let theme = self.app.theme;
        let picker = self.app.rex_picker.as_ref().expect("Rex picker open");
        let mut panel = div()
            .id("rex-picker")
            .occlude()
            .w(px(620.))
            .max_w((window.viewport_size().width - px(32.)).max(px(1.)))
            .max_h((window.viewport_size().height - px(32.)).max(px(1.)))
            .overflow_y_scroll()
            .p(px(20.))
            .flex()
            .flex_col()
            .gap(px(12.))
            .rounded(px(10.))
            .shadow_lg()
            .border_1()
            .border_color(theme.border())
            .bg(theme.surface())
            .text_color(theme.foreground())
            .child(
                div()
                    .text_size(rems(20. / 12.))
                    .child("Connect to local Rex"),
            )
            .child(
                div()
                    .text_color(theme.tab_icon())
                    .child("Session / Tab / Block"),
            );
        match &picker.result {
            None => panel = panel.child("Discovering Rex sessions…"),
            Some(Err(error)) => panel = panel.child(div().whitespace_normal().child(error.clone())),
            Some(Ok(choices)) => {
                panel = panel.child(
                    div()
                        .text_color(theme.tab_icon())
                        .child(choices.socket.display().to_string()),
                );
                if choices.targets.is_empty() {
                    panel = panel.child("No terminal blocks found.");
                }
                for (index, target) in choices.targets.iter().enumerate() {
                    let target = target.clone();
                    panel = panel.child(
                        div()
                            .id(("rex-choice", index))
                            .rounded(px(5.))
                            .p(px(8.))
                            .cursor_pointer()
                            .hover(|d| d.bg(theme.tab_hover()))
                            .whitespace_normal()
                            .child(target.label.clone())
                            .on_click(cx.listener(move |this, _, window, cx| {
                                this.app.connect_rex(target.clone());
                                this.focus.focus(window, cx);
                                cx.notify();
                            })),
                    );
                }
            }
        }
        panel = panel.child(
            div()
                .flex()
                .justify_end()
                .gap(px(8.))
                .child(self.button("rex-refresh", "Refresh", cx, |this, _, _| {
                    this.app.begin_rex()
                }))
                .child(
                    self.button("rex-close", tr("Close"), cx, |this, window, cx| {
                        this.app.rex_picker = None;
                        this.focus.focus(window, cx);
                    }),
                ),
        );
        div()
            .absolute()
            .inset_0()
            .occlude()
            .flex()
            .items_center()
            .justify_center()
            .bg(gpui::rgba(0x00000066))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .child(panel)
            .into_any_element()
    }
}
