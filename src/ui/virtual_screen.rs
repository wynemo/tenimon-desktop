use super::*;

impl TerminalUi {
    pub(super) fn virtual_screen_panel(
        &mut self,
        window: &Window,
        cx: &mut ViewContext<Self>,
    ) -> Option<gpui::AnyElement> {
        if self.blocked() || self.viewer_open() {
            self.virtual_screen_drag_offset = None;
            return None;
        }
        let pane = self.app.tabs[self.app.active].focused();
        let TerminalTransport::Direct(client) = &pane.transport else {
            return None;
        };
        if !client.virtual_display {
            return None;
        }
        let selected = client.desktop_resolution();
        let theme = self.app.theme;
        let viewport = window.viewport_size();
        let width = px(260.).min(viewport.width);
        let height = px(if self.virtual_screen_expanded {
            240.
        } else {
            36.
        });
        let max_x = (viewport.width - width).max(px(0.));
        let max_y = (viewport.height - height).max(px(0.));
        let initial = self
            .panes
            .iter()
            .find(|geo| geo.index == self.app.tabs[self.app.active].active)
            .map(|geo| geo.terminal.origin + point(px(8.), px(8.)))
            .unwrap_or(point(max_x / 2., px(100.)));
        let position = self.virtual_screen_position.unwrap_or(initial);
        let position = point(
            position.x.max(px(0.)).min(max_x),
            position.y.max(px(0.)).min(max_y),
        );
        self.virtual_screen_position = Some(position);
        let label = selected
            .map(|[w, h, _]| format!("{w} × {h} · 2×"))
            .unwrap_or_else(|| "Auto · Fit window".into());
        let mut panel = div()
            .id("virtual-screen-panel")
            .absolute()
            .left(position.x)
            .top(position.y)
            .w(width)
            .occlude()
            .rounded(px(8.))
            .shadow_md()
            .border_1()
            .border_color(theme.border())
            .bg(theme.surface())
            .text_color(theme.foreground())
            .text_size(px(12.))
            .on_mouse_down(MouseButton::Left, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Right, |_, _, cx| cx.stop_propagation())
            .on_mouse_down(MouseButton::Middle, |_, _, cx| cx.stop_propagation())
            .on_scroll_wheel(|_, _, cx| cx.stop_propagation())
            .child(
                div()
                    .flex()
                    .items_center()
                    .h(px(34.))
                    .child(
                        div()
                            .id("virtual-screen-handle")
                            .h_full()
                            .px(px(10.))
                            .flex()
                            .items_center()
                            .cursor(gpui::CursorStyle::OpenHand)
                            .child("⠿ Virtual screen")
                            .on_mouse_down(
                                MouseButton::Left,
                                cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                                    this.virtual_screen_drag_offset =
                                        Some(event.position - position);
                                    cx.stop_propagation();
                                    cx.notify();
                                }),
                            ),
                    )
                    .child(
                        div()
                            .id("virtual-screen-resolution")
                            .flex_1()
                            .h_full()
                            .flex()
                            .items_center()
                            .cursor_pointer()
                            .child(format!("{label} ▾"))
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.virtual_screen_expanded = !this.virtual_screen_expanded;
                                cx.stop_propagation();
                                cx.notify();
                            })),
                    ),
            );
        if self.virtual_screen_expanded {
            let options = [
                None,
                Some([1024, 768, 200]),
                Some([1280, 720, 200]),
                Some([1440, 900, 200]),
                Some([1600, 900, 200]),
                Some([1920, 1080, 200]),
            ];
            for (index, resolution) in options.into_iter().enumerate() {
                let label = resolution
                    .map(|[w, h, _]| format!("{w} × {h} · 2×"))
                    .unwrap_or_else(|| "Auto · Fit window".into());
                panel = panel.child(
                    div()
                        .id(("virtual-screen-size", index))
                        .h(px(34.))
                        .px(px(12.))
                        .flex()
                        .items_center()
                        .cursor_pointer()
                        .when(selected == resolution, |row| row.bg(theme.tab_hover()))
                        .hover(|row| row.bg(theme.tab_hover()))
                        .child(label)
                        .on_click(cx.listener(move |this, _, _, cx| {
                            if let TerminalTransport::Direct(client) = &this.session().transport {
                                client.set_desktop_resolution(resolution);
                            }
                            this.virtual_screen_expanded = false;
                            cx.stop_propagation();
                            cx.notify();
                        })),
                );
            }
        }
        if self.virtual_screen_drag_offset.is_none() {
            return Some(panel.into_any_element());
        }
        Some(
            div()
                .absolute()
                .inset_0()
                .occlude()
                .cursor(gpui::CursorStyle::ClosedHand)
                .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                    if let Some(offset) = this.virtual_screen_drag_offset {
                        if event.dragging() {
                            let next = event.position - offset;
                            this.virtual_screen_position = Some(point(
                                next.x.max(px(0.)).min(max_x),
                                next.y.max(px(0.)).min(max_y),
                            ));
                        } else {
                            this.virtual_screen_drag_offset = None;
                        }
                        cx.stop_propagation();
                        cx.notify();
                    }
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.virtual_screen_drag_offset = None;
                        cx.stop_propagation();
                        cx.notify();
                    }),
                )
                .on_mouse_up_out(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.virtual_screen_drag_offset = None;
                        cx.notify();
                    }),
                )
                .child(panel)
                .into_any_element(),
        )
    }
}
