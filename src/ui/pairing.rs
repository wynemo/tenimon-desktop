use super::*;
use gpui_component::Disableable;
use crate::direct_share::pairing::{Pairing, Status};

impl TerminalUi {
    pub(super) fn pairing_panel(
        &mut self,
        window: &Window,
        cx: &mut ViewContext<Self>,
    ) -> Option<gpui::AnyElement> {
        let host = self.share_host.as_ref()?;
        if !host.pairing_visible {
            self.pairing_drag_offset = None;
            return None;
        }
        let theme = self.app.theme;
        let viewport = window.viewport_size();
        let width = px(320.).min((viewport.width - px(24.)).max(px(1.)));
        let height = px(464.).min((viewport.height - px(24.)).max(px(1.)));
        let max_x = (viewport.width - width).max(px(0.));
        let max_y = (viewport.height - height).max(px(0.));
        let position = self
            .pairing_position
            .unwrap_or(point(max_x / 2., max_y / 2.));
        let position = point(
            position.x.max(px(0.)).min(max_x),
            position.y.max(px(0.)).min(max_y),
        );
        self.pairing_position = Some(position);

        let header = div()
            .h(px(48.))
            .px(px(16.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_between()
            .border_b_1()
            .border_color(theme.border())
            .child(
                div()
                    .id("sharing-drag-handle")
                    .flex_1()
                    .h_full()
                    .flex()
                    .items_center()
                    .text_size(px(15.))
                    .cursor(if self.pairing_drag_offset.is_some() {
                        gpui::CursorStyle::ClosedHand
                    } else {
                        gpui::CursorStyle::OpenHand
                    })
                    .on_mouse_down(
                        MouseButton::Left,
                        cx.listener(move |this, event: &MouseDownEvent, _, cx| {
                            this.pairing_drag_offset = Some(event.position - position);
                            cx.stop_propagation();
                            cx.notify();
                        }),
                    )
                    .child("Connect with Tenimon"),
            )
            .child(
                Button::new("close-sharing-code")
                    .icon(IconName::Close)
                    .small()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(host) = &mut this.share_host {
                            host.pairing_visible = false;
                        }
                        this.pairing_drag_offset = None;
                        cx.notify();
                    })),
            );
        let mut body = div()
            .id("sharing-code-content")
            .flex_1()
            .min_h(px(0.))
            .w_full()
            .overflow_y_scroll()
            .p(px(16.))
            .flex()
            .flex_col()
            .items_center()
            .gap(px(8.))
            .text_size(px(12.));
        match host.pairing.status() {
            Status::Disabled => body = body.child("tenimon-tailcat is disabled in Settings → Terminal. Connect directly using the sharing address."),
            Status::Starting => body = body.child("Preparing encrypted connection…"),
            Status::Failed => body = body.child("Connection code unavailable. Check your network and that tenimon-tailcat is installed beside Tenimon."),
            Status::Ready(invitation) => {
                let link = invitation.url.clone();
                let qr_size = px(invitation.display_size());
                body = body
                    .child(div().p(px(8.)).bg(gpui::rgb(0xffffff)).rounded(px(8.)).flex_shrink_0()
                        .child(gpui::img(invitation.render.clone()).w(qr_size).h(qr_size)))
                    .child(div().text_color(theme.tab_icon()).child("Scan with Tenimon to connect."))
                    .child(Button::new("copy-sharing-link").w_full().primary()
                        .label(if host.pairing.copied() { "Copied" } else { "Copy connection link" })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(link.clone()));
                            if let Some(host) = &mut this.share_host { host.pairing.mark_copied(); }
                            cx.notify();
                        })))
                    .child(div().text_size(px(11.)).text_color(theme.tab_icon())
                        .child("Keep this code private."));
            }
        }
        let footer = div()
            .h(px(48.))
            .px(px(16.))
            .flex_shrink_0()
            .flex()
            .items_center()
            .justify_between()
            .bg(theme.surface())
            .border_t_1()
            .border_color(theme.border())
            .child(
                Button::new("regenerate-sharing-code")
                    .label("New code")
                    .disabled(!self.app.sharing_settings.use_tailcat)
                    .small()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(host) = &mut this.share_host {
                            host.pairing = Pairing::start(host.address.port(), this.app.sharing_settings.use_tailcat);
                        }
                        cx.notify();
                    })),
            )
            .child(
                Button::new("stop-code-sharing")
                    .label("Stop sharing")
                    .small()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.share_host = None;
                        this.pairing_drag_offset = None;
                        cx.notify();
                    })),
            );
        let panel = div()
            .absolute()
            .left(position.x)
            .top(position.y)
            .w(width)
            .h(height)
            .rounded(px(12.))
            .overflow_hidden()
            .shadow_lg()
            .bg(theme.background())
            .text_color(theme.foreground())
            .border_1()
            .border_color(theme.border())
            .flex()
            .flex_col()
            .child(header)
            .child(body)
            .child(footer);
        Some(
            div()
                .absolute()
                .inset_0()
                .occlude()
                .on_mouse_move(cx.listener(move |this, event: &MouseMoveEvent, _, cx| {
                    if let Some(offset) = this.pairing_drag_offset {
                        if !event.dragging() {
                            this.pairing_drag_offset = None;
                        } else {
                            let next = event.position - offset;
                            this.pairing_position = Some(point(
                                next.x.max(px(0.)).min(max_x),
                                next.y.max(px(0.)).min(max_y),
                            ));
                        }
                        cx.notify();
                    }
                }))
                .on_mouse_up(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.pairing_drag_offset = None;
                        cx.notify();
                    }),
                )
                .on_mouse_up_out(
                    MouseButton::Left,
                    cx.listener(|this, _, _, cx| {
                        this.pairing_drag_offset = None;
                        cx.notify();
                    }),
                )
                .child(panel)
                .into_any_element(),
        )
    }
}
