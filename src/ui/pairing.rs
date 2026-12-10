use super::*;
use crate::direct_share::pairing::{DeviceAction, Status};
use gpui_component::Disableable;

impl TerminalUi {
    pub(super) fn pairing_panel(
        &mut self,
        window: &mut Window,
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
            Status::Failed => body = body.child(host.pairing.error().unwrap_or("Connection code unavailable. Check your network and that tenimon-tailcat is installed beside Tenimon.").to_owned()),
            Status::Used => body = body.child("已使用 · Generate a new code to add another device."),
            Status::Expired => body = body.child("已过期 · Generate a new code to add a device."),
            Status::Ready(invitation) => {
                let link = invitation.url.clone();
                let qr_size = px(invitation.display_size());
                body = body
                    .child(div().p(px(8.)).bg(gpui::rgb(0xffffff)).rounded(px(8.)).flex_shrink_0()
                        .child(gpui::img(invitation.render.clone()).w(qr_size).h(qr_size)))
                    .child(div().text_color(theme.tab_icon()).child("Scan with Tenimon, or paste the link in Server address."))
                    .child(format!("30 分钟内有效 · {:02}:{:02} remaining", host.pairing.remaining()/60, host.pairing.remaining()%60))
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
        match host.pairing.devices() {
            Ok(devices) => {
                self.pairing_notes
                    .retain(|id, _| devices.iter().any(|d| &d.id == id));
                if !devices.is_empty() {
                    body = body.child(
                        div()
                            .w_full()
                            .mt(px(12.))
                            .child("DEVICES ALLOWED TO VIEW ME"),
                    );
                }
                for (index, device) in devices.into_iter().enumerate() {
                    let note = self
                        .pairing_notes
                        .entry(device.id.clone())
                        .or_insert_with(|| {
                            cx.new(|cx| {
                                InputState::new(window, cx)
                                    .default_value(device.note.clone())
                                    .placeholder("Local note")
                            })
                        })
                        .clone();
                    let id = device.id.clone();
                    let note_id = id.clone();
                    let disconnect_id = id.clone();
                    let view_id = id.clone();
                    let control_id = id.clone();
                    let row = div()
                        .w_full()
                        .p(px(8.))
                        .border_1()
                        .border_color(theme.border())
                        .rounded(px(6.))
                        .flex()
                        .flex_col()
                        .gap(px(6.))
                        .child(format!(
                            "{} · {}",
                            device.name,
                            if device.connected {
                                "Connected"
                            } else {
                                "Offline"
                            }
                        ))
                        .child(
                            div()
                                .text_size(px(11.))
                                .child(format!("{} · Tenimon {}", device.os, device.version)),
                        )
                        .child(div().text_size(px(11.)).child(format!(
                            "Joined {} · Last connected {}",
                            direct_share::pairing::timestamp(device.joined),
                            direct_share::pairing::timestamp(device.last_seen)
                        )))
                        .child(Input::new(&note))
                        .child(
                            Button::new(("save-device-note", index))
                                .label("Save note")
                                .small()
                                .on_click(cx.listener(move |this, _, _, cx| {
                                    let text = note.read(cx).value().to_string();
                                    if let Some(host) = &this.share_host {
                                        if let Err(error) =
                                            host.pairing.manage(&note_id, DeviceAction::Note(text))
                                        {
                                            this.app.error =
                                                Some(format!("Cannot update device: {error:#}"));
                                        }
                                    }
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child("Allow viewing")
                                .child(
                                    Switch::new(("device-view", index))
                                        .checked(device.view)
                                        .small()
                                        .on_click(cx.listener(move |this, value: &bool, _, cx| {
                                            if let Some(host) = &this.share_host {
                                                if let Err(error) = host
                                                    .pairing
                                                    .manage(&view_id, DeviceAction::View(*value))
                                                {
                                                    this.app.error = Some(format!(
                                                        "Cannot update permission: {error:#}"
                                                    ));
                                                }
                                            }
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child("Allow control and clipboard")
                                .child(
                                    Switch::new(("device-control", index))
                                        .checked(device.control)
                                        .small()
                                        .on_click(cx.listener(move |this, value: &bool, _, cx| {
                                            if let Some(host) = &this.share_host {
                                                if let Err(error) = host.pairing.manage(
                                                    &control_id,
                                                    DeviceAction::Control(*value),
                                                ) {
                                                    this.app.error = Some(format!(
                                                        "Cannot update permission: {error:#}"
                                                    ));
                                                }
                                            }
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .gap(px(8.))
                                .child(
                                    Button::new(("disconnect-device", index))
                                        .label("Disconnect")
                                        .small()
                                        .disabled(!device.connected)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(host) = &this.share_host {
                                                if let Err(error) = host.pairing.manage(
                                                    &disconnect_id,
                                                    DeviceAction::Disconnect,
                                                ) {
                                                    this.app.error = Some(format!(
                                                        "Cannot disconnect device: {error:#}"
                                                    ));
                                                }
                                            }
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(("remove-device", index))
                                        .label("Remove")
                                        .small()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(host) = &this.share_host {
                                                if let Err(error) =
                                                    host.pairing.manage(&id, DeviceAction::Remove)
                                                {
                                                    this.app.error = Some(format!(
                                                        "Cannot remove device: {error:#}"
                                                    ));
                                                }
                                            }
                                            cx.notify();
                                        })),
                                ),
                        );
                    body = body.child(row);
                }
            }
            Err(error) => body = body.child(format!("Cannot load devices: {error:#}")),
        }
        if let Some(error) = &self.app.error {
            body = body.child(error.clone());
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
                    .label(if matches!(host.pairing.status(), Status::Failed) { "Retry" } else { "New code" })
                    .disabled(!self.app.sharing_settings.use_tailcat)
                    .small()
                    .on_click(cx.listener(|this, _, _, cx| {
                        if let Some(host) = &mut this.share_host {
                            host.pairing.regenerate();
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
