use super::*;
use crate::direct_share::pairing::{DeviceAction, Status};
use gpui_component::Disableable;

pub(super) struct PairingWindow {
    terminal: gpui::WeakEntity<TerminalUi>,
    devices: bool,
    _subscription: gpui::Subscription,
}
impl Render for PairingWindow {
    fn render(&mut self, window: &mut Window, cx: &mut ViewContext<Self>) -> impl IntoElement {
        let Some(terminal) = self.terminal.upgrade() else {
            window.remove_window();
            return div().into_any_element();
        };
        if !self.devices && terminal.read(cx).share_host.is_none() {
            window.remove_window();
            return div().into_any_element();
        }
        terminal.update(cx, |terminal, cx| {
            if self.devices {
                terminal.paired_devices_panel(window, cx)
            } else {
                terminal
                    .pairing_panel(window, cx)
                    .unwrap_or_else(|| div().into_any_element())
            }
        })
    }
}

impl TerminalUi {
    pub(super) fn open_pairing_window(terminal: gpui::Entity<Self>, devices: bool, cx: &mut App) {
        let existing = if devices {
            terminal.read(cx).paired_devices_window
        } else {
            terminal.read(cx).pairing_window
        };
        if let Some(handle) = existing {
            if handle
                .update(cx, |_, window, _| window.activate_window())
                .is_ok()
            {
                return;
            }
        }
        if devices {
            terminal.update(cx, |terminal, _| terminal.pairing_notes.clear());
        }
        let owner = terminal.clone();
        let dimensions = if devices {
            size(px(440.), px(520.))
        } else {
            size(px(360.), px(460.))
        };
        let bounds = Bounds::centered(None, dimensions, cx);
        let opened = cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(gpui::TitlebarOptions {
                    title: Some(
                        if devices {
                            tr("Paired Devices")
                        } else {
                            "Connect with Tenimon"
                        }
                        .into(),
                    ),
                    appears_transparent: false,
                    traffic_light_position: None,
                }),
                is_resizable: false,
                is_minimizable: false,
                ..Default::default()
            },
            move |window, cx| {
                let closing = terminal.downgrade();
                window.on_window_should_close(cx, move |_, cx| {
                    if let Some(terminal) = closing.upgrade() {
                        terminal.update(cx, |terminal, _| {
                            if devices {
                                terminal.paired_devices_window = None;
                            } else {
                                terminal.pairing_window = None;
                            }
                        });
                    }
                    true
                });
                let view = cx.new(|cx| PairingWindow {
                    terminal: terminal.downgrade(),
                    devices,
                    _subscription: cx.observe(&terminal, |_, _, cx| cx.notify()),
                });
                cx.new(|cx| Root::new(view, window, cx))
            },
        );
        cx.spawn(async move |cx| {
            let result = opened.await;
            cx.update(|cx| match result {
                Ok(handle) => owner.update(cx, |terminal, _| {
                    if devices {
                        terminal.paired_devices_window = Some(handle);
                    } else {
                        terminal.pairing_window = Some(handle);
                    }
                }),
                Err(error) => tracing::error!(%error, "Could not open sharing window"),
            });
        })
        .detach();
    }

    pub(super) fn pairing_panel(
        &mut self,
        _window: &mut Window,
        cx: &mut ViewContext<Self>,
    ) -> Option<gpui::AnyElement> {
        let host = self.share_host.as_ref()?;
        let theme = self.app.theme;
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
            .text_size(gpui::rems(1.));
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
                        .label(if host.pairing.copied() { tr("Copied") } else { tr("Copy connection link") })
                        .on_click(cx.listener(move |this, _, _, cx| {
                            cx.write_to_clipboard(gpui::ClipboardItem::new_string(link.clone()));
                            if let Some(host) = &mut this.share_host { host.pairing.mark_copied(); }
                            cx.notify();
                        })))
                    .child(div().text_size(gpui::rems(11. / 12.)).text_color(theme.tab_icon())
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
                    .label(if matches!(host.pairing.status(), Status::Failed) {
                        tr("Retry")
                    } else {
                        tr("New code")
                    })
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
                    .label(tr("Stop sharing"))
                    .small()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.share_host = None;
                        cx.notify();
                    })),
            );
        Some(
            div()
                .size_full()
                .overflow_hidden()
                .font_family(self.app.font_settings.ui_family.clone())
                .bg(theme.background())
                .text_color(theme.foreground())
                .flex()
                .flex_col()
                .child(body)
                .child(footer)
                .into_any_element(),
        )
    }

    pub(super) fn paired_devices_panel(
        &mut self,
        window: &mut Window,
        cx: &mut ViewContext<Self>,
    ) -> gpui::AnyElement {
        let theme = self.app.theme;
        let mut body = div()
            .id("paired-devices-content")
            .size_full()
            .overflow_y_scroll()
            .p(px(20.))
            .flex()
            .flex_col()
            .gap(px(12.))
            .font_family(self.app.font_settings.ui_family.clone())
            .bg(theme.background())
            .text_color(theme.foreground())
            .text_size(gpui::rems(1.));
        let devices = if let Some(host) = &self.share_host {
            host.pairing.devices()
        } else {
            direct_share::pairing::saved_devices()
        };
        match devices {
            Ok(devices) => {
                self.pairing_notes
                    .retain(|id, _| devices.iter().any(|d| &d.id == id));
                if devices.is_empty() {
                    body = body
                        .child("No paired devices yet. Scan a sharing QR code to pair a device.");
                } else {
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
                        .flex_shrink_0()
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
                                tr("Connected")
                            } else {
                                tr("Offline")
                            }
                        ))
                        .child(
                            div()
                                .text_size(gpui::rems(11. / 12.))
                                .child(format!("{} · Tenimon {}", device.os, device.version)),
                        )
                        .child(div().text_size(gpui::rems(11. / 12.)).child(format!(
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
                                    this.manage_paired_device(&note_id, DeviceAction::Note(text));
                                    cx.notify();
                                })),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(tr("Allow viewing"))
                                .child(
                                    Switch::new(("device-view", index))
                                        .checked(device.view)
                                        .small()
                                        .on_click(cx.listener(move |this, value: &bool, _, cx| {
                                            this.manage_paired_device(
                                                &view_id,
                                                DeviceAction::View(*value),
                                            );
                                            cx.notify();
                                        })),
                                ),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_between()
                                .child(tr("Allow control and clipboard"))
                                .child(
                                    Switch::new(("device-control", index))
                                        .checked(device.control)
                                        .small()
                                        .on_click(cx.listener(move |this, value: &bool, _, cx| {
                                            this.manage_paired_device(
                                                &control_id,
                                                DeviceAction::Control(*value),
                                            );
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
                                        .label(tr("Disconnect"))
                                        .small()
                                        .disabled(!device.connected)
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.manage_paired_device(
                                                &disconnect_id,
                                                DeviceAction::Disconnect,
                                            );
                                            cx.notify();
                                        })),
                                )
                                .child(
                                    Button::new(("remove-device", index))
                                        .label(tr("Remove"))
                                        .small()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.manage_paired_device(&id, DeviceAction::Remove);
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
        body.into_any_element()
    }

    fn manage_paired_device(&mut self, id: &str, action: DeviceAction) {
        let result = if let Some(host) = &self.share_host {
            host.pairing.manage(id, action)
        } else {
            direct_share::pairing::manage_saved_device(id, action)
        };
        if let Err(error) = result {
            self.app.error = Some(format!("Cannot update device: {error:#}"));
        }
    }
}
