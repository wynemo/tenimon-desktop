use super::*;

impl TerminalUi {
    pub(super) fn rex_panel(&self, window: &Window, cx: &ViewContext<Self>) -> gpui::AnyElement {
        let theme = self.app.theme;
        let picker = self.app.rex_picker.as_ref().expect("Rex picker open");
        let compact = window.viewport_size().width < px(700.);
        let mut panel = div()
            .id("rex-picker")
            .occlude()
            .w(px(960.))
            .max_w((window.viewport_size().width - px(32.)).max(px(1.)))
            .max_h((window.viewport_size().height - px(32.)).max(px(1.)))
            .overflow_y_scroll()
            .p(px(18.))
            .flex()
            .flex_col()
            .gap(px(10.))
            .rounded(px(10.))
            .shadow_lg()
            .border_1()
            .border_color(theme.border())
            .bg(theme.surface())
            .text_color(theme.foreground())
            .child(
                div()
                    .text_size(rems(20. / 12.))
                    .child("Connect to Rex"),
            );
        let mut server_row = div().flex().items_center().gap(px(8.))
            .child(div().flex_1().min_w_0().child(Input::new(&self.rex_input)))
            .child(self.button("rex-remote", "Connect", cx, |this, _, cx| {
                let address = this.rex_input.read(cx).value().to_string();
                this.app.rex_address = address.clone();
                this.app.begin_remote_rex(&address);
                cx.notify();
            }));
        #[cfg(unix)]
        {
            server_row = server_row.child(self.button("rex-local-discover", "Local", cx, |this, _, cx| {
                this.app.rex_picker = Some(rex::Picker::local());
                cx.notify();
            }));
        }
        panel = panel.child(server_row).child(div().text_size(px(11.)).text_color(theme.tab_icon())
            .whitespace_normal().child("HTTPS verifies the server certificate. HTTP is unencrypted: use only on a trusted private network or VPN. Rex authorization is enforced by the server."));
        match &picker.result {
            None => panel = panel.child("Discovering Rex sessions…"),
            Some(Err(error)) => panel = panel.child(div().whitespace_normal().child(error.clone())),
            Some(Ok(choices)) => {
                panel = panel.child(
                    div()
                        .text_color(theme.tab_icon())
                        .text_size(px(11.))
                        .whitespace_normal()
                        .child(format!("{} · {}", choices.endpoint, choices.endpoint.transport())),
                );
                let mut list = div()
                    .id("rex-targets")
                    .flex()
                    .flex_col()
                    .gap(px(3.))
                    .when(compact, |d| d.w_full().max_h(px(190.)))
                    .when(!compact, |d| d.w(px(290.)).max_h(px(510.)).flex_shrink_0())
                    .overflow_y_scroll()
                    .p(px(6.))
                    .rounded(px(5.))
                    .border_1()
                    .border_color(theme.border())
                    .child(
                        div()
                            .text_color(theme.tab_icon())
                            .child("Sessions / Tabs / Blocks"),
                    );
                if choices.targets.is_empty() {
                    list = list.child("No terminal blocks found.");
                }
                let mut session = None;
                for (index, target) in choices.targets.iter().enumerate() {
                    if session != Some(target.session.as_str()) {
                        session = Some(target.session.as_str());
                        let state = choices
                            .targets
                            .iter()
                            .filter(|t| t.session == target.session)
                            .map(|t| t.state)
                            .max()
                            .unwrap_or_default();
                        list = list.child(
                            div()
                                .p(px(5.))
                                .font_weight(gpui::FontWeight::SEMIBOLD)
                                .whitespace_normal()
                                .child(format!("{} {}", state.badge(), target.session_label)),
                        );
                    }
                    let selected = picker
                        .selected
                        .as_ref()
                        .is_some_and(|old| old.same_block(target));
                    let target = target.clone();
                    list = list.child(
                        div()
                            .id(("rex-choice", index))
                            .rounded(px(5.))
                            .p(px(7.))
                            .cursor_pointer()
                            .whitespace_normal()
                            .when(selected, |d| d.bg(theme.tab_hover()))
                            .hover(|d| d.bg(theme.tab_hover()))
                            .child(format!(
                                "{} {}",
                                target.state.badge(),
                                target.display_label()
                            ))
                            .on_click(cx.listener(move |this, _, _, cx| {
                                if let Some(picker) = &mut this.app.rex_picker {
                                    picker.select(target.clone());
                                }
                                cx.notify();
                            })),
                    );
                }
                let mut right = div().flex().flex_col().min_w_0().flex_1().gap(px(7.));
                if let Some(target) = &picker.selected {
                    let info = &picker.inspection.info;
                    let state = if info.loaded {
                        info.state
                    } else {
                        target.state
                    };
                    let title = info
                        .title
                        .as_deref()
                        .or(target.title.as_deref())
                        .unwrap_or(&target.block_label);
                    right = right.child(
                        div()
                            .flex()
                            .flex_col()
                            .gap(px(4.))
                            .p(px(9.))
                            .border_1()
                            .rounded(px(5.))
                            .border_color(theme.border())
                            .child(
                                div()
                                    .font_weight(gpui::FontWeight::SEMIBOLD)
                                    .child("Block information"),
                            )
                            .child(
                                div()
                                    .text_size(px(13.))
                                    .whitespace_normal()
                                    .child(format!("{} {title}", state.badge())),
                            )
                            .child(div().text_size(px(11.)).whitespace_normal().child(format!(
                                "Label: {}  ·  Type: {}",
                                target.block_label, target.creator
                            )))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .whitespace_normal()
                                    .child(format!("Flavor: {}", target.flavor)),
                            )
                            .child(div().text_size(px(11.)).whitespace_normal().child(format!(
                                "Directory: {}",
                                info.cwd.as_deref().unwrap_or("—")
                            )))
                            .child(div().text_size(px(11.)).whitespace_normal().child(format!(
                                "Process: {}    Size: {}",
                                info.foreground.as_deref().unwrap_or("—"),
                                info.size.as_deref().unwrap_or("—")
                            )))
                            .child(
                                div()
                                    .text_size(px(11.))
                                    .child(format!("Status: {}", state.name())),
                            )
                            .children(info.records.iter().map(|r| {
                                div()
                                    .text_size(px(11.))
                                    .whitespace_normal()
                                    .child(r.summary.clone())
                            }))
                            .when_some(info.error.clone(), |d, error| {
                                d.child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(theme.tab_icon())
                                        .whitespace_normal()
                                        .child(error),
                                )
                            }),
                    );
                    let mut preview = div()
                        .id("rex-preview")
                        .flex()
                        .flex_col()
                        .gap(px(1.))
                        .p(px(8.))
                        .max_h(px(300.))
                        .min_h(px(80.))
                        .border_1()
                        .rounded(px(5.))
                        .border_color(theme.border())
                        .bg(theme.background())
                        .overflow_y_scroll()
                        .overflow_x_scroll();
                    match &picker.inspection.preview {
                        rex::Preview::Loading => {
                            preview = preview.child("Loading terminal preview…")
                        }
                        rex::Preview::Error(error) => {
                            preview = preview.child(div().whitespace_normal().child(error.clone()))
                        }
                        rex::Preview::Ready(frame) => {
                            if frame.cropped {
                                preview = preview.child(
                                    div()
                                        .text_size(px(10.))
                                        .text_color(theme.tab_icon())
                                        .child("Preview clipped to 180 × 60 cells"),
                                );
                            }
                            for line in &frame.lines {
                                let mut row = div()
                                    .flex()
                                    .flex_shrink_0()
                                    .min_h(px(13.))
                                    .font_family(self.app.font_settings.family.clone())
                                    .text_size(px(10.))
                                    .whitespace_nowrap();
                                for span in line {
                                    let (fg, bg) = terminal_colors(&span.style, theme);
                                    row = row.child(
                                        div()
                                            .flex_shrink_0()
                                            .text_color(fg)
                                            .bg(bg)
                                            .child(span.text.clone()),
                                    );
                                }
                                preview = preview.child(row);
                            }
                        }
                    }
                    right = right
                        .child(
                            div()
                                .text_color(theme.tab_icon())
                                .text_size(px(11.))
                                .child("Live terminal preview (read-only)"),
                        )
                        .child(preview);
                } else {
                    right = right.child("Select a terminal block to inspect.");
                }
                panel = panel.child(
                    div()
                        .flex()
                        .gap(px(12.))
                        .when(compact, |d| d.flex_col())
                        .child(list)
                        .child(right),
                );
            }
        }
        if let Some(error) = &picker.refresh_error {
            panel = panel.child(
                div()
                    .text_color(theme.tab_icon())
                    .text_size(px(11.))
                    .child(format!("Refresh failed: {error}")),
            );
        }
        let mut buttons = div()
            .flex()
            .justify_end()
            .items_center()
            .gap(px(8.))
            .child(self.button(
                "rex-refresh",
                if picker.refreshing() {
                    "Refreshing…"
                } else {
                    "Refresh"
                },
                cx,
                |this, _, _| {
                    if let Some(picker) = &mut this.app.rex_picker {
                        picker.retry();
                    }
                },
            ))
            .child(
                self.button("rex-close", tr("Close"), cx, |this, window, cx| {
                    this.app.rex_picker = None;
                    this.focus.focus(window, cx);
                }),
            );
        if let Some(target) = picker.selected.clone() {
            buttons =
                buttons.child(
                    self.button("rex-attach", "Attach", cx, move |this, window, cx| {
                        this.app.connect_rex(target.clone());
                        this.focus.focus(window, cx);
                    }),
                );
        }
        panel = panel.child(buttons);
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
