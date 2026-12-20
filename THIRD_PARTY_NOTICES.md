# Third-party software

Tenimon includes these components under their respective licenses:

- GPUI 0.3.0 (macOS / Windows): Apache-2.0, https://github.com/zed-industries/gpui, patched at https://github.com/wynemo/tenimon-gpui/tree/0.3.0
- GPUI Component 0.13.0 (2498a580) and component icon assets (macOS / Windows): Apache-2.0, https://github.com/longbridge/gpui-component
- eframe / egui-winit (Linux): MIT / Apache-2.0, see vendor/eframe and vendor/egui-winit
- glutin (Linux): Apache-2.0, see vendor/glutin/LICENSE
- alacritty_terminal: Apache-2.0, see vendor/alacritty_terminal/LICENSE-APACHE
- Lilex: SIL Open Font License 1.1, see assets/fonts/lilex/OFL.txt
- IBM Plex Sans: SIL Open Font License 1.1, see assets/fonts/ibm-plex-sans/OFL.txt
- RustCrypto AES / OCB3: MIT / Apache-2.0, https://github.com/RustCrypto/AEADs
- vt100: MIT, https://github.com/doy/vt100-rust
- self_update: MIT, https://github.com/jaemk/self_update
- self-replace: Apache-2.0, https://github.com/mitsuhiko/self-replace
- Windows ConPTY: see licenses/conpty-LICENSE
- PowerShell prompt integration adapted from ELYTerminal: MIT, see licenses/elyterminal-MIT.txt and https://github.com/ELY-Open-Source/ELYTerminal

Other Rust dependencies retain the licenses declared in their Cargo manifests.

## Tailcat sharing helper

The bundled `tenimon-tailcat` helper uses Tailcat (BSD-3-Clause), Tailscale,
WireGuard, gVisor, the Go runtime, and a QR encoder. The pinned revision and
complete dependency license texts are distributed in `licenses/tailcat-NOTICES.txt`.

## ELYTerminal OSC 7501 parser

MIT License

Copyright (c) 2026 ELYTerminal contributors

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
