//! Conservative local quantization: text/flat UI blocks stay exact, while
//! continuous-tone regions can lose color precision without softening edges.
use std::collections::HashSet;

pub(super) fn apply(rgb: &mut [u8], width: usize, height: usize, quality: usize) {
    let bits = match quality {
        1 => [5, 6, 5],
        2 => [5, 5, 5],
        3 => [4, 4, 4],
        _ => return,
    };
    if width == 0 || height == 0 || rgb.len() != width * height * 3 {
        return;
    }
    let palette: [[u8; 256]; 3] = std::array::from_fn(|c| {
        let levels = (1u16 << bits[c]) - 1;
        std::array::from_fn(|v| {
            let value = (v as u16 * levels + 127) / 255;
            ((value * 255 + levels / 2) / levels) as u8
        })
    });
    // Analyze original pixels, so classifications and edge masks never depend
    // on scan direction or on already-quantized neighbors.
    let original = rgb.to_vec();
    let pixel = |x: usize, y: usize| -> &[u8] {
        &original[(y * width + x) * 3..(y * width + x + 1) * 3]
    };
    let contrast = |a: &[u8], b: &[u8]| -> u8 {
        (0..3).map(|c| a[c].abs_diff(b[c])).max().unwrap_or(0)
    };
    const BLOCK: usize = 16;
    let mut colors = HashSet::with_capacity(33);
    for top in (0..height).step_by(BLOCK) {
        for left in (0..width).step_by(BLOCK) {
            let right = (left + BLOCK).min(width);
            let bottom = (top + BLOCK).min(height);
            colors.clear();
            let (mut flat, mut edges, mut pairs) = (0, 0, 0);
            for y in top..bottom {
                for x in left..right {
                    let p = pixel(x, y);
                    if colors.len() <= 32 {
                        colors.insert([p[0], p[1], p[2]]);
                    }
                    for (nx, ny) in [(x + 1, y), (x, y + 1)] {
                        if nx >= right || ny >= bottom { continue; }
                        let delta = contrast(p, pixel(nx, ny));
                        flat += usize::from(delta <= 2);
                        edges += usize::from(delta >= 32);
                        pairs += 1;
                    }
                }
            }
            // Few colors, large flat backgrounds and dense sharp edges are
            // characteristic of UI/text, including antialiased glyphs.
            if colors.len() <= 32 || pairs == 0 || flat * 5 >= pairs * 3 || edges * 5 >= pairs {
                continue;
            }
            for y in top..bottom {
                for x in left..right {
                    let p = pixel(x, y);
                    // Preserve a one-pixel neighborhood on both sides of an
                    // edge, including edges crossing classification blocks.
                    let sharp = (y.saturating_sub(1)..=(y + 1).min(height - 1)).any(|ny| {
                        (x.saturating_sub(1)..=(x + 1).min(width - 1))
                            .any(|nx| contrast(p, pixel(nx, ny)) >= 24)
                    });
                    if sharp { continue; }
                    let offset = (y * width + x) * 3;
                    for c in 0..3 {
                        // Nearest-value palette avoids truncation bias and
                        // keeps integer division out of the per-pixel path.
                        rgb[offset + c] = palette[c][usize::from(p[c])];
                    }
                }
            }
        }
    }
}
