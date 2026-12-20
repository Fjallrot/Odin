//! Self-contained ISO/IEC 18004 QR Code encoder (Byte mode, EC Level L, Versions 1–6).
//! Zero external dependencies so Odin stays a tiny single binary with offline builds.

use anyhow::{bail, Result};

/// A rendered QR Code square matrix (`true` = dark module, `false` = light module).
#[derive(Debug, Clone)]
pub struct QrCode {
    size: usize,
    modules: Vec<bool>,
}

struct VersionSpec {
    version: usize,
    size: usize,
    data_codewords: usize,
    ec_per_block: usize,
    blocks: usize,
    alignment: &'static [usize],
}

// ISO/IEC 18004 Table 9 (EC Level L, Versions 1..=6 — covers up to 134 bytes).
const VERSIONS_L: &[VersionSpec] = &[
    VersionSpec {
        version: 1,
        size: 21,
        data_codewords: 19,
        ec_per_block: 7,
        blocks: 1,
        alignment: &[],
    },
    VersionSpec {
        version: 2,
        size: 25,
        data_codewords: 34,
        ec_per_block: 10,
        blocks: 1,
        alignment: &[6, 18],
    },
    VersionSpec {
        version: 3,
        size: 29,
        data_codewords: 55,
        ec_per_block: 15,
        blocks: 1,
        alignment: &[6, 22],
    },
    VersionSpec {
        version: 4,
        size: 33,
        data_codewords: 80,
        ec_per_block: 20,
        blocks: 1,
        alignment: &[6, 26],
    },
    VersionSpec {
        version: 5,
        size: 37,
        data_codewords: 108,
        ec_per_block: 26,
        blocks: 1,
        alignment: &[6, 30],
    },
    VersionSpec {
        version: 6,
        size: 41,
        data_codewords: 136,
        ec_per_block: 18,
        blocks: 2,
        alignment: &[6, 34],
    },
];

impl QrCode {
    /// Encodes arbitrary UTF-8 / binary bytes into a standard scannable QR Code (EC Level L).
    pub fn encode(data: &[u8]) -> Result<Self> {
        // Byte mode header is 4 bits mode (0100) + 8 bits length = 12 bits;
        // total bits needed = 12 + 8 * len (plus up to 4 terminator bits, padded to byte).
        let spec = VERSIONS_L
            .iter()
            .find(|v| v.data_codewords * 8 >= 12 + data.len() * 8)
            .ok_or_else(|| anyhow::anyhow!("QR payload too long ({} bytes, max 134)", data.len()))?;

        if data.len() > 255 {
            bail!("QR payload exceeds 255 bytes");
        }

        let data_cw = encode_byte_mode(data, spec.data_codewords);
        let all_cw = build_interleaved_codewords(&data_cw, spec);

        let size = spec.size;
        let mut base = vec![false; size * size];
        let mut is_func = vec![false; size * size];

        place_function_patterns(&mut base, &mut is_func, spec);
        place_codewords(&mut base, &is_func, size, &all_cw);

        // Choose the lowest-penalty mask out of 0..=7
        let mut best_modules = Vec::new();
        let mut best_penalty = u32::MAX;
        for mask in 0u8..8 {
            let mut candidate = base.clone();
            apply_mask(&mut candidate, &is_func, size, mask);
            place_format_bits(&mut candidate, size, mask);
            let penalty = penalty_score(&candidate, size);
            if penalty < best_penalty {
                best_penalty = penalty;
                best_modules = candidate;
            }
        }

        Ok(Self {
            size,
            modules: best_modules,
        })
    }

    pub fn size(&self) -> usize {
        self.size
    }

    pub fn get(&self, x: usize, y: usize) -> bool {
        self.modules[y * self.size + x]
    }

    /// Renders a compact, scannable Unicode half-block QR Code for terminals
    /// (always with a white/light quiet zone so dark and light terminals scan reliably).
    pub fn to_terminal_unicode(&self) -> String {
        let quiet = 2usize;
        let total = self.size + quiet * 2;
        let is_dark = |x: usize, y: usize| -> bool {
            if x < quiet || y < quiet || x >= quiet + self.size || y >= quiet + self.size {
                false
            } else {
                self.get(x - quiet, y - quiet)
            }
        };

        let mut out = String::new();
        let mut y = 0usize;
        while y < total {
            // Invert visually with ANSI black-on-white or emit light-border half blocks:
            // Using standard terminal contrast where '█' is bright foreground on dark bg:
            // Represent light modules as solid foreground blocks and dark modules as spaces,
            // which renders crisp black modules on a white background in dark terminals!
            // Actually, even better: explicit ANSI black-on-white (`\x1b[30;47m`) guarantees
            // true black modules on white quiet zone in BOTH dark and light terminals.
            out.push_str("  \x1b[30;47m");
            for x in 0..total {
                let top = is_dark(x, y);
                let bot = if y + 1 < total {
                    is_dark(x, y + 1)
                } else {
                    false
                };
                let ch = match (top, bot) {
                    (true, true) => '█',
                    (true, false) => '▀',
                    (false, true) => '▄',
                    (false, false) => ' ',
                };
                out.push(ch);
            }
            out.push_str("\x1b[0m\n");
            y += 2;
        }
        out
    }
}

fn encode_byte_mode(data: &[u8], capacity_cw: usize) -> Vec<u8> {
    let mut bits: Vec<bool> = Vec::with_capacity(capacity_cw * 8);
    // Mode indicator: Byte mode = 0100
    push_bits(&mut bits, 0b0100, 4);
    // Character count (8 bits for Versions 1..=9)
    push_bits(&mut bits, data.len() as u32, 8);
    for &b in data {
        push_bits(&mut bits, b as u32, 8);
    }

    let capacity_bits = capacity_cw * 8;
    // Terminator: up to 4 zero bits
    let term = (capacity_bits - bits.len()).min(4);
    for _ in 0..term {
        bits.push(false);
    }
    // Pad to byte boundary
    while bits.len() % 8 != 0 {
        bits.push(false);
    }

    let mut out = Vec::with_capacity(capacity_cw);
    for chunk in bits.chunks(8) {
        let mut byte = 0u8;
        for &bit in chunk {
            byte = (byte << 1) | u8::from(bit);
        }
        out.push(byte);
    }

    // Pad codewords: alternating 0xEC, 0x11
    let mut toggle = false;
    while out.len() < capacity_cw {
        out.push(if toggle { 0x11 } else { 0xEC });
        toggle = !toggle;
    }
    out
}

fn push_bits(bits: &mut Vec<bool>, val: u32, count: usize) {
    for i in (0..count).rev() {
        bits.push(((val >> i) & 1) != 0);
    }
}

fn build_interleaved_codewords(data_cw: &[u8], spec: &VersionSpec) -> Vec<u8> {
    let block_len = spec.data_codewords / spec.blocks;
    let mut data_blocks: Vec<&[u8]> = Vec::with_capacity(spec.blocks);
    let mut ec_blocks: Vec<Vec<u8>> = Vec::with_capacity(spec.blocks);
    let poly = rs_generator(spec.ec_per_block);

    for b in 0..spec.blocks {
        let slice = &data_cw[b * block_len..(b + 1) * block_len];
        data_blocks.push(slice);
        ec_blocks.push(rs_remainder(slice, &poly));
    }

    let mut out = Vec::with_capacity(spec.data_codewords + spec.blocks * spec.ec_per_block);
    for i in 0..block_len {
        for block in &data_blocks {
            out.push(block[i]);
        }
    }
    for i in 0..spec.ec_per_block {
        for block in &ec_blocks {
            out.push(block[i]);
        }
    }
    out
}

fn gf_mul(mut x: u8, mut y: u8) -> u8 {
    let mut acc = 0u8;
    for _ in 0..8 {
        if (y & 1) != 0 {
            acc ^= x;
        }
        let hi = (x & 0x80) != 0;
        x <<= 1;
        if hi {
            x ^= 0x1D; // x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
        }
        y >>= 1;
    }
    acc
}

fn rs_generator(degree: usize) -> Vec<u8> {
    // Polynomial coefficients excluding leading x^degree term (monic, highest degree first)
    let mut poly = vec![0u8; degree];
    poly[degree - 1] = 1;
    let mut root = 1u8;
    for _ in 0..degree {
        for j in 0..degree {
            poly[j] = gf_mul(poly[j], root);
            if j + 1 < degree {
                poly[j] ^= poly[j + 1];
            }
        }
        root = gf_mul(root, 2);
    }
    poly
}

fn rs_remainder(data: &[u8], poly: &[u8]) -> Vec<u8> {
    let mut rem = vec![0u8; poly.len()];
    for &b in data {
        let factor = b ^ rem[0];
        rem.rotate_left(1);
        *rem.last_mut().unwrap() = 0;
        for (r, &g) in rem.iter_mut().zip(poly.iter()) {
            *r ^= gf_mul(g, factor);
        }
    }
    rem
}

fn place_function_patterns(grid: &mut [bool], is_func: &mut [bool], spec: &VersionSpec) {
    let size = spec.size;
    let set = |grid: &mut [bool], is_func: &mut [bool], x: usize, y: usize, dark: bool| {
        grid[y * size + x] = dark;
        is_func[y * size + x] = true;
    };

    // Timing patterns
    for i in 0..size {
        set(grid, is_func, i, 6, i % 2 == 0);
        set(grid, is_func, 6, i, i % 2 == 0);
    }

    // 3 Finder patterns + separators
    for &(fx, fy) in &[(0isize, 0isize), (size as isize - 7, 0), (0, size as isize - 7)] {
        for dy in -1isize..=7 {
            for dx in -1isize..=7 {
                let x = fx + dx;
                let y = fy + dy;
                if x >= 0 && y >= 0 && (x as usize) < size && (y as usize) < size {
                    let dist = (dx - 3).abs().max((dy - 3).abs());
                    let dark = dist != 2 && dist != 4;
                    set(grid, is_func, x as usize, y as usize, dark);
                }
            }
        }
    }

    // Alignment patterns (5x5)
    for &cy in spec.alignment {
        for &cx in spec.alignment {
            // Skip corners overlapping the 3 finder patterns
            let overlaps_finder =
                (cx < 9 && cy < 9) || (cx < 9 && cy >= size - 8) || (cx >= size - 8 && cy < 9);
            if overlaps_finder {
                continue;
            }
            for dy in -2isize..=2 {
                for dx in -2isize..=2 {
                    let dist = dx.abs().max(dy.abs());
                    let dark = dist != 1;
                    set(
                        grid,
                        is_func,
                        (cx as isize + dx) as usize,
                        (cy as isize + dy) as usize,
                        dark,
                    );
                }
            }
        }
    }

    // Reserve format information areas (actual bits written after masking)
    for i in 0..=8 {
        is_func[8 * size + i] = true;
        is_func[i * size + 8] = true;
    }
    for i in 0..8 {
        is_func[8 * size + (size - 1 - i)] = true;
    }
    for i in 0..7 {
        is_func[(size - 1 - i) * size + 8] = true;
    }

    // Fixed dark module at (8, 4*version + 9) == (8, size - 8)
    let _ = spec.version;
    set(grid, is_func, 8, size - 8, true);
}

fn place_codewords(grid: &mut [bool], is_func: &[bool], size: usize, codewords: &[u8]) {
    let total_bits = codewords.len() * 8;
    let mut bit_idx = 0usize;
    let mut upward = true;
    let mut x = size as isize - 1;

    while x >= 1 {
        if x == 6 {
            x -= 1; // Skip vertical timing column
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let cx = (x - dx) as usize;
                if !is_func[y * size + cx] {
                    let dark = if bit_idx < total_bits {
                        let byte = codewords[bit_idx / 8];
                        ((byte >> (7 - (bit_idx % 8))) & 1) != 0
                    } else {
                        false
                    };
                    grid[y * size + cx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        x -= 2;
    }
}

fn apply_mask(grid: &mut [bool], is_func: &[bool], size: usize, mask: u8) {
    for y in 0..size {
        for x in 0..size {
            if is_func[y * size + x] {
                continue;
            }
            let invert = match mask {
                0 => (y + x) % 2 == 0,
                1 => y % 2 == 0,
                2 => x % 3 == 0,
                3 => (y + x) % 3 == 0,
                4 => ((y / 2) + (x / 3)) % 2 == 0,
                5 => ((y * x) % 2) + ((y * x) % 3) == 0,
                6 => (((y * x) % 2) + ((y * x) % 3)) % 2 == 0,
                7 => (((y + x) % 2) + ((y * x) % 3)) % 2 == 0,
                _ => false,
            };
            if invert {
                grid[y * size + x] = !grid[y * size + x];
            }
        }
    }
}

/// Computes the 15-bit BCH(15,5) format string for EC Level L (`01`) + `mask` (0..=7).
pub(crate) fn format_bits_level_l(mask: u8) -> u16 {
    let data: u16 = (0b01 << 3) | (mask as u16 & 0b111);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if (rem & (1 << (i + 10))) != 0 {
            rem ^= 0x537 << i;
        }
    }
    ((data << 10) | rem) ^ 0x5412
}

fn place_format_bits(grid: &mut [bool], size: usize, mask: u8) {
    let bits = format_bits_level_l(mask);
    let bit = |pos: u8| -> bool { ((bits >> pos) & 1) != 0 };

    // Copy 1 (top-left): MSB (bit 14) at (0,8) .. LSB (bit 0) at (8,0)
    for i in 0..6 {
        grid[8 * size + i] = bit(14 - i as u8);
    }
    grid[8 * size + 7] = bit(8);
    grid[8 * size + 8] = bit(7);
    grid[7 * size + 8] = bit(6);
    for i in 0..6 {
        grid[(5 - i) * size + 8] = bit(5 - i as u8);
    }

    // Copy 2: MSB (bit 14..=8) at bottom-left col 8, LSB (bit 7..=0) at top-right row 8
    for i in 0..7 {
        grid[(size - 1 - i) * size + 8] = bit(14 - i as u8);
    }
    for i in 0..8 {
        grid[8 * size + (size - 8 + i)] = bit(7 - i as u8);
    }
}

fn penalty_score(grid: &Vec<bool>, size: usize) -> u32 {
    let at = |x: usize, y: usize| grid[y * size + x];
    let mut score = 0u32;

    // Rule 1: runs of >= 5 same-colored modules
    for y in 0..size {
        let mut run_color = at(0, y);
        let mut run_len = 1u32;
        for x in 1..size {
            if at(x, y) == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5);
                }
                run_color = at(x, y);
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5);
        }
    }
    for x in 0..size {
        let mut run_color = at(x, 0);
        let mut run_len = 1u32;
        for y in 1..size {
            if at(x, y) == run_color {
                run_len += 1;
            } else {
                if run_len >= 5 {
                    score += 3 + (run_len - 5);
                }
                run_color = at(x, y);
                run_len = 1;
            }
        }
        if run_len >= 5 {
            score += 3 + (run_len - 5);
        }
    }

    // Rule 2: 2x2 same-colored blocks
    for y in 0..size - 1 {
        for x in 0..size - 1 {
            let c = at(x, y);
            if c == at(x + 1, y) && c == at(x, y + 1) && c == at(x + 1, y + 1) {
                score += 3;
            }
        }
    }

    // Rule 4: dark/light balance
    let dark = grid.iter().filter(|&&b| b).count() as i32;
    let total = (size * size) as i32;
    let k = ((dark * 20 - total * 10).abs() + total - 1) / total - 1;
    score += (k.max(0) as u32) * 10;

    score
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn format_bits_match_iso_table() {
        assert_eq!(format_bits_level_l(0), 0x77C4);
        assert_eq!(format_bits_level_l(1), 0x72F3);
        assert_eq!(format_bits_level_l(2), 0x7DAA);
        assert_eq!(format_bits_level_l(3), 0x789D);
        assert_eq!(format_bits_level_l(4), 0x662F);
        assert_eq!(format_bits_level_l(5), 0x6318);
        assert_eq!(format_bits_level_l(6), 0x6C41);
        assert_eq!(format_bits_level_l(7), 0x6976);
    }

    #[test]
    fn encodes_pairing_url_and_finder_patterns() {
        let url = "https://odin-relay.fjallrot.com/pair?code=ODIN-482-K9P";
        let qr = QrCode::encode(url.as_bytes()).unwrap();
        assert_eq!(qr.size(), 33); // Version 4 (80 data cw fits 54-byte URL cleanly)
        // Top-left finder center and corners are dark
        assert!(qr.get(0, 0));
        assert!(qr.get(3, 3));
        assert!(!qr.get(1, 1));
        assert!(!qr.get(7, 0)); // separator
        // Fixed dark module
        assert!(qr.get(8, qr.size() - 8));
        // Terminal rendering produces non-empty output
        assert!(qr.to_terminal_unicode().contains('█'));
    }
}
