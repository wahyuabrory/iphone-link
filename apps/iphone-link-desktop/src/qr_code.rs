//! Zero-dependency ISO/IEC 18004 QR Code encoder (Byte mode, ECC Level L, Versions 1..10).
//! Renders crisp RGBA8 pixel buffers for Slint UI display (used by Wireless Safari Camera).

/// Renders a QR code for `data` into a crisp square RGBA8 image (pure black modules on white
/// background with a 4-module quiet zone), scaled by integer `module_px`.
pub fn render_qr_rgba(data: &str, module_px: u32) -> Option<(Vec<u8>, u32, u32)> {
    let (modules, size) = encode_qr_matrix(data.as_bytes())?;
    let quiet = 4usize;
    let total_mods = size + quiet * 2;
    let scale = module_px.max(2) as usize;
    let img_px = total_mods * scale;
    let mut rgba = vec![255u8; img_px * img_px * 4];
    for my in 0..size {
        for mx in 0..size {
            if modules[my * size + mx] {
                let x0 = (mx + quiet) * scale;
                let y0 = (my + quiet) * scale;
                for dy in 0..scale {
                    let row = (y0 + dy) * img_px;
                    for dx in 0..scale {
                        let idx = (row + x0 + dx) * 4;
                        rgba[idx] = 16;
                        rgba[idx + 1] = 18;
                        rgba[idx + 2] = 24;
                        rgba[idx + 3] = 255;
                    }
                }
            }
        }
    }
    Some((rgba, img_px as u32, img_px as u32))
}

struct VersionSpec {
    version: usize,
    total_codewords: usize,
    ec_per_block: usize,
    num_blocks_g1: usize,
    data_cw_g1: usize,
    num_blocks_g2: usize,
    data_cw_g2: usize,
    align_coords: &'static [usize],
}

// ISO/IEC 18004 Table 9 (ECC Level L, Versions 1..10 - supports up to 271 bytes)
const VERSIONS_L: &[VersionSpec] = &[
    VersionSpec { version: 1, total_codewords: 26, ec_per_block: 7, num_blocks_g1: 1, data_cw_g1: 19, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[] },
    VersionSpec { version: 2, total_codewords: 44, ec_per_block: 10, num_blocks_g1: 1, data_cw_g1: 34, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 18] },
    VersionSpec { version: 3, total_codewords: 70, ec_per_block: 15, num_blocks_g1: 1, data_cw_g1: 55, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 22] },
    VersionSpec { version: 4, total_codewords: 100, ec_per_block: 20, num_blocks_g1: 1, data_cw_g1: 80, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 26] },
    VersionSpec { version: 5, total_codewords: 134, ec_per_block: 26, num_blocks_g1: 1, data_cw_g1: 108, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 30] },
    VersionSpec { version: 6, total_codewords: 172, ec_per_block: 18, num_blocks_g1: 2, data_cw_g1: 68, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 34] },
    VersionSpec { version: 7, total_codewords: 196, ec_per_block: 20, num_blocks_g1: 2, data_cw_g1: 78, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 22, 38] },
    VersionSpec { version: 8, total_codewords: 242, ec_per_block: 24, num_blocks_g1: 2, data_cw_g1: 97, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 24, 42] },
    VersionSpec { version: 9, total_codewords: 292, ec_per_block: 30, num_blocks_g1: 2, data_cw_g1: 116, num_blocks_g2: 0, data_cw_g2: 0, align_coords: &[6, 26, 46] },
    VersionSpec { version: 10, total_codewords: 346, ec_per_block: 18, num_blocks_g1: 2, data_cw_g1: 68, num_blocks_g2: 2, data_cw_g2: 69, align_coords: &[6, 28, 50] },
];

// Version info 18-bit BCH strings for versions 7..10 (ISO/IEC 18004 Annex D)
const VERSION_INFO_BITS: &[u32] = &[
    0x07C94, // v7
    0x085BC, // v8
    0x09A99, // v9
    0x0A4D3, // v10
];

fn encode_qr_matrix(data: &[u8]) -> Option<(Vec<bool>, usize)> {
    let spec = VERSIONS_L.iter().find(|s| {
        let total_data_cw = s.num_blocks_g1 * s.data_cw_g1 + s.num_blocks_g2 * s.data_cw_g2;
        let cc_bits = if s.version <= 9 { 8 } else { 16 };
        let needed_bits = 4 + cc_bits + data.len() * 8;
        needed_bits <= total_data_cw * 8
    })?;

    let total_data_cw = spec.num_blocks_g1 * spec.data_cw_g1 + spec.num_blocks_g2 * spec.data_cw_g2;
    let mut bits: Vec<bool> = Vec::with_capacity(total_data_cw * 8);
    // Mode indicator: Byte = 0100
    push_bits(&mut bits, 0b0100, 4);
    // Character count
    let cc_bits = if spec.version <= 9 { 8 } else { 16 };
    push_bits(&mut bits, data.len() as u32, cc_bits);
    for &b in data {
        push_bits(&mut bits, u32::from(b), 8);
    }
    // Terminator (up to 4 zero bits)
    let max_bits = total_data_cw * 8;
    for _ in 0..4.min(max_bits - bits.len()) {
        bits.push(false);
    }
    // Pad to byte boundary
    while bits.len() % 8 != 0 {
        bits.push(false);
    }
    let mut data_cw: Vec<u8> = Vec::with_capacity(total_data_cw);
    for chunk in bits.chunks_exact(8) {
        let mut b = 0u8;
        for &bit in chunk {
            b = (b << 1) | u8::from(bit);
        }
        data_cw.push(b);
    }
    let pad_bytes = [0xECu8, 0x11u8];
    let mut pad_i = 0;
    while data_cw.len() < total_data_cw {
        data_cw.push(pad_bytes[pad_i & 1]);
        pad_i += 1;
    }

    // Split into RS blocks and compute EC codewords
    let gen_poly = rs_generator_poly(spec.ec_per_block);
    let mut data_blocks: Vec<&[u8]> = Vec::new();
    let mut ec_blocks: Vec<Vec<u8>> = Vec::new();
    let mut offset = 0usize;
    for _ in 0..spec.num_blocks_g1 {
        let blk = &data_cw[offset..offset + spec.data_cw_g1];
        offset += spec.data_cw_g1;
        ec_blocks.push(rs_remainder(blk, &gen_poly));
        data_blocks.push(blk);
    }
    for _ in 0..spec.num_blocks_g2 {
        let blk = &data_cw[offset..offset + spec.data_cw_g2];
        offset += spec.data_cw_g2;
        ec_blocks.push(rs_remainder(blk, &gen_poly));
        data_blocks.push(blk);
    }

    // Interleave data codewords, then EC codewords
    let mut final_cw: Vec<u8> = Vec::with_capacity(spec.total_codewords);
    let max_data_len = spec.data_cw_g1.max(spec.data_cw_g2);
    for i in 0..max_data_len {
        for blk in &data_blocks {
            if i < blk.len() {
                final_cw.push(blk[i]);
            }
        }
    }
    for i in 0..spec.ec_per_block {
        for ec in &ec_blocks {
            final_cw.push(ec[i]);
        }
    }

    let size = spec.version * 4 + 17;
    let mut is_func = vec![false; size * size];
    let mut base = vec![false; size * size];

    // Draw function patterns
    draw_finder(&mut base, &mut is_func, size, 0, 0);
    draw_finder(&mut base, &mut is_func, size, size - 7, 0);
    draw_finder(&mut base, &mut is_func, size, 0, size - 7);

    // Timing patterns
    for i in 8..(size - 8) {
        let dark = (i & 1) == 0;
        set_func(&mut base, &mut is_func, size, i, 6, dark);
        set_func(&mut base, &mut is_func, size, 6, i, dark);
    }

    // Alignment patterns
    let coords = spec.align_coords;
    for &cy in coords {
        for &cx in coords {
            let on_finder = (cx <= 8 && cy <= 8)
                || (cx >= size - 9 && cy <= 8)
                || (cx <= 8 && cy >= size - 9);
            if !on_finder {
                draw_alignment(&mut base, &mut is_func, size, cx, cy);
            }
        }
    }

    // Dark module + reserve format info areas
    set_func(&mut base, &mut is_func, size, 8, size - 8, true);
    for i in 0..9 {
        if i != 6 {
            is_func[8 * size + i] = true;
            is_func[i * size + 8] = true;
        }
    }
    for i in 0..8 {
        is_func[8 * size + (size - 1 - i)] = true;
        is_func[(size - 1 - i) * size + 8] = true;
    }

    // Version info for v7..v10
    if spec.version >= 7 {
        let vbits = VERSION_INFO_BITS[spec.version - 7];
        for i in 0..18 {
            let dark = ((vbits >> i) & 1) != 0;
            let a = i / 3;
            let b = size - 11 + (i % 3);
            set_func(&mut base, &mut is_func, size, b, a, dark);
            set_func(&mut base, &mut is_func, size, a, b, dark);
        }
    }

    // Place data bits in upward/downward 2-column zigzag
    let mut bit_idx = 0usize;
    let total_bits = final_cw.len() * 8;
    let mut right = size as isize - 1;
    let mut upward = true;
    while right >= 1 {
        if right == 6 {
            right -= 1;
        }
        for step in 0..size {
            let y = if upward { size - 1 - step } else { step };
            for dx in 0..2 {
                let x = (right - dx) as usize;
                let idx = y * size + x;
                if !is_func[idx] {
                    let dark = if bit_idx < total_bits {
                        ((final_cw[bit_idx >> 3] >> (7 - (bit_idx & 7))) & 1) != 0
                    } else {
                        false
                    };
                    base[idx] = dark;
                    bit_idx += 1;
                }
            }
        }
        upward = !upward;
        right -= 2;
    }

    // Pick lowest-penalty mask (0..8)
    let mut best_mat = Vec::new();
    let mut best_pen = u32::MAX;
    for mask in 0..8u8 {
        let mut mat = base.clone();
        for y in 0..size {
            for x in 0..size {
                let idx = y * size + x;
                if !is_func[idx] && mask_bit(mask, x, y) {
                    mat[idx] = !mat[idx];
                }
            }
        }
        draw_format_bits(&mut mat, size, mask);
        let pen = evaluate_penalty(&mat, size);
        if pen < best_pen {
            best_pen = pen;
            best_mat = mat;
        }
    }

    Some((best_mat, size))
}

fn push_bits(out: &mut Vec<bool>, val: u32, len: usize) {
    for i in (0..len).rev() {
        out.push(((val >> i) & 1) != 0);
    }
}

fn set_func(mat: &mut [bool], is_func: &mut [bool], size: usize, x: usize, y: usize, dark: bool) {
    let idx = y * size + x;
    mat[idx] = dark;
    is_func[idx] = true;
}

fn draw_finder(mat: &mut [bool], is_func: &mut [bool], size: usize, ox: usize, oy: usize) {
    for dy in -1isize..=7 {
        for dx in -1isize..=7 {
            let x = ox as isize + dx;
            let y = oy as isize + dy;
            if x < 0 || y < 0 || x >= size as isize || y >= size as isize {
                continue;
            }
            let dark = (0..=6).contains(&dx)
                && (0..=6).contains(&dy)
                && (dx == 0
                    || dx == 6
                    || dy == 0
                    || dy == 6
                    || ((2..=4).contains(&dx) && (2..=4).contains(&dy)));
            set_func(mat, is_func, size, x as usize, y as usize, dark);
        }
    }
}

fn draw_alignment(mat: &mut [bool], is_func: &mut [bool], size: usize, cx: usize, cy: usize) {
    for dy in -2isize..=2 {
        for dx in -2isize..=2 {
            let dark = dx.abs().max(dy.abs()) != 1;
            set_func(
                mat,
                is_func,
                size,
                (cx as isize + dx) as usize,
                (cy as isize + dy) as usize,
                dark,
            );
        }
    }
}

fn mask_bit(mask: u8, x: usize, y: usize) -> bool {
    match mask {
        0 => (x + y) % 2 == 0,
        1 => y % 2 == 0,
        2 => x % 3 == 0,
        3 => (x + y) % 3 == 0,
        4 => ((y / 2) + (x / 3)) % 2 == 0,
        5 => ((x * y) % 2) + ((x * y) % 3) == 0,
        6 => (((x * y) % 2) + ((x * y) % 3)) % 2 == 0,
        _ => (((x + y) % 2) + ((x * y) % 3)) % 2 == 0,
    }
}

fn draw_format_bits(mat: &mut [bool], size: usize, mask: u8) {
    // ECC Level L format indicator = 0b01, combined with 3-bit mask -> 5-bit data
    let data = (0b01u32 << 3) | u32::from(mask & 7);
    let mut rem = data << 10;
    for i in (0..5).rev() {
        if ((rem >> (i + 10)) & 1) != 0 {
            rem ^= 0b101_0011_0111 << i;
        }
    }
    let bits = ((data << 10) | rem) ^ 0b101_0100_0001_0010;

    // Place around top-left finder
    for i in 0..6 {
        mat[i * size + 8] = ((bits >> i) & 1) != 0;
    }
    mat[7 * size + 8] = ((bits >> 6) & 1) != 0;
    mat[8 * size + 8] = ((bits >> 7) & 1) != 0;
    mat[8 * size + 7] = ((bits >> 8) & 1) != 0;
    for i in 9..15 {
        mat[8 * size + (14 - i)] = ((bits >> i) & 1) != 0;
    }

    // Place along bottom-left and top-right
    for i in 0..8 {
        mat[8 * size + (size - 1 - i)] = ((bits >> i) & 1) != 0;
    }
    for i in 8..15 {
        mat[(size - 15 + i) * size + 8] = ((bits >> i) & 1) != 0;
    }
}

fn evaluate_penalty(mat: &[bool], size: usize) -> u32 {
    let mut pen = 0u32;
    // Rule 1: runs of >= 5 identical modules in rows & cols
    for y in 0..size {
        let mut run = 1u32;
        for x in 1..size {
            if mat[y * size + x] == mat[y * size + x - 1] {
                run += 1;
                if run == 5 {
                    pen += 3;
                } else if run > 5 {
                    pen += 1;
                }
            } else {
                run = 1;
            }
        }
    }
    for x in 0..size {
        let mut run = 1u32;
        for y in 1..size {
            if mat[y * size + x] == mat[(y - 1) * size + x] {
                run += 1;
                if run == 5 {
                    pen += 3;
                } else if run > 5 {
                    pen += 1;
                }
            } else {
                run = 1;
            }
        }
    }
    // Rule 2: 2x2 blocks
    for y in 0..(size - 1) {
        for x in 0..(size - 1) {
            let c = mat[y * size + x];
            if c == mat[y * size + x + 1]
                && c == mat[(y + 1) * size + x]
                && c == mat[(y + 1) * size + x + 1]
            {
                pen += 3;
            }
        }
    }
    // Rule 4: dark/light balance
    let dark = mat.iter().filter(|&&b| b).count();
    let total = size * size;
    let pct = (dark * 100) / total;
    let diff = pct.abs_diff(50) / 5;
    pen += (diff as u32) * 10;
    pen
}

fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            out ^= a;
        }
        let hi = (a & 0x80) != 0;
        a <<= 1;
        if hi {
            a ^= 0x1D; // QR GF(2^8) primitive polynomial x^8 + x^4 + x^3 + x^2 + 1
        }
        b >>= 1;
    }
    out
}

fn rs_generator_poly(degree: usize) -> Vec<u8> {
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

fn rs_remainder(data: &[u8], gen: &[u8]) -> Vec<u8> {
    let deg = gen.len();
    let mut rem = vec![0u8; deg];
    for &b in data {
        let factor = b ^ rem[0];
        rem.copy_within(1..deg, 0);
        rem[deg - 1] = 0;
        for j in 0..deg {
            rem[j] ^= gf_mul(gen[j], factor);
        }
    }
    rem
}
