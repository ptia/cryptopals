use core::ascii;

pub fn buf_fmt_blocks(bs: &[u8], block_size: usize) -> String {
    let mut visible = String::new();
    for (i, &b) in bs.iter().enumerate() {
        if i != 0 && i % block_size == 0 {
            visible.push_str("\t\t");
        }
        let part: Vec<u8> = ascii::escape_default(b).collect();
        visible.push_str(str::from_utf8(&part).unwrap());
    }
    visible
}

pub fn buf_fmt(bs: &[u8]) -> String {
    let mut visible = String::new();
    for &b in bs {
        let part: Vec<u8> = ascii::escape_default(b).collect();
        visible.push_str(str::from_utf8(&part).unwrap());
    }
    visible
}

pub fn print_hex(bs: &[u8]) {
    println!(
        "[{}]",
        bs.iter()
            .map(|b| format!("{:02X}", b))
            .collect::<Vec<_>>()
            .join(", ")
    );
}
