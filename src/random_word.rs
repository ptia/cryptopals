use std::{
    fs::File,
    io::{BufRead, BufReader},
};

use rand::random_range;

pub fn random_word() -> Box<str> {
    let dict = File::open("/usr/share/dict/words").unwrap();
    let reader = BufReader::new(dict);
    let index = random_range(0..104334);
    reader
        .lines()
        .nth(index)
        .expect("index not in range")
        .expect("could not read line")
        .trim()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_newline() {
        let word = random_word();
        assert!(!word.contains('\n'));
    }
}
