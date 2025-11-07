use std::{
    thread::sleep,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use cryptopals::mt19937::{MTRng, Rng};
use rand::random_range;

fn guess_seed_down_from(upper_bound: u32, first_sample: u32) -> u32 {
    for guess in (0..=upper_bound).rev() {
        let fs = MTRng::new(guess).random();
        if fs == first_sample {
            return guess;
        }
    }
    unreachable!("one has to work")
}

fn unix_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("its after 1970")
        .as_secs()
}

fn main() {
    println!("sleep 1");
    sleep(Duration::from_secs(random_range(10..100)));

    let seed = unix_timestamp() as u32;
    let mut rng = MTRng::new(seed);

    println!("sleep 2");
    sleep(Duration::from_secs(random_range(10..100)));

    let first_sample = rng.random();

    let seed_upper_bound = unix_timestamp() as u32;
    let seed_guess = guess_seed_down_from(seed_upper_bound, first_sample);

    assert_eq!(seed, seed_guess);
}
