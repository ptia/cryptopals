pub const N: usize = 624;
const M: usize = 397;
const W: u8 = 32;
const R: u8 = 31;
const UMASK: u32 = 0xffffffff << R;
const LMASK: u32 = 0xffffffff >> (W - R);
const A: u32 = 0x9908b0df;
pub const U: u8 = 11;
pub const S: u8 = 7;
pub const T: u8 = 15;
pub const L: u8 = 18;
pub const B: u32 = 0x9d2c5680;
pub const C: u32 = 0xefc60000;
const F: u32 = 1812433253;

pub trait Rng {
    fn random(&mut self) -> u32;
}

pub struct MTRng {
    state_array: [u32; N],
    state_index: usize, // 0 < state_index < N
}

impl MTRng {
    pub fn from_state(state_array: &[u32; N]) -> Self {
        MTRng {
            state_array: *state_array,
            state_index: 0,
        }
    }

    pub fn new(mut seed: u32) -> Self {
        let mut state = MTRng {
            state_array: [0; N],
            state_index: 0,
        };

        state.state_array[0] = seed;

        for i in 1..N {
            seed = F.wrapping_mul(seed ^ (seed >> (W - 2))) + i as u32;
            state.state_array[i] = seed;
        }

        state
    }
}

impl Rng for MTRng {
    fn random(&mut self) -> u32 {
        let mut k = self.state_index;

        let mut j = k as i32 - (N as i32 - 1);
        if j < 0 {
            j += N as i32;
        }

        let mut x = (self.state_array[k] & UMASK) | (self.state_array[j as usize] & LMASK);

        let mut x_a = x >> 1;
        if (x & 1) != 0 {
            x_a ^= A;
        }

        j = k as i32 - (N as i32 - M as i32);
        if j < 0 {
            j += N as i32;
        }

        x = self.state_array[j as usize] ^ x_a;
        self.state_array[k] = x;

        k += 1;
        if k >= N {
            k = 0;
        }
        self.state_index = k;

        temper(x)
    }
}

pub fn temper(x: u32) -> u32 {
    let mut y = x ^ (x >> U);
    y = y ^ ((y << S) & B);
    y = y ^ ((y << T) & C);
    y = y ^ (y >> L);
    y
}

#[cfg(test)]
mod test {

    use super::*;
    #[test]
    fn test_one() {
        let seed = 0;
        let mut mt_rng = Box::new(MTRng::new(seed));
        let expected = [2357136044];
        let generated: Box<[u32]> = (0..expected.len()).map(|_| mt_rng.random()).collect();
        assert_eq!(expected, *generated);
    }

    #[test]
    fn test_seq() {
        let seed = 123;
        let mut mt_rng = Box::new(MTRng::new(seed));
        let expected = [
            2991312382, 3062119789, 1228959102, 1840268610, 974319580, 2967327842, 2367878886,
            3088727057, 3090095699, 2109339754, 1817228411, 3350193721, 4212350166, 1764906721,
            2941321312, 2489768049, 2065586814, 601083951, 1684131913, 1722357280,
        ];
        let generated: Box<[u32]> = (0..expected.len()).map(|_| mt_rng.random()).collect();
        assert_eq!(expected, *generated);
    }

    #[test]
    fn test_not_crash() {
        let mut mt_rng = Box::new(MTRng::new(123));
        for _ in 0..10000 {
            mt_rng.random();
        }
    }
}
