// Copyright 2026 Dell Technologies, All Rights Reserved
// SPDX-License-Identifier: Apache-2.0
//
// ECDSA signature encoding (pure): TPM (r, s) -> COSE r || s with low-S
// normalization, for P-256 (ES256) and P-384 (ES384) Device keys.

use alloc::vec;
use alloc::vec::Vec;

// P-256 curve order N (for low-S normalization)
const P256_ORDER: [u8; 32] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x00,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xBC, 0xE6, 0xFA, 0xAD, 0xA7, 0x17, 0x9E, 0x84,
    0xF3, 0xB9, 0xCA, 0xC2, 0xFC, 0x63, 0x25, 0x51,
];

// P-384 curve order N
const P384_ORDER: [u8; 48] = [
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
    0xC7, 0x63, 0x4D, 0x81, 0xF4, 0x37, 0x2D, 0xDF,
    0x58, 0x1A, 0x0D, 0xB2, 0x48, 0xB0, 0xA7, 0x7A,
    0xEC, 0xEC, 0x19, 0x6A, 0xCC, 0xC5, 0x29, 0x73,
];

/// Compare two equal-length big-endian integers
fn compare_bytes(a: &[u8], b: &[u8]) -> core::cmp::Ordering {
    for i in 0..a.len().min(b.len()) {
        match a[i].cmp(&b[i]) {
            core::cmp::Ordering::Equal => continue,
            other => return other,
        }
    }
    core::cmp::Ordering::Equal
}

/// a - b for equal-length big-endian integers (assumes a >= b).
fn subtract_bytes(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut result = vec![0u8; a.len()];
    let mut borrow: u16 = 0;
    for i in (0..a.len()).rev() {
        let diff = (a[i] as u16).wrapping_sub(b[i] as u16).wrapping_sub(borrow);
        result[i] = diff as u8;
        borrow = if diff > 0xFF { 1 } else { 0 };
    }
    result
}

/// Half of the curve order, n >> 1 (big-endian).
fn half_order(order: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; order.len()];
    let mut carry = 0u8;
    for (i, b) in order.iter().enumerate() {
        out[i] = (b >> 1) | (carry << 7);
        carry = b & 1;
    }
    out
}

/// Turn a TPM ECDSA signature (r, s) into COSE form r || s for the curve whose
/// coordinate size is `size` (32 = P-256, 48 = P-384): left-pad each value and
/// apply low-S normalization (s > n/2 → n − s). Pure; called by the UEFI signer.
pub fn normalize_ecdsa_signature(r: &[u8], s: &[u8], size: usize) -> Option<Vec<u8>> {
    let order: &[u8] = match size {
        32 => &P256_ORDER,
        48 => &P384_ORDER,
        _ => return None,
    };
    if r.len() > size || s.len() > size {
        return None;
    }
    let mut rp = vec![0u8; size];
    rp[size - r.len()..].copy_from_slice(r);
    let mut sp = vec![0u8; size];
    sp[size - s.len()..].copy_from_slice(s);
    if compare_bytes(&sp, &half_order(order)) == core::cmp::Ordering::Greater {
        sp = subtract_bytes(order, &sp);
    }
    rp.extend_from_slice(&sp);
    Some(rp)
}


#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_pads_and_keeps_low_s() {
        let sig = normalize_ecdsa_signature(&[1, 2], &[3], 32).unwrap();
        assert_eq!(sig.len(), 64);
        assert_eq!(&sig[30..32], &[1, 2]);
        assert_eq!(sig[63], 3);
    }

    #[test]
    fn p384_high_s_is_normalized() {
        // s = n - 1 (> n/2) must become 1
        let mut s = P384_ORDER.to_vec();
        *s.last_mut().unwrap() -= 1;
        let sig = normalize_ecdsa_signature(&[7], &s, 48).unwrap();
        assert_eq!(sig.len(), 96);
        assert!(sig[48..95].iter().all(|b| *b == 0));
        assert_eq!(sig[95], 1);
    }

    #[test]
    fn p256_high_s_is_normalized() {
        let mut s = P256_ORDER.to_vec();
        *s.last_mut().unwrap() -= 2;
        let sig = normalize_ecdsa_signature(&[7], &s, 32).unwrap();
        assert_eq!(sig[63], 2);
    }

    #[test]
    fn rejects_unknown_size_and_oversized_values() {
        assert!(normalize_ecdsa_signature(&[1], &[1], 66).is_none());
        assert!(normalize_ecdsa_signature(&[1u8; 33], &[1], 32).is_none());
    }

    #[test]
    fn half_order_is_n_shift_1() {
        let h = half_order(&P256_ORDER);
        assert_eq!(h[0], 0x7F);
        assert_eq!(*h.last().unwrap(), 0xA8);
    }
}