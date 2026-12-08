// SPDX-License-Identifier: AGPL-3.0-only

//! Zero-dependency wire encoding helpers shared across config, subscription, and protocol crates.

/// Percent-decodes a URI component (fragment, query value, or userinfo).
///
/// Malformed `%XX` sequences are preserved verbatim rather than silently dropped.
#[must_use]
pub fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let mut iter = input.bytes();
    while let Some(b) = iter.next() {
        if b == b'%' {
            let Some(h1) = iter.next() else {
                bytes.push(b'%');
                break;
            };
            let Some(h2) = iter.next() else {
                bytes.push(b'%');
                bytes.push(h1);
                break;
            };
            let hex = [h1, h2];
            if let Ok(hex_str) = std::str::from_utf8(&hex)
                && let Ok(val) = u8::from_str_radix(hex_str, 16)
            {
                bytes.push(val);
                continue;
            }
            bytes.push(b'%');
            bytes.push(h1);
            bytes.push(h2);
            continue;
        }
        bytes.push(b);
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// Decodes base64 supporting both standard (`+/`) and URL-safe (`-_`) alphabets,
/// with or without padding (`=`), ignoring ASCII whitespace.
#[must_use]
pub fn decode_base64(input: &str) -> Option<Vec<u8>> {
    let mut output = Vec::with_capacity(input.len() / 4 * 3 + 3);
    let mut accum: u32 = 0;
    let mut bits = 0u32;

    for byte in input.bytes() {
        if byte.is_ascii_whitespace() || byte == b'=' {
            continue;
        }
        let value = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => return None,
        };
        accum = (accum << 6) | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            output.push((accum >> bits) as u8);
            accum &= (1 << bits) - 1;
        }
    }
    if bits >= 6 {
        return None;
    }
    Some(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn percent_decodes_utf8_and_preserves_malformed() {
        assert_eq!(percent_decode("US%20VIP%2001"), "US VIP 01");
        assert_eq!(percent_decode("%E9%A6%99%E6%B8%AF"), "香港");
        assert_eq!(percent_decode("100%ZZ"), "100%ZZ");
        assert_eq!(percent_decode("trail%"), "trail%");
    }

    #[test]
    fn decodes_standard_urlsafe_and_unpadded_base64() {
        assert_eq!(
            decode_base64("aGVsbG8").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(
            decode_base64("aGVs\nbG8=").as_deref(),
            Some(b"hello".as_slice())
        );
        assert_eq!(decode_base64("-_8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode_base64("+/8").as_deref(), Some(&[0xfb, 0xff][..]));
        assert_eq!(decode_base64("not!valid"), None);
    }
}
