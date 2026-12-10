include!(concat!(env!("NODE_ICU4X_DATA"), "/currency_digits.rs"));

/// Returns the standard fraction digits for a three-letter ASCII currency code.
#[unsafe(no_mangle)]
pub extern "C" fn node_icu4x_currency_digits(first: u8, second: u8, third: u8) -> u8 {
    let code = [first, second, third];
    match CURRENCY_DIGITS.binary_search_by_key(&code, |&(code, _)| code) {
        Ok(index) => CURRENCY_DIGITS[index].1,
        Err(_) => DEFAULT_DIGITS,
    }
}
