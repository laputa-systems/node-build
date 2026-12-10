#[derive(Clone, Copy, PartialEq, Eq)]
enum Remainder {
    LowerEdge,
    BelowHalf,
    Half,
    AboveHalf,
    UpperEdge,
}

impl Remainder {
    fn classify(nickel: bool, trailing: u8, leading: u8, approximate: bool, uniform: bool) -> Self {
        let nearest = !nickel || matches!(trailing, 2 | 7);
        if approximate && uniform {
            match leading {
                0 if !nickel || matches!(trailing, 0 | 5) => return Self::LowerEdge,
                4 | 5 if nearest => return Self::Half,
                9 if !nickel || matches!(trailing, 4 | 9) => return Self::UpperEdge,
                _ => {}
            }
        }
        if !nearest {
            if trailing % 5 < 2 { Self::BelowHalf } else { Self::AboveHalf }
        } else if leading < 5 {
            Self::BelowHalf
        } else if leading == 5 && !approximate && uniform {
            Self::Half
        } else {
            Self::AboveHalf
        }
    }
}

#[repr(i32)]
enum RoundingDecision {
    RetryExact = -2,
    InexactError = -1,
    TowardZero = 0,
    AwayFromZero = 1,
}

/// Selects the direction to quantize a decimal to one or five units.
///
/// Mode uses ICU's UNumberFormatRoundingMode numbering. The trailing digit is
/// retained; the leading digit is discarded. For a leading 4 or 9, uniform
/// means the remaining discarded digits are all nines; otherwise all zeros.
/// For approximate input only the trusted prefix contributes to uniformity.
#[unsafe(no_mangle)]
pub extern "C" fn node_icu4x_rounding_direction(
    mode: u32, negative: bool, nickel: bool, trailing: u8, leading: u8,
    uniform: bool, approximate: bool, trusted: bool,
) -> i32 {
    use Remainder::{AboveHalf, BelowHalf, Half, LowerEdge, UpperEdge};
    use RoundingDecision::{AwayFromZero, InexactError, RetryExact, TowardZero};

    let remainder = Remainder::classify(nickel, trailing, leading, approximate, uniform);
    if approximate && (!trusted
        || (mode >= 4 && remainder == Half)
        || (mode < 4 && matches!(remainder, LowerEdge | UpperEdge)))
    {
        return RetryExact as i32;
    }

    let even = if nickel {
        trailing < 2 || trailing > 7 || (trailing == 2 && remainder != AboveHalf)
            || (trailing == 7 && remainder == AboveHalf)
    } else {
        trailing % 2 == 0
    };
    let away = match mode {
        0 => !negative,
        1 => negative,
        2 => false,
        3 => true,
        4..=6 | 8..=10 => match remainder {
            LowerEdge | BelowHalf => false,
            UpperEdge | AboveHalf => true,
            Half => match mode {
                4 => !even,
                5 => false,
                6 => true,
                8 => even,
                9 => !negative,
                10 => negative,
                _ => return InexactError as i32,
            },
        },
        _ => return InexactError as i32,
    };
    (if away { AwayFromZero } else { TowardZero }) as i32
}
