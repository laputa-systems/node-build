macro_rules! relative_markers {
    ($apply:ident) => {
        $apply! {
            LongSecondRelativeV1, ShortSecondRelativeV1, NarrowSecondRelativeV1;
            LongMinuteRelativeV1, ShortMinuteRelativeV1, NarrowMinuteRelativeV1;
            LongHourRelativeV1, ShortHourRelativeV1, NarrowHourRelativeV1;
            LongDayRelativeV1, ShortDayRelativeV1, NarrowDayRelativeV1;
            LongWeekRelativeV1, ShortWeekRelativeV1, NarrowWeekRelativeV1;
            LongMonthRelativeV1, ShortMonthRelativeV1, NarrowMonthRelativeV1;
            LongQuarterRelativeV1, ShortQuarterRelativeV1, NarrowQuarterRelativeV1;
            LongYearRelativeV1, ShortYearRelativeV1, NarrowYearRelativeV1;
        }
    };
}
