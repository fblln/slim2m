//! Sunrise and sunset from a latitude and longitude, with no allocation and no I/O.
//!
//! A streetlight controller that only knows wall-clock times is a timer. What makes it a
//! streetlight is that it can be told "on at sunset" and work that out for itself, at its
//! own coordinates, on any day of the year — which is why this lives in the core next to
//! the data model rather than in the host layer (`CONFORMANCE.md` §11).
//!
//! # Accuracy and its ceiling
//!
//! This is the standard low-precision sunrise equation (the same formulation NOAA
//! publishes for its General Solar Position Calculations). It ignores refraction beyond
//! the conventional −0.833° horizon correction, ignores observer elevation, and treats
//! the Earth's orbit with a three-term equation of the centre. That is worth about one
//! minute at temperate latitudes and degrades near the poles, where the sun's daily
//! motion is shallow and a small angular error is a large time error.
//!
//! One minute is far below what a streetlight can perceive, so the ceiling is not worth
//! paying for: the precise algorithm needs nutation and aberration terms and roughly ten
//! times the arithmetic. If a caller ever needs seconds, that is the upgrade path.
//!
//! # Floating point
//!
//! This module is the one place in the core that does transcendental arithmetic. On an
//! AVR that links soft-float and the `libm` routines it calls, so it sits behind the
//! `smart-city` feature and a device that does not schedule by the sun never pays for it.

use libm::{acos, cos, floor, sin};

/// Seconds in a day.
const DAY_S: f64 = 86_400.0;
/// Unix epoch as a Julian date.
const UNIX_EPOCH_JD: f64 = 2_440_587.5;
/// J2000.0 epoch as a Julian date.
const J2000_JD: f64 = 2_451_545.0;
/// Leap-second-free fractional-day offset used by the sunrise equation.
const JULIAN_OFFSET: f64 = 0.000_9;
/// Obliquity of the ecliptic, degrees.
const OBLIQUITY_DEG: f64 = 23.4397;
/// Argument of perihelion of the Earth, degrees.
const PERIHELION_DEG: f64 = 102.937_2;
/// Conventional sun altitude at sunrise and sunset: the solar disc's upper limb on the
/// horizon plus mean atmospheric refraction (degrees).
const HORIZON_DEG: f64 = -0.833;

const RAD: f64 = core::f64::consts::PI / 180.0;

/// A validated position on the Earth.
///
/// A newtype over two `f64`s, for one reason: `sun_events(now, 9.19, 45.46)` and
/// `sun_events(now, 45.46, 9.19)` are both valid calls with a bare pair, and one of them
/// puts the luminaire in the Indian Ocean. Every latitude below ±45° is also a plausible
/// longitude, so the swap produces sunset times that look reasonable and are wrong by
/// hours — the worst kind of defect, because nothing crashes.
///
/// Constructing it is the only place the range check happens, so a `Coordinates` in hand
/// is a proof that the check passed.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Coordinates {
    latitude_deg: f64,
    longitude_deg: f64,
}

/// Why a latitude/longitude pair was rejected.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CoordinateError {
    /// Latitude outside ±90°, or not a number.
    Latitude,
    /// Longitude outside ±180°, or not a number.
    Longitude,
}

impl Coordinates {
    /// Validate a position: latitude within ±90° north, longitude within ±180° east.
    ///
    /// NaN is rejected by the same comparison that rejects an out-of-range value, because
    /// `!(x >= lo && x <= hi)` is false for NaN — which is why the check is written as an
    /// inclusive range test rather than as two rejections.
    pub fn new(latitude_deg: f64, longitude_deg: f64) -> Result<Self, CoordinateError> {
        if !(-90.0..=90.0).contains(&latitude_deg) {
            return Err(CoordinateError::Latitude);
        }
        if !(-180.0..=180.0).contains(&longitude_deg) {
            return Err(CoordinateError::Longitude);
        }
        Ok(Self {
            latitude_deg,
            longitude_deg,
        })
    }

    /// Latitude in degrees north.
    pub const fn latitude_deg(&self) -> f64 {
        self.latitude_deg
    }

    /// Longitude in degrees east.
    pub const fn longitude_deg(&self) -> f64 {
        self.longitude_deg
    }
}

/// Sunrise and sunset for one local solar day, as Unix seconds.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct SunEvents {
    /// Sunrise, Unix seconds.
    pub sunrise_s: i64,
    /// Solar noon, Unix seconds.
    pub solar_noon_s: i64,
    /// Sunset, Unix seconds.
    pub sunset_s: i64,
}

/// Why a day has no sunrise or sunset.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PolarDay {
    /// The sun never rises: the whole day is night.
    NeverRises,
    /// The sun never sets: the whole day is daylight.
    NeverSets,
}

/// Sunrise and sunset for the solar day containing `now_s`, at `at`.
///
/// Returns [`PolarDay`] above the Arctic or below the Antarctic circle on days where the
/// sun does not cross the horizon at all — a real condition for a real streetlight, and
/// one a caller must decide about rather than receive a fabricated timestamp for. The
/// discriminant says which side it failed on, because "lamp on all day" and "lamp off all
/// day" are opposite answers.
///
/// The position is a [`Coordinates`], so this cannot be reached with an out-of-range or
/// transposed pair: `PolarDay` here always means the geometry genuinely has no crossing,
/// never that the input was nonsense.
pub fn sun_events(now_s: i64, at: Coordinates) -> Result<SunEvents, PolarDay> {
    // West-positive longitude, which is the convention the sunrise equation is written in.
    let west = -at.longitude_deg;
    let julian_now = now_s as f64 / DAY_S + UNIX_EPOCH_JD;
    // Which solar day this instant falls in, counted from J2000 at the local meridian.
    //
    // The meridian correction is *subtracted* here and *added* on the next line, and the
    // two are not the same term. `day` asks "which transit is nearest to this instant",
    // which means undoing the local offset; `mean_solar_noon` then reapplies it to place
    // that transit. Getting both signs the same way round looks symmetrical and is wrong
    // by twice the offset — at Anchorage (149.9° W, ten hours out) it returned a solar
    // noon up to 30.9 hours from the query, which is a different day's sunset. Every
    // fixture missed it for a year because they all asked at noon UTC, where the rounding
    // lands on the same day either way. `the_nearest_transit_is_returned_from_any_instant_at_any_longitude`
    // is what caught it, and is the reason that test sweeps longitudes rather than dates.
    let day = floor(julian_now - J2000_JD - JULIAN_OFFSET - west / 360.0 + 0.5);
    let mean_solar_noon = JULIAN_OFFSET + west / 360.0 + day;

    let mean_anomaly = (357.5291 + 0.985_600_28 * mean_solar_noon) % 360.0;
    let m = mean_anomaly * RAD;
    // Equation of the centre, three terms. The fourth is under a thousandth of a degree.
    let centre = 1.9148 * sin(m) + 0.0200 * sin(2.0 * m) + 0.0003 * sin(3.0 * m);
    let ecliptic_longitude = (mean_anomaly + centre + 180.0 + PERIHELION_DEG) % 360.0;
    let lambda = ecliptic_longitude * RAD;

    let transit = J2000_JD + mean_solar_noon + 0.0053 * sin(m) - 0.0069 * sin(2.0 * lambda);
    let sin_declination = sin(lambda) * sin(OBLIQUITY_DEG * RAD);
    let cos_declination = cos(libm::asin(sin_declination));
    let phi = at.latitude_deg * RAD;

    let cos_hour_angle =
        (sin(HORIZON_DEG * RAD) - sin(phi) * sin_declination) / (cos(phi) * cos_declination);
    if cos_hour_angle > 1.0 {
        return Err(PolarDay::NeverRises);
    }
    if cos_hour_angle < -1.0 {
        return Err(PolarDay::NeverSets);
    }
    let hour_angle = acos(cos_hour_angle) / RAD;

    let to_unix = |julian: f64| ((julian - UNIX_EPOCH_JD) * DAY_S) as i64;
    Ok(SunEvents {
        sunrise_s: to_unix(transit - hour_angle / 360.0),
        solar_noon_s: to_unix(transit),
        sunset_s: to_unix(transit + hour_angle / 360.0),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A position the test knows is valid, so the fixtures stay readable.
    fn at(latitude_deg: f64, longitude_deg: f64) -> Coordinates {
        Coordinates::new(latitude_deg, longitude_deg).expect("test fixture is a real place")
    }

    /// Unix seconds for a UTC date at midnight, so the test data reads as dates.
    const fn utc(year: i64, month: i64, day: i64) -> i64 {
        // Days from the civil epoch, Howard Hinnant's `days_from_civil`. Exact integer
        // arithmetic, so the fixture is not itself an approximation.
        let year = if month <= 2 { year - 1 } else { year };
        let era = if year >= 0 { year } else { year - 399 } / 400;
        let year_of_era = year - era * 400;
        let doy = (153 * (if month > 2 { month - 3 } else { month + 9 }) + 2) / 5 + day - 1;
        let doe = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + doy;
        (era * 146_097 + doe - 719_468) * 86_400
    }

    /// One place, one day, with both oracles for the same instant.
    ///
    /// `published_*` is an almanac time — an *independent* source, so it proves the
    /// algorithm computes the right answer. `golden_*` is this implementation's exact
    /// output, cross-checked against that almanac time when it was recorded, so it proves
    /// the arithmetic has not drifted since.
    ///
    /// Both are needed. The almanac alone is too coarse to notice an operator swap that
    /// moves a result by ninety seconds; the golden alone would agree with any bug
    /// introduced before it was captured.
    struct Golden {
        name: &'static str,
        latitude_deg: f64,
        longitude_deg: f64,
        now_s: i64,
        published_sunrise_s: i64,
        published_sunset_s: i64,
        golden_sunrise_s: i64,
        golden_solar_noon_s: i64,
        golden_sunset_s: i64,
    }

    /// Eight positions chosen to exercise every branch of the geometry: both hemispheres,
    /// solstices and equinoxes, the equator where the day barely changes, and two
    /// sub-polar latitudes where it changes fastest.
    const GOLDEN: &[Golden] = &[
        Golden {
            name: "London, midsummer",
            latitude_deg: 51.5074,
            longitude_deg: -0.1278,
            now_s: 1_718_971_200,
            published_sunrise_s: 1_718_941_380,
            published_sunset_s: 1_719_001_260,
            golden_sunrise_s: 1_718_941_465,
            golden_solar_noon_s: 1_718_971_416,
            golden_sunset_s: 1_719_001_367,
        },
        Golden {
            name: "New York, midwinter",
            latitude_deg: 40.7128,
            longitude_deg: -74.0060,
            now_s: 1_734_782_400,
            published_sunrise_s: 1_734_783_420,
            published_sunset_s: 1_734_816_720,
            golden_sunrise_s: 1_734_783_486,
            golden_solar_noon_s: 1_734_800_137,
            golden_sunset_s: 1_734_816_788,
        },
        Golden {
            name: "Quito, equinox",
            latitude_deg: -0.1807,
            longitude_deg: -78.4678,
            now_s: 1_710_936_000,
            published_sunrise_s: 1_710_933_540,
            published_sunset_s: 1_710_977_040,
            golden_sunrise_s: 1_710_933_549,
            golden_solar_noon_s: 1_710_955_349,
            golden_sunset_s: 1_710_977_149,
        },
        Golden {
            name: "Sydney, midsummer",
            latitude_deg: -33.8688,
            longitude_deg: 151.2093,
            now_s: 1_734_782_400,
            published_sunrise_s: 1_734_720_060,
            published_sunset_s: 1_734_771_960,
            golden_sunrise_s: 1_734_720_132,
            golden_solar_noon_s: 1_734_746_067,
            golden_sunset_s: 1_734_772_002,
        },
        Golden {
            name: "Reykjavik, spring",
            latitude_deg: 64.1466,
            longitude_deg: -21.9426,
            now_s: 1_713_528_000,
            published_sunrise_s: 1_713_505_140,
            published_sunset_s: 1_713_561_180,
            golden_sunrise_s: 1_713_505_300,
            golden_solar_noon_s: 1_713_533_274,
            golden_sunset_s: 1_713_561_249,
        },
        Golden {
            name: "Singapore, equator",
            latitude_deg: 1.3521,
            longitude_deg: 103.8198,
            now_s: 1_710_936_000,
            published_sunrise_s: 1_710_889_920,
            published_sunset_s: 1_710_933_540,
            golden_sunrise_s: 1_710_889_810,
            golden_solar_noon_s: 1_710_911_609,
            golden_sunset_s: 1_710_933_409,
        },
        Golden {
            name: "Cape Town, winter",
            latitude_deg: -33.9249,
            longitude_deg: 18.4241,
            now_s: 1_718_971_200,
            published_sunrise_s: 1_718_949_060,
            published_sunset_s: 1_718_984_640,
            golden_sunrise_s: 1_718_949_159,
            golden_solar_noon_s: 1_718_966_963,
            golden_sunset_s: 1_718_984_768,
        },
        Golden {
            name: "Anchorage, autumn",
            latitude_deg: 61.2181,
            longitude_deg: -149.9003,
            now_s: 1_727_179_200,
            published_sunrise_s: 1_727_193_000,
            published_sunset_s: 1_727_236_320,
            golden_sunrise_s: 1_727_193_080,
            golden_solar_noon_s: 1_727_214_761,
            golden_sunset_s: 1_727_236_443,
        },
    ];

    /// How far a computed time may sit from the published one.
    ///
    /// The low-precision equation is worth about a minute at temperate latitudes and
    /// rather more near the poles (see the module docs). The extra allowance covers the
    /// almanac's own rounding: published tables give whole minutes, and a time printed as
    /// 05:39 is anywhere in a sixty-second window.
    const ALMANAC_TOLERANCE_S: i64 = 300;

    #[test]
    fn every_golden_position_agrees_with_the_published_almanac() {
        // The correctness half. If this fails, the algorithm is wrong.
        for case in GOLDEN {
            let events = sun_events(case.now_s, at(case.latitude_deg, case.longitude_deg))
                .unwrap_or_else(|_| panic!("{}: the sun crosses the horizon here", case.name));
            let sunrise_error = (events.sunrise_s - case.published_sunrise_s).abs();
            let sunset_error = (events.sunset_s - case.published_sunset_s).abs();
            assert!(
                sunrise_error <= ALMANAC_TOLERANCE_S,
                "{}: sunrise was {sunrise_error} s from the published time",
                case.name
            );
            assert!(
                sunset_error <= ALMANAC_TOLERANCE_S,
                "{}: sunset was {sunset_error} s from the published time",
                case.name
            );
        }
    }

    #[test]
    fn every_golden_position_reproduces_its_recorded_output_exactly() {
        // The stability half, and the one that catches an arithmetic change: any altered
        // operator in the sunrise equation moves these by more than zero seconds, even
        // where it stays inside the almanac tolerance above.
        for case in GOLDEN {
            let events = sun_events(case.now_s, at(case.latitude_deg, case.longitude_deg))
                .unwrap_or_else(|_| panic!("{}: the sun crosses the horizon here", case.name));
            assert_eq!(
                events.sunrise_s, case.golden_sunrise_s,
                "{} sunrise",
                case.name
            );
            assert_eq!(
                events.solar_noon_s, case.golden_solar_noon_s,
                "{} solar noon",
                case.name
            );
            assert_eq!(
                events.sunset_s, case.golden_sunset_s,
                "{} sunset",
                case.name
            );
        }
    }

    #[test]
    fn the_golden_table_is_internally_consistent() {
        // A golden captured from a broken run would still pass the test above. This checks
        // the table against the almanac column it was cross-checked against, so a
        // regenerated table that drifted is caught at the fixture rather than in the code.
        for case in GOLDEN {
            assert!(
                (case.golden_sunrise_s - case.published_sunrise_s).abs() <= ALMANAC_TOLERANCE_S,
                "{}: the recorded golden sunrise disagrees with its own almanac entry",
                case.name
            );
            assert!(
                (case.golden_sunset_s - case.published_sunset_s).abs() <= ALMANAC_TOLERANCE_S,
                "{}: the recorded golden sunset disagrees with its own almanac entry",
                case.name
            );
            assert!(
                case.golden_sunrise_s < case.golden_solar_noon_s
                    && case.golden_solar_noon_s < case.golden_sunset_s,
                "{}: noon must fall between the two",
                case.name
            );
        }
    }

    #[test]
    fn consecutive_days_advance_by_one_day_and_never_repeat() {
        // This is what pins the solar-day *selection* — the floored day index and the
        // fractional offsets that feed it. An error there does not move a single sunset
        // by a few seconds; it makes two different instants resolve to the same day, or
        // skip one. Neither is visible in a single-day fixture, however exact.
        let london = at(51.5074, -0.1278);
        let mut previous: Option<SunEvents> = None;
        for day in 0..365 {
            let noon = utc(2024, 1, 1) + day * 86_400 + 12 * 3600;
            let events = sun_events(noon, london).expect("London has a sunrise every day");
            if let Some(previous) = previous {
                let step = events.solar_noon_s - previous.solar_noon_s;
                // A solar day is 86 400 s give or take the equation of time's daily
                // change, which peaks around 30 s.
                assert!(
                    (step - 86_400).abs() < 60,
                    "day {day}: solar noon advanced {step} s, not about one day"
                );
                assert!(
                    events.sunrise_s > previous.sunrise_s,
                    "day {day}: sunrise did not advance"
                );
            }
            // The events of the day containing `noon` must bracket it.
            assert!(
                events.sunrise_s < noon && noon < events.sunset_s,
                "day {day}: local noon fell outside its own day's sunrise and sunset"
            );
            previous = Some(events);
        }
    }

    #[test]
    fn the_nearest_transit_is_returned_from_any_instant_at_any_longitude() {
        // The invariant that caught the meridian-sign defect, and the reason it is stated
        // as "nearest transit" rather than "same UTC day": a solar day is not a UTC day.
        // At Greenwich the two are within minutes and any test would pass; ten hours out,
        // a sign error put solar noon 30.9 hours from the query — a different day's sunset
        // entirely, which is what a streetlight would then have run on.
        //
        // Solar noon can be at most half a solar day from any instant, plus the equation
        // of time's excursion (about 16 minutes either way).
        const HALF_DAY_S: i64 = 43_200;
        const EQUATION_OF_TIME_S: i64 = 1_000;
        for (name, latitude, longitude) in [
            ("Greenwich", 51.48, 0.0),
            ("Anchorage", 61.2181, -149.9003),
            ("Singapore", 1.3521, 103.8198),
            ("Auckland", -36.8485, 174.7633),
            ("Honolulu", 21.3069, -157.8583),
            ("the antimeridian", 0.0, 180.0),
            ("the antimeridian, west", 0.0, -180.0),
        ] {
            let at = at(latitude, longitude);
            // Every hour of a fortnight, so both the day boundary and the month boundary
            // are crossed at every phase.
            for hour in 0..(24 * 14) {
                let now = utc(2024, 9, 24) + hour * 3600;
                let events = sun_events(now, at).unwrap_or_else(|_| {
                    panic!("{name}: the sun crosses the horizon at hour {hour}")
                });
                let offset = (events.solar_noon_s - now).abs();
                assert!(
                    offset <= HALF_DAY_S + EQUATION_OF_TIME_S,
                    "{name}: at hour {hour} the nearest solar noon was {offset} s away, \
                     which is a different day"
                );
                assert!(
                    events.sunrise_s < events.solar_noon_s && events.solar_noon_s < events.sunset_s,
                    "{name}: hour {hour} produced an out-of-order day"
                );
            }
        }
    }

    #[test]
    fn the_solar_day_turns_over_at_local_solar_midnight() {
        // Where the day index flips is set by two small terms — the Julian offset and the
        // meridian correction — and both are invisible to any fixture that asks at noon:
        // a wrong sign there moves the boundary by minutes, and `floor` swallows it unless
        // the query lands inside those minutes. Binary-searching for the actual boundary
        // and checking where it fell is what makes those terms testable at all.
        for (name, longitude, expected_utc_hour) in [
            // Local solar midnight in UTC is 12:00 minus the longitude in hours.
            ("Greenwich", 0.0, 0.0),
            ("60 east", 60.0, 20.0),
            ("60 west", -60.0, 4.0),
            ("150 east", 150.0, 14.0),
        ] {
            let at = at(45.0, longitude);
            let start = utc(2024, 9, 24);
            // The boundary is the instant where sunrise jumps by about a day.
            let mut low = start;
            let mut high = start + 86_400;
            let day_of = |t: i64| sun_events(t, at).unwrap().sunrise_s;
            let first = day_of(low);
            assert!(
                day_of(high) != first,
                "{name}: no day boundary in a 24 hour window"
            );
            while high - low > 1 {
                let middle = low + (high - low) / 2;
                if day_of(middle) == first {
                    low = middle;
                } else {
                    high = middle;
                }
            }
            // Where the boundary landed, as an hour of the UTC day.
            let hour = (high - start) as f64 / 3600.0;
            let expected = expected_utc_hour;
            // Half an hour of slack: the equation of time moves apparent solar midnight
            // by up to ~16 minutes either way across the year.
            let error = (hour - expected).abs().min((hour - expected + 24.0).abs());
            assert!(
                error < 0.5,
                "{name}: the solar day turned over at {hour:.2} h UTC, expected about \
                 {expected:.2} h"
            );
        }
    }

    #[test]
    fn southern_hemisphere_seasons_are_the_other_way_round() {
        // Sydney, 33.8688 S 151.2093 E, 2024-12-21 — midsummer, so a long day.
        let summer = sun_events(utc(2024, 12, 21), at(-33.8688, 151.2093)).unwrap();
        let winter = sun_events(utc(2024, 6, 21), at(-33.8688, 151.2093)).unwrap();
        assert!(
            summer.sunset_s - summer.sunrise_s > winter.sunset_s - winter.sunrise_s,
            "December must be the longer day below the equator"
        );
    }

    #[test]
    fn the_polar_night_is_reported_rather_than_fabricated() {
        // Longyearbyen, 78.22 N. Midwinter has no sunrise; midsummer has no sunset.
        assert_eq!(
            sun_events(utc(2024, 12, 21) + 12 * 3600, at(78.22, 15.63)),
            Err(PolarDay::NeverRises)
        );
        assert_eq!(
            sun_events(utc(2024, 6, 21) + 12 * 3600, at(78.22, 15.63)),
            Err(PolarDay::NeverSets)
        );
    }

    #[test]
    fn solar_noon_sits_between_sunrise_and_sunset() {
        let events = sun_events(utc(2024, 3, 20) + 12 * 3600, at(45.0, 9.0)).unwrap();
        assert!(events.sunrise_s < events.solar_noon_s);
        assert!(events.solar_noon_s < events.sunset_s);
        // Equinox: the day is within a few minutes of twelve hours everywhere.
        let daylight_minutes = (events.sunset_s - events.sunrise_s) / 60;
        assert!(
            (daylight_minutes - 12 * 60).abs() < 15,
            "equinox daylight was {daylight_minutes} minutes"
        );
    }

    #[test]
    fn a_position_off_the_earth_is_rejected_with_the_axis_that_failed() {
        assert_eq!(
            Coordinates::new(90.001, 0.0).unwrap_err(),
            CoordinateError::Latitude
        );
        assert_eq!(
            Coordinates::new(-90.001, 0.0).unwrap_err(),
            CoordinateError::Latitude
        );
        assert_eq!(
            Coordinates::new(0.0, 180.001).unwrap_err(),
            CoordinateError::Longitude
        );
        assert_eq!(
            Coordinates::new(0.0, -180.001).unwrap_err(),
            CoordinateError::Longitude
        );
        // The poles and the antimeridian are on the Earth, so they are positions.
        assert!(Coordinates::new(90.0, 180.0).is_ok());
        assert!(Coordinates::new(-90.0, -180.0).is_ok());
    }

    #[test]
    fn a_not_a_number_coordinate_is_rejected_rather_than_propagated() {
        // NaN fails every comparison, so a range check written as two rejections would
        // let it through and produce NaN sunset times that compare false against
        // everything — a lamp that is never on and never off.
        assert_eq!(
            Coordinates::new(f64::NAN, 0.0).unwrap_err(),
            CoordinateError::Latitude
        );
        assert_eq!(
            Coordinates::new(0.0, f64::NAN).unwrap_err(),
            CoordinateError::Longitude
        );
        assert_eq!(
            Coordinates::new(f64::INFINITY, 0.0).unwrap_err(),
            CoordinateError::Latitude
        );
    }

    #[test]
    fn a_position_reports_back_the_axes_it_was_given() {
        let milan = at(45.4642, 9.1900);
        assert_eq!(milan.latitude_deg(), 45.4642);
        assert_eq!(milan.longitude_deg(), 9.1900);
    }

    #[test]
    fn transposing_latitude_and_longitude_changes_the_answer() {
        // The reason Coordinates exists. Milan (45.46 N, 9.19 E) and its transposition
        // (9.19 N, 45.46 E) are both valid positions, so no validation can catch the swap
        // — only a type that makes the pair hard to build wrongly can. This pins that the
        // two genuinely differ, so a future refactor cannot quietly ignore one axis.
        let milan = sun_events(utc(2024, 6, 21) + 12 * 3600, at(45.4642, 9.1900)).unwrap();
        let transposed = sun_events(utc(2024, 6, 21) + 12 * 3600, at(9.1900, 45.4642)).unwrap();
        assert!((milan.sunset_s - transposed.sunset_s).abs() > 3600);
    }

    #[test]
    fn the_civil_date_helper_agrees_with_known_epochs() {
        assert_eq!(utc(1970, 1, 1), 0);
        assert_eq!(utc(2000, 1, 1), 946_684_800);
        assert_eq!(utc(2024, 6, 21), 1_718_928_000);
    }
}
