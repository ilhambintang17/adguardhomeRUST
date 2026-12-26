//! The version of AdGuard Home.
//!
//! The build sets these environment variables, which replace the linker flags of
//! the original:
//!
//! - `AGH_VERSION`: the version, for example `v0.107.60`;
//! - `AGH_CHANNEL`: the release channel, `development` by default;
//! - `AGH_COMMIT_TIME`: the time of the last commit in seconds since the Unix
//!   epoch;
//! - `AGH_GOARM` and `AGH_GOMIPS`: the variant of the processor in the terms of
//!   Go, which is a part of the names of the release files.

use std::fmt::Write as _;

use agh_base::strconv::parse_int;
use jiff::Timestamp;
use jiff::tz::TimeZone;

use crate::log::local_time_zone;
use crate::os::{GOOS, goarch};

/// The channel for beta releases.
pub const CHANNEL_BETA: &str = "beta";

/// The channel for release candidates.
pub const CHANNEL_CANDIDATE: &str = "candidate";

/// The channel for local builds.
pub const CHANNEL_DEVELOPMENT: &str = "development";

/// The channel for builds of the newest code.
pub const CHANNEL_EDGE: &str = "edge";

/// The channel for stable releases.
pub const CHANNEL_RELEASE: &str = "release";

const BUILD: BuildInfo<'static> = BuildInfo {
    version: or(option_env!("AGH_VERSION"), ""),
    channel: or(option_env!("AGH_CHANNEL"), CHANNEL_DEVELOPMENT),
    commit_time: or(option_env!("AGH_COMMIT_TIME"), ""),
    goarm: or(option_env!("AGH_GOARM"), ""),
    gomips: or(option_env!("AGH_GOMIPS"), ""),
    compiler: env!("AGH_RUSTC_VERSION"),
    dependencies: include_str!(concat!(env!("OUT_DIR"), "/dependencies.txt")),
};

const fn or(value: Option<&'static str>, default: &'static str) -> &'static str {
    match value {
        Some(value) => value,
        None => default,
    }
}

/// Returns the version, for example `v0.107.60`.
pub const fn version() -> &'static str {
    BUILD.version
}

/// Returns the release channel.
pub const fn channel() -> &'static str {
    BUILD.channel
}

/// Returns the `GOARM` value of the release, or an empty string.
pub const fn goarm() -> &'static str {
    BUILD.goarm
}

/// Returns the `GOMIPS` value of the release, or an empty string.
pub const fn gomips() -> &'static str {
    BUILD.gomips
}

/// Returns the name of the program with its version.
pub fn full() -> String {
    format!("AdGuard Home, version {}", version())
}

/// Returns the lines about the build for `--version -v`.
pub fn verbose(schema_version: u32) -> String {
    BUILD.verbose(schema_version, &local_time_zone())
}

/// The data that the build puts into the binary.  Use the functions of this
/// module for the data of the running one.
#[derive(Clone, Copy, Debug)]
pub struct BuildInfo<'a> {
    /// See [`version`].
    pub version: &'a str,

    /// See [`channel`].
    pub channel: &'a str,

    /// The time of the last commit in seconds since the Unix epoch.  It may be
    /// empty.
    pub commit_time: &'a str,

    /// See [`goarm`].
    pub goarm: &'a str,

    /// See [`gomips`].
    pub gomips: &'a str,

    /// The version of the Rust compiler.
    pub compiler: &'a str,

    /// The lines with the dependencies, already formatted.
    pub dependencies: &'a str,
}

impl BuildInfo<'_> {
    /// Returns the lines for `--version -v`.
    pub fn verbose(&self, schema_version: u32, tz: &TimeZone) -> String {
        let mut out = format!(
            "AdGuard Home\nVersion: {}\nSchema version: {schema_version}\nChannel: {}\nRust version: {}\n",
            self.version, self.channel, self.compiler,
        );

        // Writing to a string can't fail.
        if !self.commit_time.is_empty() {
            let time = format_commit_time(self.commit_time, tz);
            let _ = writeln!(out, "Commit time: {time}");
        }

        let _ = writeln!(out, "GOOS: {GOOS}\nGOARCH: {}", goarch());

        if !self.goarm.is_empty() {
            let _ = writeln!(out, "GOARM: v{}", self.goarm);
        } else if !self.gomips.is_empty() {
            let _ = writeln!(out, "GOMIPS: {}", self.gomips);
        }

        // There is no build with a race detector.
        out.push_str("Race: false\n");

        if !self.dependencies.is_empty() {
            out.push_str("Dependencies:\n");
            out.push_str(self.dependencies);
        }

        out
    }
}

fn format_commit_time(secs: &str, tz: &TimeZone) -> String {
    const SECS_PER_400_YEARS: i128 = 146_097 * 86_400;
    // 2200-01-01T00:00:00Z, safely after historical TZif transitions.
    const FUTURE_BASE: i128 = 7_258_118_400;
    const BASE_2000: i128 = 946_684_800;

    let secs = match parse_int(secs, 10, 64) {
        Ok(secs) => secs,
        Err(err) => return format!("parse error: {err}"),
    };

    let probe = match Timestamp::from_second(secs) {
        Ok(ts) => ts,
        Err(_) if secs > 0 => {
            let shifted =
                (i128::from(secs) - FUTURE_BASE).rem_euclid(SECS_PER_400_YEARS) + FUTURE_BASE;
            Timestamp::from_second(shifted as i64).unwrap_or(Timestamp::MAX)
        }
        Err(_) => Timestamp::MIN,
    };

    let info = tz.to_offset_info(probe);
    let offset_secs = i64::from(info.offset().seconds());
    let local = i128::from(secs.wrapping_add(offset_secs));
    let cycles = (local - BASE_2000).div_euclid(SECS_PER_400_YEARS);
    let rem = (local - BASE_2000).rem_euclid(SECS_PER_400_YEARS) + BASE_2000;
    let dt = Timestamp::from_second(rem as i64)
        .unwrap_or(Timestamp::UNIX_EPOCH)
        .to_zoned_datetime(TimeZone::UTC);
    let year = i128::from(dt.year()) + cycles * 400;

    let zone_mins = offset_secs / 60;
    let zone_sign = if zone_mins < 0 { '-' } else { '+' };
    let abs_mins = zone_mins.unsigned_abs();
    let abbr = info.abbreviation();

    let mut out = String::with_capacity(32);
    if year < 0 {
        let _ = write!(out, "-{:04}", year.unsigned_abs());
    } else {
        let _ = write!(out, "{year:04}");
    }
    let _ = write!(
        out,
        "-{:02}-{:02} {:02}:{:02}:{:02} {zone_sign}{:02}{:02} ",
        dt.month(),
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        abs_mins / 60,
        abs_mins % 60,
    );
    if abbr.is_empty() {
        let _ = write!(out, "{zone_sign}{:02}{:02}", abs_mins / 60, abs_mins % 60);
    } else {
        out.push_str(abbr);
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const INFO: BuildInfo<'static> = BuildInfo {
        version: "v0.107.99",
        channel: CHANNEL_BETA,
        commit_time: "1234567890",
        goarm: "7",
        gomips: "softfloat",
        compiler: "rustc 1.97.0",
        dependencies: "\tnix@v0.32.0(sum: 1234)\n",
    };

    #[test]
    fn all_lines() {
        let want = format!(
            "AdGuard Home\n\
             Version: v0.107.99\n\
             Schema version: 34\n\
             Channel: beta\n\
             Rust version: rustc 1.97.0\n\
             Commit time: 2009-02-13 23:31:30 +0000 UTC\n\
             GOOS: linux\n\
             GOARCH: {}\n\
             GOARM: v7\n\
             Race: false\n\
             Dependencies:\n\
             \tnix@v0.32.0(sum: 1234)\n",
            goarch(),
        );

        assert_eq!(INFO.verbose(34, &TimeZone::UTC), want);
    }

    #[test]
    fn optional_lines() {
        let info = BuildInfo {
            commit_time: "",
            goarm: "",
            dependencies: "",
            ..INFO
        };
        let got = info.verbose(34, &TimeZone::UTC);

        assert!(got.contains("\nGOMIPS: softfloat\nRace: false\n"));
        assert!(got.ends_with("Race: false\n"));
        assert!(!got.contains("Commit time"));
    }

    #[test]
    fn bad_commit_time() {
        assert_eq!(
            format_commit_time("abc", &TimeZone::UTC),
            r#"parse error: strconv.ParseInt: parsing "abc": invalid syntax"#,
        );
    }

    #[test]
    fn dependencies_of_this_build() {
        assert!(
            BUILD
                .dependencies
                .lines()
                .any(|l| l.starts_with("\tnix@v0.32.0(sum: "))
        );
        assert!(!BUILD.dependencies.contains("agh-"));
    }
}
