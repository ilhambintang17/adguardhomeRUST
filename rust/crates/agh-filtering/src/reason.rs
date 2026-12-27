//! The reasons of filtering results, `internal/filtering/reason.go`.

/// The filtering result reason, with the numeric values used by Go.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum Reason {
    #[default]
    NotFilteredNotFound = 0,
    NotFilteredAllowList = 1,
    NotFilteredError = 2,
    FilteredBlockList = 3,
    FilteredSafeBrowsing = 4,
    FilteredParental = 5,
    FilteredInvalid = 6,
    FilteredSafeSearch = 7,
    FilteredBlockedService = 8,
    Rewritten = 9,
    RewrittenAutoHosts = 10,
    RewrittenRule = 11,
}

const ALL: [Reason; 12] = [
    Reason::NotFilteredNotFound,
    Reason::NotFilteredAllowList,
    Reason::NotFilteredError,
    Reason::FilteredBlockList,
    Reason::FilteredSafeBrowsing,
    Reason::FilteredParental,
    Reason::FilteredInvalid,
    Reason::FilteredSafeSearch,
    Reason::FilteredBlockedService,
    Reason::Rewritten,
    Reason::RewrittenAutoHosts,
    Reason::RewrittenRule,
];

impl Reason {
    /// The API string returned for this reason by AdGuard Home.
    pub const fn api_name(self) -> &'static str {
        match self {
            Self::NotFilteredNotFound => "NotFilteredNotFound",
            Self::NotFilteredAllowList => "NotFilteredWhiteList",
            Self::NotFilteredError => "NotFilteredError",
            Self::FilteredBlockList => "FilteredBlackList",
            Self::FilteredSafeBrowsing => "FilteredSafeBrowsing",
            Self::FilteredParental => "FilteredParental",
            Self::FilteredInvalid => "FilteredInvalid",
            Self::FilteredSafeSearch => "FilteredSafeSearch",
            Self::FilteredBlockedService => "FilteredBlockedService",
            Self::Rewritten => "Rewrite",
            Self::RewrittenAutoHosts => "RewriteEtcHosts",
            Self::RewrittenRule => "RewriteRule",
        }
    }

    /// `ReasonByName`.
    pub fn from_api_name(name: &str) -> Option<Self> {
        ALL.into_iter().find(|r| r.api_name() == name)
    }

    /// The reason with the numeric value of the query log.
    pub fn from_number(n: u8) -> Option<Self> {
        ALL.get(usize::from(n)).copied()
    }

    /// Whether a checker found a matching rule.
    pub const fn matched(self) -> bool {
        !matches!(self, Self::NotFilteredNotFound)
    }
}
