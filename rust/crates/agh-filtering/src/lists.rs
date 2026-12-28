//! The filter lists of the configuration and their updates,
//! `internal/filtering/{filter,idgenerator,path_unix}.go` and the operations of
//! the handlers in `http.go` that change the lists.

use std::collections::HashSet;
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use agh_base::url::Url;
use agh_os::log::Level;
use agh_os::renameio::PendingFile;

use crate::dnsfilter::{DnsFilter, ListData, ListSource, PendingLists};
use crate::download::parse_body;
use crate::fsutil;
use crate::result::list_id;
use crate::rulelist::{self, ParseResult, Uid, parse_reader};

const PERM_FILE: u32 = 0o600;

/// The longest update interval, a year.
const MAX_UPDATE_INTERVAL_HOURS: u32 = 365 * 24;

/// The first and the shortest later interval of the periodic updates.
const FIRST_INTERVAL: Duration = Duration::from_secs(5);
const MAX_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// A filter list in the configuration file, `filtering.FilterYAML`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FilterYaml {
    pub enabled: bool,
    /// A URL or an absolute file path.
    pub url: String,
    pub name: String,
    pub uid: Uid,
    pub id: u64,
    /// The number of rules, not saved.
    pub rules_count: usize,
    /// The time of the last update, not saved.
    pub last_updated: Option<SystemTime>,
    pub(crate) checksum: u32,
    pub(crate) white: bool,
}

/// The lists and the settings of the filtering configuration.
#[derive(Clone, Debug, Default)]
pub struct FilteringStatus {
    pub filters: Vec<FilterYaml>,
    pub whitelist_filters: Vec<FilterYaml>,
    pub user_rules: Vec<String>,
    pub interval_hours: u32,
    pub enabled: bool,
}

/// An error of an operation on the lists.  The text is the one of the API.
#[derive(Debug)]
pub enum ListError {
    /// Status 400 in the API.
    BadRequest(String),
    /// Status 422 in the API.
    Unprocessable(String),
    /// Status 500 in the API.
    Internal(String),
}

impl std::fmt::Display for ListError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::BadRequest(s) | Self::Unprocessable(s) | Self::Internal(s) => f.write_str(s),
        }
    }
}

impl std::error::Error for ListError {}

fn bad(msg: impl Into<String>) -> ListError {
    ListError::BadRequest(msg.into())
}

fn quote(s: &str) -> String {
    agh_base::quote::quote(s).to_string()
}

impl FilterYaml {
    /// A list as it is in the configuration file.  `url` is a URL or an
    /// absolute file path; a zero `id` is filled in by [`DnsFilter`].
    pub fn new(url: impl Into<String>, name: impl Into<String>, id: u64, enabled: bool) -> Self {
        Self {
            url: url.into(),
            name: name.into(),
            id,
            enabled,
            ..Self::default()
        }
    }

    /// The path of the contents of the list.
    pub fn path(&self, data_dir: &Path) -> PathBuf {
        data_dir.join("filters").join(format!("{}.txt", self.id))
    }

    fn unload(&mut self) {
        self.rules_count = 0;
        self.checksum = 0;
    }

    fn ensure_name(&mut self, title: &str) {
        if !self.name.is_empty() {
            return;
        }

        self.name = if title.is_empty() {
            format!("List {}", self.id)
        } else {
            title.to_owned()
        };
    }

    /// The list of the new rule-list storage, `toInternal`.
    pub(crate) fn to_rule_list(
        &self,
        safe_fs_patterns: &[String],
    ) -> Result<rulelist::Filter, agh_base::Error> {
        let url = parse_filter_url(&self.url)
            .map_err(|err| agh_base::Error::msg(format!("parsing url: {err}")))?;
        if url.scheme == "file" {
            let p = agh_os::fs::clean(&url.path);
            let shown = quote(&String::from_utf8_lossy(&p));
            if p.first() != Some(&b'/') {
                return Err(agh_base::Error::msg(format!(
                    "path {shown} is not absolute"
                )));
            } else if !path_matches_any(safe_fs_patterns, &p) {
                return Err(agh_base::Error::msg(format!(
                    "path {shown} does not match safe patterns"
                )));
            }
        }

        rulelist::Filter::new(rulelist::FilterConfig {
            url: Some(url),
            name: self.name.clone(),
            uid: self.uid,
            list_id: self.id,
            enabled: self.enabled,
        })
    }
}

/// Absolute paths become file URLs.
fn parse_filter_url(s: &str) -> Result<Url, agh_base::Error> {
    if s.starts_with('/') {
        let url = Url {
            scheme: "file".to_owned(),
            path: agh_os::fs::clean(s.as_bytes()).into(),
            ..Url::default()
        };

        return Ok(url);
    }

    Url::parse(s).map_err(|err| agh_base::Error::msg(err.to_string()))
}

/// Whether the clean absolute path matches one of the patterns.
pub(crate) fn path_matches_any(globs: &[String], path: &[u8]) -> bool {
    let path = String::from_utf8_lossy(path);

    globs
        .iter()
        .any(|g| agh_os::glob::match_pattern(g, &*path).unwrap_or(false))
}

fn io_error(op: &'static str, path: &Path, err: io::Error) -> agh_base::Error {
    agh_os::errno::PathError::new(op, path, err).into()
}

/// The result of an update of one list.
struct Updated {
    changed: bool,
    error: Option<agh_base::Error>,
}

impl DnsFilter {
    /// Fills the identifiers, loads the enabled lists from the disk, and drops
    /// duplicates, the list part of `New`.
    pub(crate) fn init_lists(&self) -> Result<(), agh_base::Error> {
        let mut lists = self.lists.write();
        let lists = &mut *lists;
        for (flts, white) in [(&mut lists.filters, false), (&mut lists.whitelist, true)] {
            for flt in flts.iter_mut() {
                flt.white = white;
                if flt.id == 0 {
                    flt.id = self.new_list_id();
                }
                if flt.uid == Uid::default() {
                    flt.uid = Uid::new()?;
                }
                if flt.enabled
                    && let Err(err) = self.load(flt)
                {
                    self.log(Level::Error, format!("loading filter {}: {err}", flt.id));
                }
            }

            let mut urls = HashSet::new();
            flts.retain(|f| urls.insert(f.url.clone()));
            self.fix_ids(flts);
        }

        Ok(())
    }

    /// Makes the IDs unique.
    fn fix_ids(&self, flts: &mut [FilterYaml]) {
        let mut set = HashSet::new();
        for flt in flts {
            if flt.id == 0 {
                flt.id = self.new_list_id();
            }
            if set.insert(flt.id) {
                continue;
            }

            let mut id = self.new_list_id();
            while set.contains(&id) {
                id = self.new_list_id();
            }
            flt.id = id;
            set.insert(id);
        }
    }

    /// Reads the metadata of the saved contents.
    fn load(&self, flt: &mut FilterYaml) -> Result<(), agh_base::Error> {
        let path = flt.path(&self.data_dir);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(err) => {
                return Err(agh_base::Error::msg(format!(
                    "opening filter file: {}",
                    io_error("open", &path, err)
                )));
            }
        };
        let modified = file.metadata().and_then(|m| m.modified()).map_err(|err| {
            agh_base::Error::msg(format!(
                "getting filter file stat: {}",
                io_error("stat", &path, err)
            ))
        })?;
        let res = parse_reader(file, &mut io::sink())
            .map_err(|err| agh_base::Error::msg(format!("parsing filter file: {err}")))?;

        flt.ensure_name(&res.title);
        flt.rules_count = res.rules_count;
        flt.checksum = res.checksum;
        flt.last_updated = Some(modified);

        Ok(())
    }

    /// Downloads the list and replaces its file if the data changed.
    async fn update(&self, flt: &mut FilterYaml) -> Updated {
        let res = self.update_file(flt).await;
        let now = SystemTime::now();
        flt.last_updated = Some(now);
        let (changed, error) = match res {
            Ok(changed) => (changed, None),
            Err(err) => (false, Some(err)),
        };
        if !changed {
            let path = flt.path(&self.data_dir);
            let times = std::fs::FileTimes::new()
                .set_accessed(now)
                .set_modified(now);
            if let Err(err) = File::open(&path).and_then(|f| f.set_times(times)) {
                self.log(
                    Level::Error,
                    format!(
                        "changing last modified time: {}",
                        io_error("chtimes", &path, err)
                    ),
                );
            }
        }

        Updated { changed, error }
    }

    async fn update_file(&self, flt: &mut FilterYaml) -> Result<bool, agh_base::Error> {
        // A dropped pending file is removed, so errors need no cleanup.
        let mut tmp = PendingFile::new(flt.path(&self.data_dir), PERM_FILE)?;
        let res = if flt.url.starts_with('/') {
            self.read_from_file(&mut tmp, &flt.url)?
        } else {
            self.read_from_http(&mut tmp, &flt.url).await?
        };

        if res.checksum == flt.checksum {
            tmp.cleanup()?;

            return Ok(false);
        }

        tmp.close_replace()
            .map_err(|err| agh_base::Error::msg(format!("finalizing update: {err}")))?;
        flt.ensure_name(&res.title);
        flt.checksum = res.checksum;
        flt.rules_count = res.rules_count;

        Ok(true)
    }

    async fn read_from_http(
        &self,
        dst: &mut PendingFile,
        url: &str,
    ) -> Result<ParseResult, agh_base::Error> {
        let mut resp = self.http_client.get(url).await?;
        if resp.status != 200 {
            return Err(agh_base::Error::msg(format!(
                "got status code {}, want 200",
                resp.status
            )));
        }

        parse_body(resp.body.as_mut(), self.max_http_size, dst)
            .await
            .map_err(|err| agh_base::Error::msg(err.to_string()))
    }

    fn read_from_file(
        &self,
        dst: &mut PendingFile,
        path: &str,
    ) -> Result<ParseResult, agh_base::Error> {
        let path = agh_os::fs::clean(path.as_bytes());
        if !path_matches_any(&self.safe_fs_patterns, &path) {
            return Err(agh_base::Error::msg(format!(
                "path {} does not match safe patterns",
                quote(&String::from_utf8_lossy(&path))
            )));
        }

        let file = fsutil::open(Path::new(OsStr::from_bytes(&path)))
            .map_err(|err| agh_base::Error::msg(format!("opening file: {err}")))?;

        parse_reader(file, dst).map_err(|err| agh_base::Error::msg(err.to_string()))
    }

    /// The contents of the lists and the custom rules.
    fn sources(&self) -> PendingLists {
        let lists = self.lists.read();
        let file = |f: &FilterYaml| ListSource {
            id: f.id,
            data: ListData::File(f.path(&self.data_dir)),
        };
        let mut block = vec![ListSource {
            id: list_id::CUSTOM as u64,
            data: ListData::Bytes(lists.user_rules.join("\n").into_bytes()),
        }];
        block.extend(lists.filters.iter().filter(|f| f.enabled).map(file));
        let allow = lists
            .whitelist
            .iter()
            .filter(|f| f.enabled)
            .map(file)
            .collect();
        // Assign the generation while the list snapshot is still protected.
        // A later list mutation therefore always receives a newer generation.
        let generation = self.next_engine_generation();

        PendingLists {
            generation,
            block,
            allow,
        }
    }

    /// `EnableFilters`: builds the engines, or leaves that to the updates loop
    /// with `in_background`.
    pub fn enable_filters(&self, in_background: bool) {
        let sources = self.sources();
        if in_background {
            // Replaces the task that wasn't started yet.
            *self.pending.lock() = Some(sources);
            self.pending_ready.notify_one();
        } else if let Err(err) = self.init_filtering(sources) {
            self.log(Level::Error, format!("enabling filters: {err}"));
        }

        let enabled = self.lists.read().filtering_enabled;
        self.set_enabled(enabled);
    }

    /// `EnableFilters(false)` for async callers: building the engines of large
    /// lists takes long enough to stall the other tasks of a worker thread.
    /// The engines are published even if the future is dropped.
    async fn enable_filters_off_worker(&self) {
        let sources = self.sources();
        let latest = Arc::clone(&self.build_generation);
        let engines = Arc::clone(&self.engines);
        let built = tokio::task::spawn_blocking(move || {
            Self::build_and_install(sources, &latest, &engines)
        })
        .await;
        match built {
            Ok(Ok(())) => {}
            Ok(Err(err)) => self.log(Level::Error, format!("enabling filters: {err}")),
            Err(err) => self.log(Level::Error, format!("enabling filters: {err}")),
        }

        let enabled = self.lists.read().filtering_enabled;
        self.set_enabled(enabled);
    }

    /// Builds the engines that wait for it, if any.
    pub(crate) fn run_pending(&self) {
        let pending = self.pending.lock().take();
        if let Some(sources) = pending
            && let Err(err) = self.init_filtering(sources)
        {
            self.log(Level::Error, format!("initializing: {err}"));
        }
    }

    /// The lists that are due for an update.
    fn lists_to_update(&self, white: bool, force: bool) -> Vec<FilterYaml> {
        let now = SystemTime::now();
        let lists = self.lists.read();
        let interval = Duration::from_secs(u64::from(lists.interval_hours) * 60 * 60);
        let flts = if white {
            &lists.whitelist
        } else {
            &lists.filters
        };

        flts.iter()
            .filter(|f| f.enabled)
            .filter(|f| {
                force
                    || f.last_updated
                        .is_none_or(|t| t.checked_add(interval).is_some_and(|exp| now >= exp))
            })
            .map(|f| FilterYaml {
                id: f.id,
                url: f.url.clone(),
                name: f.name.clone(),
                checksum: f.checksum,
                ..FilterYaml::default()
            })
            .collect()
    }

    /// Updates the lists of one kind.  Returns the number of changed lists, the
    /// changed ones, and whether all of them failed.
    async fn refresh_array(&self, white: bool, force: bool) -> (usize, Vec<FilterYaml>, bool) {
        let mut due = self.lists_to_update(white, force);
        if due.is_empty() {
            return (0, Vec::new(), false);
        }

        let mut failed = 0;
        let mut changed = Vec::with_capacity(due.len());
        for flt in &mut due {
            let res = self.update(flt).await;
            changed.push(res.changed);
            if let Some(err) = res.error {
                failed += 1;
                self.log(Level::Error, format!("updating filter {}: {err}", flt.url));
            }
        }
        if failed == due.len() {
            return (0, Vec::new(), true);
        }

        let mut count = 0;
        let mut updated = Vec::new();
        let mut lists = self.lists.write();
        let flts = if white {
            &mut lists.whitelist
        } else {
            &mut lists.filters
        };
        for (uf, changed) in due.into_iter().zip(changed) {
            for f in flts.iter_mut().filter(|f| f.id == uf.id && f.url == uf.url) {
                f.last_updated = uf.last_updated;
                if !changed {
                    continue;
                }

                f.name.clone_from(&uf.name);
                f.rules_count = uf.rules_count;
                f.checksum = uf.checksum;
                count += 1;
            }
            if changed {
                updated.push(uf);
            }
        }

        (count, updated, false)
    }

    async fn refresh_lists(&self, block: bool, allow: bool, force: bool) -> (usize, bool) {
        // Go's refresh waits for a running `set_url` on the lock of the lists.
        let _files_guard = self.files_lock.lock().await;
        let mut count = 0;
        let mut updated = Vec::new();
        let mut network_error = false;
        for (wanted, white) in [(block, false), (allow, true)] {
            if wanted {
                let (n, flts, failed) = self.refresh_array(white, force).await;
                count += n;
                updated.extend(flts);
                network_error |= failed;
            }
        }
        if network_error {
            return (0, true);
        }
        if count == 0 {
            return (0, false);
        }

        self.enable_filters_off_worker().await;
        for flt in &updated {
            let mut old = flt.path(&self.data_dir).into_os_string();
            old.push(".old");
            if let Err(err) = std::fs::remove_file(&old) {
                let level = if err.kind() == io::ErrorKind::NotFound {
                    Level::Debug
                } else {
                    Level::Warn
                };
                self.log(level, format!("removing old filter: {err}"));
            }
        }

        (count, false)
    }

    /// `tryRefreshFilters`: the number of changed lists and whether there was a
    /// network error, or `None` if an update is running.
    pub async fn try_refresh(
        &self,
        block: bool,
        allow: bool,
        force: bool,
    ) -> Option<(usize, bool)> {
        let _guard = self.refresh_lock.try_lock().ok()?;

        Some(self.refresh_lists(block, allow, force).await)
    }

    /// The `refresh` operation of the API.
    pub async fn refresh(&self, whitelist: bool) -> Result<usize, ListError> {
        match self.try_refresh(!whitelist, whitelist, true).await {
            Some((updated, _)) => Ok(updated),
            None => Err(ListError::Internal(
                "filters update procedure is already running".to_owned(),
            )),
        }
    }

    /// One step of the periodic updates.  Returns the next interval.
    pub(crate) async fn periodic_refresh(&self, interval: Duration) -> Duration {
        if self.lists.read().interval_hours == 0 {
            return interval;
        }

        match self.try_refresh(true, true, false).await {
            Some((_, false)) => MAX_INTERVAL,
            Some((_, true)) => interval.saturating_mul(2).max(MAX_INTERVAL),
            None => interval,
        }
    }

    /// The loop of `Start`: builds the engines that are queued and updates the
    /// lists.  It returns after [`DnsFilter::shutdown`].
    pub async fn run_updates(self: Arc<Self>) {
        let builder = Arc::clone(&self);
        let build = async move {
            loop {
                builder.pending_ready.notified().await;
                // Building an engine of large lists takes a while.
                let engines = Arc::clone(&builder);
                if let Err(err) = tokio::task::spawn_blocking(move || engines.run_pending()).await {
                    builder.log(Level::Error, format!("initializing: {err}"));
                }
            }
        };
        let refresher = async {
            let mut interval = FIRST_INTERVAL;
            loop {
                tokio::time::sleep(interval).await;
                interval = self.periodic_refresh(interval).await;
            }
        };
        let storage = async {
            let hours = self.lists.read().interval_hours;
            if let Some(storage) = &self.storage {
                loop {
                    if let Err(err) = storage.refresh().await {
                        self.log(Level::Error, format!("refreshing rule-list storage: {err}"));
                    }
                    if hours == 0 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_secs(u64::from(hours) * 60 * 60)).await;
                }
            }
            std::future::pending::<()>().await;
        };

        tokio::select! {
            () = build => {}
            () = refresher => {}
            () = storage => {}
            () = self.stopped.notified() => {}
        }
    }

    /// Stops [`DnsFilter::run_updates`] and closes the rule-list storage.
    pub fn shutdown(&self) {
        self.stopped.notify_one();
        if let Some(storage) = &self.storage
            && let Err(err) = storage.close()
        {
            self.log(Level::Error, format!("closing rule-list storage: {err}"));
        }
    }

    /// The lists and the settings of the `status` operation.
    pub fn status(&self) -> FilteringStatus {
        let lists = self.lists.read();

        FilteringStatus {
            filters: lists.filters.clone(),
            whitelist_filters: lists.whitelist.clone(),
            user_rules: lists.user_rules.clone(),
            interval_hours: lists.interval_hours,
            enabled: lists.filtering_enabled,
        }
    }

    fn exists(&self, url: &str) -> bool {
        let lists = self.lists.read();

        lists
            .filters
            .iter()
            .chain(&lists.whitelist)
            .any(|f| f.url == url)
    }

    /// `validateFilterURL`.
    pub fn validate_filter_url(&self, url: &str) -> Result<(), agh_base::Error> {
        let checking =
            |err: &dyn std::fmt::Display| agh_base::Error::msg(format!("checking filter: {err}"));

        if url.starts_with('/') {
            let clean = agh_os::fs::clean(url.as_bytes());
            let path = Path::new(OsStr::from_bytes(&clean));
            std::fs::metadata(path).map_err(|err| checking(&io_error("stat", path, err)))?;
            if !path_matches_any(&self.safe_fs_patterns, &clean) {
                return Err(checking(&format!(
                    "path {} does not match safe patterns",
                    quote(&String::from_utf8_lossy(&clean))
                )));
            }

            return Ok(());
        }

        let parsed = Url::parse_request_uri(url).map_err(|err| checking(&err))?;
        agh_base::url::validate_http_url(Some(&parsed)).map_err(|err| checking(&err))?;

        Ok(())
    }

    /// The `add_url` operation.  Returns the number of rules.
    pub async fn add_url(
        &self,
        url: &str,
        name: &str,
        whitelist: bool,
    ) -> Result<usize, ListError> {
        self.validate_filter_url(url)
            .map_err(|err| bad(err.to_string()))?;

        let _guard = self.edit_lock.lock().await;
        let shown = quote(url);
        if self.exists(url) {
            return Err(bad(format!("Filter with URL {shown}: url already exists")));
        }

        let mut flt = FilterYaml {
            enabled: true,
            url: url.to_owned(),
            name: name.to_owned(),
            white: whitelist,
            id: self.new_list_id(),
            ..FilterYaml::default()
        };
        let res = self.update(&mut flt).await;
        if let Some(err) = res.error {
            return Err(bad(format!(
                "Couldn't fetch filter from URL {shown}: {err}"
            )));
        }
        if !res.changed {
            return Err(bad(format!(
                "Filter with URL {shown} is invalid (maybe it points to blank page?)"
            )));
        }

        flt.uid = Uid::new().map_err(|err| ListError::Internal(err.to_string()))?;
        let rules_count = flt.rules_count;
        {
            let mut lists = self.lists.write();
            if whitelist {
                lists.whitelist.push(flt);
            } else {
                lists.filters.push(flt);
            }
        }
        self.enable_filters(true);

        Ok(rules_count)
    }

    /// The `remove_url` operation.  Returns the number of rules of the removed
    /// list, or zero.
    pub async fn remove_url(&self, url: &str, whitelist: bool) -> usize {
        let _guard = self.edit_lock.lock().await;
        let mut rules_count = 0;
        {
            let mut lists = self.lists.write();
            let flts = if whitelist {
                &mut lists.whitelist
            } else {
                &mut lists.filters
            };
            if let Some(i) = flts.iter().position(|f| f.url == url) {
                let path = flts[i].path(&self.data_dir);
                let mut old = path.clone().into_os_string();
                old.push(".old");
                match std::fs::rename(&path, old) {
                    Err(err) if err.kind() != io::ErrorKind::NotFound => {
                        self.log(Level::Error, format!("renaming filter file: {err}"));
                    }
                    _ => rules_count = flts.remove(i).rules_count,
                }
            } else {
                self.log(Level::Error, "deleting filter: url doesn't exist");
            }
        }
        self.enable_filters(true);

        rules_count
    }

    /// The `set_url` operation: changes the list at `old_url`.
    pub async fn set_url(
        &self,
        old_url: &str,
        url: &str,
        name: &str,
        enabled: bool,
        whitelist: bool,
    ) -> Result<(), ListError> {
        self.validate_filter_url(url)
            .map_err(|err| bad(format!("invalid url: {err}")))?;

        let _guard = self.edit_lock.lock().await;
        // A refresh writes the list file before publishing its metadata.  Hold
        // the same lock while staging, downloading, and publishing this edit so
        // both operations cannot replace the same list file concurrently.
        let _files_guard = self.files_lock.lock().await;
        let url_taken = old_url != url && self.exists(url);

        let (old, mut flt, mut restart) = {
            let lists = self.lists.read();
            let flts = if whitelist {
                &lists.whitelist
            } else {
                &lists.filters
            };
            let Some(current) = flts.iter().find(|f| f.url == old_url) else {
                return Err(bad("url doesn't exist"));
            };
            if url_taken {
                return Err(bad("url already exists"));
            }

            let old = current.clone();
            let mut flt = old.clone();
            let mut restart = false;
            flt.name = name.to_owned();
            if flt.url != url {
                restart = true;
                flt.url = url.to_owned();
                flt.last_updated = None;
                flt.unload();
            }
            if flt.enabled != enabled {
                flt.enabled = enabled;
                restart = true;
            }
            if !flt.enabled {
                flt.unload();
            }

            (old, flt, restart)
        };

        if flt.enabled && restart {
            let res = self.update(&mut flt).await;
            if let Some(err) = res.error {
                // Go rolls back the visible properties but deliberately keeps
                // the candidate checksum (zero after a URL change).
                let mut rolled_back = old;
                rolled_back.checksum = flt.checksum;
                let mut lists = self.lists.write();
                let flts = if whitelist {
                    &mut lists.whitelist
                } else {
                    &mut lists.filters
                };
                if let Some(current) = flts.iter_mut().find(|f| f.id == flt.id) {
                    *current = rolled_back;
                }

                return Err(bad(err.to_string()));
            }

            restart = res.changed;
        }

        {
            let mut lists = self.lists.write();
            let flts = if whitelist {
                &mut lists.whitelist
            } else {
                &mut lists.filters
            };
            if let Some(current) = flts.iter_mut().find(|f| f.id == flt.id) {
                *current = flt;
            }
        }

        if restart {
            self.enable_filters(true);
        }

        Ok(())
    }

    /// The `set_rules` operation.
    pub fn set_user_rules(&self, rules: Vec<String>) {
        self.lists.write().user_rules = rules;
        self.enable_filters(true);
    }

    /// The `config` operation.
    pub fn set_filtering_config(
        &self,
        enabled: bool,
        interval_hours: u32,
    ) -> Result<(), ListError> {
        if interval_hours > MAX_UPDATE_INTERVAL_HOURS {
            return Err(bad("Unsupported interval"));
        }

        {
            let mut lists = self.lists.write();
            lists.filtering_enabled = enabled;
            lists.interval_hours = interval_hours;
        }
        self.enable_filters(true);

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    //! Ported from `path_unix_internal_test.go` and
    //! `idgenerator_internal_test.go`.

    use std::sync::Arc;

    use super::*;
    use crate::dnsfilter::Config;
    use crate::http::{HttpClient, HttpFuture, HttpResponse};

    struct NoClient;

    impl HttpClient for NoClient {
        fn get<'a>(&'a self, _: &'a str) -> HttpFuture<'a, HttpResponse> {
            Box::pin(async { Err(agh_base::Error::msg("no network")) })
        }
    }

    struct HtmlClient;

    impl HttpClient for HtmlClient {
        fn get<'a>(&'a self, _: &'a str) -> HttpFuture<'a, HttpResponse> {
            Box::pin(async {
                Ok(HttpResponse {
                    status: 200,
                    body: Box::new(Some(b"<html></html>".to_vec())),
                })
            })
        }
    }

    #[test]
    fn paths_match_patterns() {
        const FILE: &str = "/path/to/file.txt";
        const OTHER: &str = "/otherpath/to/file.txt";
        for (globs, want) in [
            (vec![], false),
            (vec![FILE, OTHER], true),
            (vec![OTHER], false),
            (vec!["/path/to/*"], true),
        ] {
            let globs: Vec<String> = globs.into_iter().map(str::to_owned).collect();
            assert_eq!(path_matches_any(&globs, FILE.as_bytes()), want, "{globs:?}");
        }
    }

    #[test]
    fn unload_clears_derived_state_only() {
        let mut filter = FilterYaml::new("https://lists.example/test", "test", 5, true);
        filter.rules_count = 3;
        filter.last_updated = Some(SystemTime::UNIX_EPOCH);
        filter.checksum = 0x1234_5678;
        filter.white = true;

        let mut want = filter.clone();
        want.rules_count = 0;
        want.checksum = 0;

        filter.unload();

        assert_eq!(filter, want);
    }

    #[test]
    fn identifiers_are_fixed() {
        let dir = std::env::temp_dir().join(format!("agh-filtering-ids-{}", std::process::id()));
        let filter = DnsFilter::new(Config::new(&dir, Arc::new(NoClient))).unwrap();
        for ids in [vec![], vec![0], vec![0, 0], vec![1, 2, 3], vec![1, 3, 1, 2]] {
            let mut flts: Vec<FilterYaml> = ids
                .iter()
                .map(|&id| FilterYaml::new("", "", id, false))
                .collect();
            filter.fix_ids(&mut flts);

            let unique: HashSet<u64> = flts.iter().map(|f| f.id).collect();
            assert_eq!(unique.len(), ids.len(), "{ids:?}");
            assert!(!unique.contains(&0));
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn older_engine_snapshot_cannot_restore_disabled_rules() {
        let dir =
            std::env::temp_dir().join(format!("agh-filtering-stale-engine-{}", std::process::id()));
        let filter = DnsFilter::new(Config::new(&dir, Arc::new(NoClient))).unwrap();
        let setts = crate::dnsfilter::Settings {
            filtering_enabled: true,
            protection_enabled: true,
            ..crate::dnsfilter::Settings::default()
        };

        filter.set_user_rules(vec!["||old.example^".to_owned()]);
        let older = filter.sources();
        filter.set_user_rules(Vec::new());
        let disabled = filter.sources();

        filter.init_filtering(disabled).unwrap();
        filter.init_filtering(older).unwrap();
        assert!(
            !filter
                .check_host_rules("old.example", 1, &setts)
                .is_filtered
        );

        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn set_url_bad_rules_rolls_back_properties_and_resets_checksum() {
        const OLD_URL: &str = "http://lists.example/old";
        const BAD_URL: &str = "http://lists.example/bad-rules";

        let dir =
            std::env::temp_dir().join(format!("agh-filtering-bad-set-url-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("filters")).unwrap();
        std::fs::write(dir.join("filters/5.txt"), "||old.example^").unwrap();
        let mut conf = Config::new(&dir, Arc::new(HtmlClient));
        conf.filters = vec![FilterYaml::new(OLD_URL, "old", 5, true)];
        let filter = DnsFilter::new(conf).unwrap();
        let before = filter.status().filters.remove(0);
        let checksum_before = filter.lists.read().filters[0].checksum;
        assert!(before.enabled);
        assert_eq!(before.rules_count, 1);
        assert!(before.last_updated.is_some());
        assert_ne!(checksum_before, 0);

        let err = filter
            .set_url(OLD_URL, BAD_URL, "new", true, false)
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "data is HTML, not plain text");

        let after = filter.status().filters.remove(0);
        assert_eq!(after.url, before.url);
        assert_eq!(after.name, before.name);
        assert_eq!(after.enabled, before.enabled);
        assert_eq!(after.last_updated, before.last_updated);
        assert_eq!(after.rules_count, before.rules_count);
        assert_eq!(filter.lists.read().filters[0].checksum, 0);

        let _ = std::fs::remove_dir_all(dir);
    }
}
