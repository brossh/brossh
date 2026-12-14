


use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::settings::{ParkGrouping, ParkRowPreferences};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ParkState {
    Connected,
    Connecting,
    Failed,
    #[default]
    Idle,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkRow {

    pub id: String,
    pub profile_name: String,
    pub host: String,
    pub user: String,
    pub port: u16,
    pub tag: Option<String>,
    pub favourite: bool,
    pub order: u64,
    pub state: ParkState,
    pub outcome: Option<vault_core::ProfileAttemptOutcome>,
    pub unsaved: bool,
}

impl ParkRow {
    pub fn from_profile(
        info: &brossh_control::api::ProfileInfo,
        tag: Option<String>,
        local: ParkRowPreferences,
        state: ParkState,
        outcome: Option<vault_core::ProfileAttemptOutcome>,
    ) -> Self {
        Self {
            id: info.id.clone(),
            profile_name: info.name.clone(),
            host: info.host.clone(),
            user: info.user.clone(),
            port: info.port,
            tag,
            favourite: local.favourite,
            order: local.order,
            state,
            outcome,
            unsaved: false,
        }
    }

    fn search_text(&self) -> String {
        format!(
            "{} {} {} {}",
            self.host,
            self.user,
            self.tag.as_deref().unwrap_or_default(),
            self.profile_name
        )
        .to_lowercase()
    }


    pub fn connection_string(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.clone()
        };
        let endpoint = if self.port == 0 || self.port == 22 {
            host
        } else {
            format!("{host}:{}", self.port)
        };
        if self.user.is_empty() {
            endpoint
        } else {
            format!("{}@{endpoint}", self.user)
        }
    }
}


pub fn tag_color(tag: &str) -> egui::Color32 {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    tag.to_lowercase().hash(&mut hasher);
    const PALETTE: [(u8, u8, u8); 10] = [
        (90, 170, 255),
        (255, 145, 90),
        (170, 120, 255),
        (90, 200, 170),
        (255, 105, 145),
        (220, 190, 80),
        (130, 200, 90),
        (120, 160, 255),
        (235, 120, 200),
        (100, 210, 235),
    ];
    let (r, g, b) = PALETTE[(hasher.finish() % PALETTE.len() as u64) as usize];
    egui::Color32::from_rgb(r, g, b)
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParkFilter {
    pub text: String,
    pub failed_only: bool,
    pub connected_only: bool,
    pub favourites_only: bool,
}

#[derive(Debug, Clone, Default)]
pub struct ParkSearchIndex {
    text_by_id: HashMap<String, String>,
}

impl ParkSearchIndex {

    pub fn rebuild<'a>(&mut self, rows: impl IntoIterator<Item = &'a ParkRow>) {
        self.text_by_id = rows
            .into_iter()
            .map(|row| (row.id.clone(), row.search_text()))
            .collect();
    }

    pub fn matching_ids<'a>(&self, rows: &'a [ParkRow], filter: &ParkFilter) -> Vec<&'a str> {
        let needle = filter.text.to_lowercase();
        let mut visible: Vec<&ParkRow> = rows
            .iter()
            .filter(|row| {
                let text_matches = needle.is_empty()
                    || self
                        .text_by_id
                        .get(&row.id)
                        .is_some_and(|text| text.contains(&needle));
                text_matches
                    && (!filter.failed_only || row.state == ParkState::Failed)
                    && (!filter.connected_only || row.state == ParkState::Connected)
                    && (!filter.favourites_only || row.favourite)
            })
            .collect();
        visible.sort_by(|a, b| a.order.cmp(&b.order).then_with(|| a.id.cmp(&b.id)));
        visible.into_iter().map(|row| row.id.as_str()).collect()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum GroupKey {
    Flat,
    Tag(String),
    HostnamePrefix(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParkGroup {
    pub key: GroupKey,
    pub row_ids: Vec<String>,
    pub state: ParkState,
}

pub fn groups(rows: &[ParkRow], visible_ids: &[&str], grouping: ParkGrouping) -> Vec<ParkGroup> {
    let by_id: HashMap<&str, &ParkRow> = rows.iter().map(|row| (row.id.as_str(), row)).collect();
    let mut grouped: BTreeMap<GroupKey, Vec<&ParkRow>> = BTreeMap::new();
    for id in visible_ids {
        let Some(row) = by_id.get(id) else { continue };
        let key = match grouping {
            ParkGrouping::Flat => GroupKey::Flat,
            ParkGrouping::Tag => {
                GroupKey::Tag(row.tag.clone().unwrap_or_else(|| "Untagged".into()))
            }
            ParkGrouping::HostnamePrefix => {
                GroupKey::HostnamePrefix(row.host.split('.').next().unwrap_or_default().to_owned())
            }
        };
        grouped.entry(key).or_default().push(row);
    }
    let mut result: Vec<ParkGroup> = grouped
        .into_iter()
        .map(|(key, rows)| ParkGroup {
            state: roll_up(rows.iter().map(|row| row.state)),
            row_ids: rows.into_iter().map(|row| row.id.clone()).collect(),
            key,
        })
        .collect();
    if grouping == ParkGrouping::Tag {
        result.sort_by(|a, b| match (&a.key, &b.key) {
            (GroupKey::Tag(a), GroupKey::Tag(b)) => (a == "Untagged")
                .cmp(&(b == "Untagged"))
                .then_with(|| a.cmp(b)),
            _ => a.key.cmp(&b.key),
        });
    }
    result
}

pub fn roll_up(states: impl IntoIterator<Item = ParkState>) -> ParkState {
    let mut rolled = ParkState::Idle;
    for state in states {
        rolled = match (rolled, state) {
            (ParkState::Failed, _) | (_, ParkState::Failed) => ParkState::Failed,
            (ParkState::Connecting, _) | (_, ParkState::Connecting) => ParkState::Connecting,
            (ParkState::Connected, _) | (_, ParkState::Connected) => ParkState::Connected,
            _ => ParkState::Idle,
        };
    }
    rolled
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParkSelection {
    pub selected: BTreeSet<String>,
    pub active: Option<String>,
    anchor: Option<String>,
}

impl ParkSelection {
    pub fn click(&mut self, id: &str, control: bool, shift: bool, visible: &[&str]) {
        if shift {
            if let Some(anchor) = self.anchor.as_deref() {
                if let (Some(start), Some(end)) = (
                    visible.iter().position(|candidate| *candidate == anchor),
                    visible.iter().position(|candidate| *candidate == id),
                ) {
                    self.selected.clear();
                    for row_id in &visible[start.min(end)..=start.max(end)] {
                        self.selected.insert((*row_id).to_owned());
                    }
                }
            } else {
                self.selected.insert(id.to_owned());
                self.anchor = Some(id.to_owned());
            }
        } else if control {
            if !self.selected.remove(id) {
                self.selected.insert(id.to_owned());
            }
            self.anchor = Some(id.to_owned());
        } else {
            self.selected.clear();
            self.selected.insert(id.to_owned());
            self.anchor = Some(id.to_owned());
        }
        self.active = Some(id.to_owned());
    }



    pub fn select_all_visible(&mut self, visible: &[&str]) {
        self.selected = visible.iter().map(|id| (*id).to_owned()).collect();
        self.anchor = visible.first().map(|id| (*id).to_owned());
        self.active = visible.first().map(|id| (*id).to_owned());
    }



    pub fn retain_visible(&mut self, visible: &[&str]) {
        let visible: BTreeSet<&str> = visible.iter().copied().collect();
        self.selected.retain(|id| visible.contains(id.as_str()));
        if self
            .active
            .as_deref()
            .is_some_and(|id| !visible.contains(id))
        {
            self.active = None;
        }
        if self
            .anchor
            .as_deref()
            .is_some_and(|id| !visible.contains(id))
        {
            self.anchor = None;
        }
    }

    pub fn move_active(&mut self, delta: isize, visible: &[&str]) -> Option<&str> {
        if visible.is_empty() {
            self.active = None;
            return None;
        }
        let current = self
            .active
            .as_deref()
            .and_then(|active| visible.iter().position(|id| *id == active))
            .map(|index| index as isize)
            .unwrap_or_else(|| {
                if delta < 0 {
                    visible.len() as isize
                } else {
                    -1
                }
            });
        let next = (current + delta).clamp(0, visible.len() as isize - 1) as usize;
        self.active = Some(visible[next].to_owned());
        self.active.as_deref()
    }


    pub fn toggle_active(&mut self) -> bool {
        let Some(id) = self.active.clone() else {
            return false;
        };
        if !self.selected.remove(&id) {
            self.selected.insert(id.clone());
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, host: &str, tag: Option<&str>, state: ParkState, order: u64) -> ParkRow {
        ParkRow {
            id: id.into(),
            profile_name: format!("profile-{id}"),
            host: host.into(),
            user: "operator".into(),
            port: 22,
            tag: tag.map(str::to_owned),
            favourite: id.ends_with('a'),
            order,
            state,
            outcome: None,
            unsaved: false,
        }
    }

    #[test]
    fn connection_string_round_trips_the_parser_forms() {
        let mut r = row("a", "node.example", None, ParkState::Idle, 0);
        assert_eq!(r.connection_string(), "operator@node.example");
        r.port = 2222;
        assert_eq!(r.connection_string(), "operator@node.example:2222");
        r.port = 22;
        assert_eq!(r.connection_string(), "operator@node.example");
        r.user = String::new();
        assert_eq!(r.connection_string(), "node.example");
        r.host = "2001:db8::4".into();
        r.port = 2200;
        assert_eq!(r.connection_string(), "[2001:db8::4]:2200");
    }

    #[test]
    fn tag_color_is_deterministic_and_stable_across_casing() {
        assert_eq!(tag_color("production"), tag_color("production"));
        assert_ne!(tag_color("production"), tag_color("staging"));
        assert_eq!(tag_color("PRODUCTION"), tag_color("production"));
    }

    #[test]
    fn filters_host_user_tag_profile_state_and_favourites_in_order() {
        let rows = vec![
            row(
                "a",
                "prod-db.example",
                Some("production"),
                ParkState::Connected,
                1,
            ),
            row("b", "lab-db.example", Some("lab"), ParkState::Failed, 0),
        ];
        let mut index = ParkSearchIndex::default();
        index.rebuild(&rows);
        assert_eq!(
            index.matching_ids(
                &rows,
                &ParkFilter {
                    text: "LAB".into(),
                    ..Default::default()
                }
            ),
            vec!["b"]
        );
        assert_eq!(
            index
                .matching_ids(
                    &rows,
                    &ParkFilter {
                        text: "OPERATOR".into(),
                        ..Default::default()
                    }
                )
                .len(),
            2
        );
        assert_eq!(
            index.matching_ids(
                &rows,
                &ParkFilter {
                    text: "profile-a".into(),
                    ..Default::default()
                }
            ),
            vec!["a"]
        );
        assert_eq!(
            index.matching_ids(
                &rows,
                &ParkFilter {
                    text: "production".into(),
                    favourites_only: true,
                    ..Default::default()
                }
            ),
            vec!["a"]
        );
        assert_eq!(
            index.matching_ids(
                &rows,
                &ParkFilter {
                    failed_only: true,
                    ..Default::default()
                }
            ),
            vec!["b"]
        );
        assert_eq!(
            index.matching_ids(
                &rows,
                &ParkFilter {
                    connected_only: true,
                    ..Default::default()
                }
            ),
            vec!["a"]
        );
    }

    #[test]
    fn grouping_counts_prefixes_and_rolls_up_failure_first() {
        let rows = vec![
            row(
                "prod-a",
                "prod-a.example",
                Some("prod"),
                ParkState::Connected,
                0,
            ),
            row(
                "prod-b",
                "prod-b.example",
                Some("prod"),
                ParkState::Failed,
                1,
            ),
            row("lab", "lab.example", None, ParkState::Idle, 2),
        ];
        let ids = ["prod-a", "prod-b", "lab"];
        let tagged = groups(&rows, &ids, ParkGrouping::Tag);
        assert_eq!(tagged.last().unwrap().key, GroupKey::Tag("Untagged".into()));
        let production = tagged
            .iter()
            .find(|g| g.key == GroupKey::Tag("prod".into()))
            .unwrap();
        assert_eq!(production.row_ids.len(), 2);
        assert_eq!(production.state, ParkState::Failed);
        let prefixes = groups(&rows, &ids, ParkGrouping::HostnamePrefix);
        assert!(prefixes
            .iter()
            .any(|g| g.key == GroupKey::HostnamePrefix("prod-a".into())));
    }

    #[test]
    fn selection_range_select_all_and_filter_pruning_use_full_virtual_list() {
        let visible = ["a", "b", "c", "d"];
        let mut selection = ParkSelection::default();
        selection.click("b", false, false, &visible);
        selection.click("d", false, true, &visible);
        assert_eq!(
            selection.selected,
            ["b", "c", "d"].into_iter().map(str::to_owned).collect()
        );
        selection.select_all_visible(&visible);
        assert_eq!(
            selection.selected.len(),
            4,
            "offscreen rows are included by descriptor ID"
        );
        selection.retain_visible(&["a", "c"]);
        assert_eq!(
            selection.selected,
            ["a", "c"].into_iter().map(str::to_owned).collect()
        );
    }

    #[test]
    fn keyboard_navigation_moves_in_the_filtered_order() {
        let visible = ["b", "d", "f"];
        let mut selection = ParkSelection::default();
        assert_eq!(selection.move_active(1, &visible), Some("b"));
        assert_eq!(selection.move_active(1, &visible), Some("d"));
        assert_eq!(selection.move_active(-1, &visible), Some("b"));
        assert_eq!(selection.move_active(1, &[]), None);
    }

    #[test]
    fn keyboard_space_toggles_active_and_shift_arrow_extends_anchor_range() {
        let visible = ["a", "b", "c", "d"];
        let mut selection = ParkSelection::default();
        selection.click("b", false, false, &visible);
        selection.move_active(1, &visible);
        selection.click("c", false, true, &visible);
        assert_eq!(
            selection.selected,
            ["b", "c"].into_iter().map(str::to_owned).collect()
        );
        selection.toggle_active();
        assert_eq!(
            selection.selected,
            ["b"].into_iter().map(str::to_owned).collect()
        );
        selection.toggle_active();
        assert_eq!(
            selection.selected,
            ["b", "c"].into_iter().map(str::to_owned).collect()
        );
    }

    #[test]
    fn precomputed_search_handles_five_hundred_and_ten_thousand_hosts() {
        for count in [500, 10_000] {
            let rows: Vec<_> = (0..count)
                .map(|i| {
                    row(
                        &format!("id-{i}"),
                        &format!("node-{i:05}.example"),
                        Some("fleet"),
                        ParkState::Idle,
                        i as u64,
                    )
                })
                .collect();
            let mut index = ParkSearchIndex::default();
            index.rebuild(&rows);
            let matches = index.matching_ids(
                &rows,
                &ParkFilter {
                    text: format!("node-{:05}", count - 1),
                    ..Default::default()
                },
            );
            assert_eq!(matches, vec![format!("id-{}", count - 1)]);
        }
    }
}
