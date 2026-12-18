//! Rule matching: decides, for a given connection/chunk, whether it should
//! be forwarded untouched, held at the interceptor for manual edit, or
//! dropped. Host/port/content-based filtering, written and tested here.

use regex::Regex;
use shared::{DataEvent, Matcher, Rule, RuleAction};
#[cfg(test)]
use shared::ConnectionId;

/// Well-known `Rule::id` for the special "Injected PID" rule — looked up
/// by this exact string rather than tracked as separate engine state, so
/// a user deleting it from the Rules tab (ordinary `RuleSet::remove`) is
/// all it takes to turn the auto-tracking behavior off again.
pub const INJECTED_PID_RULE_ID: &str = "injected-pid";

/// Well-known `Rule::id` for the "intercept cleartext traffic too" rule —
/// created alongside `INJECTED_PID_RULE_ID` (same button, same
/// auto-growing pid list, see `add_injected_pid_rule`), but disabled by
/// default and mutually exclusive with it (see `set_rule_enabled`):
/// agreed design 2026-11-02 for apps that genuinely never encrypt at all,
/// without reintroducing ciphertext/ClientHello noise for apps that do.
pub const CLEARTEXT_RULE_ID: &str = "injected-pid-cleartext";

pub struct RuleSet {
    rules: Vec<Rule>,
}

impl RuleSet {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self { rules }
    }

    pub fn push(&mut self, rule: Rule) {
        self.rules.push(rule);
    }

    pub fn remove(&mut self, id: &str) {
        self.rules.retain(|r| r.id != id);
    }

    pub fn list(&self) -> &[Rule] {
        &self.rules
    }

    pub fn contains(&self, id: &str) -> bool {
        self.rules.iter().any(|r| r.id == id)
    }

    /// Inserts the special "Injected PID" rule at the very top of the
    /// list (so it's evaluated — and wins — before anything else, per
    /// `decide`'s first-match-wins order). No-op if a rule with this id
    /// already exists, so the "add it" button is safe to click more than
    /// once. Separate from `add_injected_pid`/`remove_injected_pid`,
    /// which grow/shrink the pid half of the matcher afterward as
    /// processes get injected into or cleaned up — this only ever
    /// creates the rule itself.
    ///
    /// The matcher is `All([pids: Any([]), sources: Any([OpenSsl,
    /// BoringSsl, Quic])])`, not a bare pid-only `Any([])` — raw
    /// `PlainSocket` traffic (TLS handshake bytes, or ciphertext for any
    /// connection not also hooked one layer up) is deliberately excluded.
    /// There's nothing a human can usefully do with it: encrypted bytes
    /// are indistinguishable from random noise no matter how they're
    /// displayed (hex, text, anything), and any edit to them breaks the
    /// TLS connection outright. Found live: with every source held, the
    /// very first chunk of any HTTPS connection is reliably the
    /// `PlainSocket` ClientHello, making "how do I actually read my
    /// traffic" look broken when it was working exactly as designed —
    /// just showing the wrong layer first.
    ///
    /// Briefly changed 2026-11-02 to include `PlainSocket` unconditionally
    /// (so a genuinely-unencrypted app's traffic wasn't invisible by
    /// default) and reverted within the same session once that tradeoff
    /// turned out wrong — it just brought the ciphertext-noise problem
    /// back for every TLS app instead. The real fix, built the same day:
    /// this call also inserts `CLEARTEXT_RULE_ID` directly below this
    /// rule — disabled by default, sharing this rule's own pid-tracking
    /// (see `add_injected_pid`/`remove_injected_pid`), mutually exclusive
    /// with this one (see `set_rule_enabled`) rather than a third source
    /// added to this matcher.
    pub fn add_injected_pid_rule(&mut self) {
        if self.contains(INJECTED_PID_RULE_ID) {
            return;
        }
        self.rules.insert(
            0,
            Rule {
                id: INJECTED_PID_RULE_ID.to_string(),
                enabled: true,
                description: "Always intercept whatever's currently injected (decrypted traffic only)".to_string(),
                matcher: Matcher::All(vec![
                    Matcher::Any(Vec::new()),
                    Matcher::Any(vec![
                        Matcher::SourceEquals(shared::Source::OpenSsl),
                        Matcher::SourceEquals(shared::Source::BoringSsl),
                        Matcher::SourceEquals(shared::Source::Quic),
                        Matcher::SourceEquals(shared::Source::Jsse),
                        Matcher::SourceEquals(shared::Source::Conscrypt),
                        Matcher::SourceEquals(shared::Source::Rustls),
                        Matcher::SourceEquals(shared::Source::GoTls),
                        Matcher::SourceEquals(shared::Source::OpenSslGcmRecord),
                    ]),
                ]),
                action: RuleAction::Intercept,
            },
        );
        self.rules.insert(
            1,
            Rule {
                id: CLEARTEXT_RULE_ID.to_string(),
                enabled: false,
                description: "Also intercept raw/cleartext traffic from the same processes (for apps that don't \
                               encrypt at all — mutually exclusive with the rule above, since enabling both means \
                               every TLS connection's ClientHello/ciphertext gets held too)"
                    .to_string(),
                matcher: Matcher::All(vec![Matcher::Any(Vec::new()), Matcher::SourceEquals(shared::Source::PlainSocket)]),
                action: RuleAction::Intercept,
            },
        );
    }

    /// Adds `pid` to both the Injected PID rule's *and* the cleartext
    /// rule's pid matcher (whichever of the two currently exist — the
    /// cleartext one might have been `Remove`d by hand while the main one
    /// stays), so a pid injected into is tracked consistently regardless
    /// of which of the two is actually enabled right now. Returns `true`
    /// if the ruleset actually changed (so the caller knows whether a
    /// `SyncRules` broadcast is needed) — a no-op, not an error, when
    /// neither special rule exists or `pid` is already tracked in both.
    pub fn add_injected_pid(&mut self, pid: u32) -> bool {
        let mut changed = false;
        for id in [INJECTED_PID_RULE_ID, CLEARTEXT_RULE_ID] {
            let Some(pids) = self.pid_matcher_mut(id) else { continue };
            if pids.iter().any(|m| matches!(m, Matcher::ProcessIdEquals(p) if *p == pid)) {
                continue;
            }
            pids.push(Matcher::ProcessIdEquals(pid));
            changed = true;
        }
        changed
    }

    /// Removes `pid` from both special rules' pid matchers, if present —
    /// called when a process's hookcore state is being discarded (fresh
    /// `Hello` for a reused pid), so a later, completely unrelated process
    /// that happens to reuse the same OS pid never silently inherits
    /// "always intercept" from a process that's long gone. Returns `true`
    /// if the ruleset actually changed.
    pub fn remove_injected_pid(&mut self, pid: u32) -> bool {
        let mut changed = false;
        for id in [INJECTED_PID_RULE_ID, CLEARTEXT_RULE_ID] {
            let Some(pids) = self.pid_matcher_mut(id) else { continue };
            let before = pids.len();
            pids.retain(|m| !matches!(m, Matcher::ProcessIdEquals(p) if *p == pid));
            changed |= pids.len() != before;
        }
        changed
    }

    /// The pids currently tracked by the Injected PID rule (deduped,
    /// ascending) — what the Settings tab's "Injected PIDs" list shows.
    /// Reads `INJECTED_PID_RULE_ID` specifically, not `CLEARTEXT_RULE_ID`
    /// — `add_injected_pid`/`remove_injected_pid` always keep both in
    /// sync, so either would do, but the main rule is guaranteed to
    /// exist whenever anything's actually being tracked (the cleartext
    /// one can be `Remove`d by hand independently).
    pub fn injected_pids(&self) -> Vec<u32> {
        let Some(rule) = self.rules.iter().find(|r| r.id == INJECTED_PID_RULE_ID) else {
            return Vec::new();
        };
        let Matcher::All(parts) = &rule.matcher else { return Vec::new() };
        let Some(Matcher::Any(pids)) = parts.first() else { return Vec::new() };
        let mut out: Vec<u32> = pids
            .iter()
            .filter_map(|m| match m {
                Matcher::ProcessIdEquals(p) => Some(*p),
                _ => None,
            })
            .collect();
        out.sort_unstable();
        out
    }

    /// Reaches into the rule `id`'s matcher (`All([pids: Any([]), ...])`
    /// — both `INJECTED_PID_RULE_ID` and `CLEARTEXT_RULE_ID` share this
    /// exact shape) and returns the mutable `pids` list — the one part
    /// `add_injected_pid`/`remove_injected_pid` ever touch. `None` if no
    /// rule with this id exists, or it was somehow replaced with a
    /// differently-shaped matcher (defensive, not expected in practice —
    /// nothing else ever constructs a rule with either of these ids).
    fn pid_matcher_mut(&mut self, id: &str) -> Option<&mut Vec<Matcher>> {
        let rule = self.rules.iter_mut().find(|r| r.id == id)?;
        let Matcher::All(parts) = &mut rule.matcher else { return None };
        let Matcher::Any(pids) = parts.first_mut()? else { return None };
        Some(pids)
    }

    /// Sets rule `id`'s `enabled` flag, and — if setting it `true` and
    /// `id` is one of the two mutually-exclusive special rules
    /// (`INJECTED_PID_RULE_ID`/`CLEARTEXT_RULE_ID`) — disables the other
    /// one. Enabling both at once would mean every TLS connection's own
    /// `PlainSocket` ClientHello/ciphertext gets held *in addition to*
    /// its real decrypted traffic, reintroducing exactly the noise
    /// `CLEARTEXT_RULE_ID` exists to stay opt-in about. Setting `false`
    /// never touches the other rule — unticking one is never a reason to
    /// tick the other. No-op if `id` doesn't exist.
    pub fn set_rule_enabled(&mut self, id: &str, enabled: bool) {
        let Some(rule) = self.rules.iter_mut().find(|r| r.id == id) else { return };
        rule.enabled = enabled;
        if !enabled {
            return;
        }
        let other = match id {
            INJECTED_PID_RULE_ID => Some(CLEARTEXT_RULE_ID),
            CLEARTEXT_RULE_ID => Some(INJECTED_PID_RULE_ID),
            _ => None,
        };
        if let Some(other_id) = other {
            if let Some(other_rule) = self.rules.iter_mut().find(|r| r.id == other_id) {
                other_rule.enabled = false;
            }
        }
    }

    /// First enabled rule whose matcher matches wins; falls through to
    /// `Forward` if nothing matches, so an empty/default rule set behaves
    /// like plain passthrough (matches the "configurable per target, not
    /// globally enabled by default" requirement — no rules means no
    /// interception, not an error).
    pub fn decide(&self, event: &DataEvent) -> RuleAction {
        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if matches(&rule.matcher, event) {
                return rule.action.clone();
            }
        }
        RuleAction::Forward
    }
}

/// Extracts the port from an `"ip:port"`/`"[ip]:port"` address string --
/// shared by both sides of `Matcher::PortEquals`'s check.
fn addr_port(addr: &str) -> Option<u16> {
    addr.rsplit(':').next()?.parse::<u16>().ok()
}

fn matches(matcher: &Matcher, event: &DataEvent) -> bool {
    let conn = &event.connection;
    match matcher {
        Matcher::HostEquals(host) => conn
            .remote_host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(host)),
        Matcher::HostContains(needle) => conn
            .remote_host
            .as_deref()
            .is_some_and(|h| h.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())),
        // Checks *either* side's port, not just `remote_addr` -- for the
        // MITM proxy, which is always logically a client to the real
        // server, "remote" alone was enough. In-process hooking breaks
        // that assumption: injecting into a process *listening* on the
        // target port (a server) makes that port `local_addr`'s, with
        // `remote_addr` showing whichever random ephemeral port the
        // other side happens to be using -- confirmed live 2026-11-07,
        // a port rule silently never matched an injected server at all
        // before this. Injecting into the client side still matches via
        // `remote_addr`, unchanged.
        Matcher::PortEquals(port) => {
            addr_port(&conn.remote_addr) == Some(*port) || addr_port(&conn.local_addr) == Some(*port)
        }
        Matcher::SniEquals(sni) => conn
            .remote_host
            .as_deref()
            .is_some_and(|h| h.eq_ignore_ascii_case(sni)),
        Matcher::ProcessNameEquals(name) => conn.process_name.eq_ignore_ascii_case(name),
        Matcher::ProcessNameContains(needle) => conn
            .process_name
            .to_ascii_lowercase()
            .contains(&needle.to_ascii_lowercase()),
        Matcher::SniContains(needle) => conn
            .remote_host
            .as_deref()
            .is_some_and(|h| h.to_ascii_lowercase().contains(&needle.to_ascii_lowercase())),
        Matcher::Not(inner) => !matches(inner, event),
        Matcher::ProcessIdEquals(pid) => conn.process_id == *pid,
        Matcher::ContentRegex(pattern) => Regex::new(pattern)
            .ok()
            .is_some_and(|re| re.is_match(&String::from_utf8_lossy(&event.bytes))),
        Matcher::SourceEquals(source) => event.source == *source,
        Matcher::All(matchers) => matchers.iter().all(|m| matches(m, event)),
        Matcher::Any(matchers) => matchers.iter().any(|m| matches(m, event)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(host: &str, addr: &str) -> ConnectionId {
        ConnectionId {
            process_id: 1,
            process_name: "test.exe".into(),
            local_addr: "127.0.0.1:1234".into(),
            remote_addr: addr.into(),
            remote_host: Some(host.into()),
            seq: 0,
        }
    }

    #[test]
    fn empty_ruleset_forwards_everything() {
        let rules = RuleSet::new(vec![]);
        let event = DataEvent {
            connection: conn("example.com", "93.184.216.34:443"),
            source: shared::Source::MitmProxy,
            direction: shared::Direction::ClientToServer,
            bytes: b"hello".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(matches!(rules.decide(&event), RuleAction::Forward));
    }

    #[test]
    fn not_and_contains_matchers() {
        let event = DataEvent {
            connection: conn("api.Example.com", "93.184.216.34:443"),
            source: shared::Source::MitmProxy,
            direction: shared::Direction::ClientToServer,
            bytes: b"hello".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        let m = |matcher| super::matches(&matcher, &event);
        assert!(m(Matcher::SniContains("EXAMPLE".into())));
        assert!(!m(Matcher::SniContains("other".into())));
        assert!(m(Matcher::ProcessNameContains("TEST".into())));
        assert!(!m(Matcher::ProcessNameContains("chrome".into())));
        assert!(m(Matcher::Not(Box::new(Matcher::PortEquals(8443)))));
        assert!(!m(Matcher::Not(Box::new(Matcher::PortEquals(443)))));
        assert!(m(Matcher::Not(Box::new(Matcher::ProcessIdEquals(2)))));
        assert!(!m(Matcher::Not(Box::new(Matcher::ProcessIdEquals(1)))));
    }

    #[test]
    fn host_equals_matches_case_insensitively() {
        let rules = RuleSet::new(vec![Rule {
            id: "r1".into(),
            enabled: true,
            description: "intercept example.com".into(),
            matcher: Matcher::HostEquals("Example.com".into()),
            action: RuleAction::Intercept,
        }]);
        let event = DataEvent {
            connection: conn("example.com", "93.184.216.34:443"),
            source: shared::Source::MitmProxy,
            direction: shared::Direction::ClientToServer,
            bytes: b"hello".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(matches!(rules.decide(&event), RuleAction::Intercept));
    }

    #[test]
    fn port_matcher_reads_port_from_remote_addr() {
        let rules = RuleSet::new(vec![Rule {
            id: "r1".into(),
            enabled: true,
            description: "intercept port 8443".into(),
            matcher: Matcher::PortEquals(8443),
            action: RuleAction::Drop,
        }]);
        let event = DataEvent {
            connection: conn("internal.local", "10.0.0.5:8443"),
            source: shared::Source::MitmProxy,
            direction: shared::Direction::ServerToClient,
            bytes: b"x".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(matches!(rules.decide(&event), RuleAction::Drop));
    }

    #[test]
    fn source_equals_only_matches_that_source() {
        let rules = RuleSet::new(vec![Rule {
            id: "r1".into(),
            enabled: true,
            description: "intercept decrypted OpenSSL data only".into(),
            matcher: Matcher::SourceEquals(shared::Source::OpenSsl),
            action: RuleAction::Intercept,
        }]);
        let openssl_event = DataEvent {
            connection: conn("example.com", "93.184.216.34:443"),
            source: shared::Source::OpenSsl,
            direction: shared::Direction::ClientToServer,
            bytes: b"GET / HTTP/1.1".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        let plain_socket_event = DataEvent { source: shared::Source::PlainSocket, ..openssl_event.clone() };
        assert!(matches!(rules.decide(&openssl_event), RuleAction::Intercept));
        assert!(matches!(rules.decide(&plain_socket_event), RuleAction::Forward));
    }

    #[test]
    fn disabled_rule_is_skipped() {
        let rules = RuleSet::new(vec![Rule {
            id: "r1".into(),
            enabled: false,
            description: "disabled".into(),
            matcher: Matcher::HostEquals("example.com".into()),
            action: RuleAction::Drop,
        }]);
        let event = DataEvent {
            connection: conn("example.com", "1.2.3.4:443"),
            source: shared::Source::MitmProxy,
            direction: shared::Direction::ClientToServer,
            bytes: b"hello".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(matches!(rules.decide(&event), RuleAction::Forward));
    }

    #[test]
    fn injected_pid_rule_is_inserted_at_the_top_and_tracks_pids() {
        let mut rules = RuleSet::new(vec![Rule {
            id: "existing".into(),
            enabled: true,
            description: "pre-existing rule".into(),
            matcher: Matcher::HostEquals("example.com".into()),
            action: RuleAction::Drop,
        }]);

        rules.add_injected_pid_rule();
        assert_eq!(rules.list()[0].id, INJECTED_PID_RULE_ID, "must be inserted first, not appended");
        assert_eq!(rules.list()[1].id, CLEARTEXT_RULE_ID, "cleartext rule must sit right below it");
        assert_eq!(rules.list().len(), 3, "the pre-existing rule must survive, not be replaced");

        // Not yet tracking anything -- an event from pid 42 isn't matched
        // by the Injected PID rule yet, so it falls through to Forward
        // (the pre-existing rule only matches example.com, not this one).
        let event = DataEvent {
            connection: ConnectionId {
                process_id: 42,
                process_name: "target.exe".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_addr: "1.2.3.4:443".into(),
                remote_host: Some("unrelated.test".into()),
                seq: 0,
            },
            source: shared::Source::BoringSsl,
            direction: shared::Direction::ClientToServer,
            bytes: b"x".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(matches!(rules.decide(&event), RuleAction::Forward));

        assert!(rules.add_injected_pid(42), "first add for a new pid must report a real change");
        assert!(!rules.add_injected_pid(42), "adding the same pid again must be a no-op");
        assert!(
            matches!(rules.decide(&event), RuleAction::Intercept),
            "pid 42 is now tracked -- must win over the unrelated pre-existing rule by being first"
        );

        assert!(rules.remove_injected_pid(42), "removing a tracked pid must report a real change");
        assert!(!rules.remove_injected_pid(42), "removing an already-untracked pid must be a no-op");
        assert!(matches!(rules.decide(&event), RuleAction::Forward), "pid 42 is untracked again");
    }

    #[test]
    fn add_injected_pid_rule_is_idempotent() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        rules.add_injected_pid_rule();
        assert_eq!(rules.list().len(), 2, "one click creates both the decrypted and cleartext rules; a second click must not duplicate either");
    }

    #[test]
    fn add_injected_pid_rule_also_creates_a_disabled_cleartext_rule() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        assert_eq!(rules.list().len(), 2);
        assert_eq!(rules.list()[0].id, INJECTED_PID_RULE_ID, "decrypted rule must be first (evaluated first)");
        assert_eq!(rules.list()[1].id, CLEARTEXT_RULE_ID, "cleartext rule must sit directly below it");
        assert!(rules.list()[0].enabled, "decrypted rule starts enabled");
        assert!(!rules.list()[1].enabled, "cleartext rule starts disabled -- opt-in, not on by default");
    }

    #[test]
    fn add_injected_pid_tracks_the_pid_in_both_rules() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        assert!(rules.add_injected_pid(42));

        let plain_event = DataEvent {
            connection: ConnectionId {
                process_id: 42,
                process_name: "target.exe".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_addr: "1.2.3.4:443".into(),
                remote_host: None,
                seq: 0,
            },
            source: shared::Source::PlainSocket,
            direction: shared::Direction::ClientToServer,
            bytes: b"x".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        // Still Forward right now -- the cleartext rule tracks pid 42 but
        // isn't enabled yet.
        assert!(matches!(rules.decide(&plain_event), RuleAction::Forward));

        rules.set_rule_enabled(CLEARTEXT_RULE_ID, true);
        assert!(
            matches!(rules.decide(&plain_event), RuleAction::Intercept),
            "pid 42 must already be tracked in the cleartext rule's own matcher, not just the decrypted one"
        );
    }

    /// The actual point of the whole design: enabling one of the two
    /// mutually-exclusive rules must automatically disable the other, so
    /// a person can never end up with both intercepting at once (which
    /// would mean every TLS connection's ClientHello/ciphertext gets held
    /// *in addition to* its real decrypted traffic).
    #[test]
    fn enabling_one_special_rule_disables_the_other() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        assert!(rules.list()[0].enabled);
        assert!(!rules.list()[1].enabled);

        rules.set_rule_enabled(CLEARTEXT_RULE_ID, true);
        assert!(!rules.list()[0].enabled, "enabling the cleartext rule must disable the decrypted one");
        assert!(rules.list()[1].enabled);

        rules.set_rule_enabled(INJECTED_PID_RULE_ID, true);
        assert!(rules.list()[0].enabled, "enabling the decrypted rule must disable the cleartext one");
        assert!(!rules.list()[1].enabled);
    }

    #[test]
    fn disabling_a_special_rule_never_enables_the_other() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        rules.set_rule_enabled(INJECTED_PID_RULE_ID, false);
        assert!(!rules.list()[0].enabled);
        assert!(!rules.list()[1].enabled, "unticking one must never tick the other on");
    }

    /// Raw `PlainSocket` traffic (TLS handshake bytes, or ciphertext for
    /// any connection not also hooked one layer up) must never be held
    /// for interception by the Injected PID rule, even for a pid it's
    /// actively tracking — there's nothing a human can usefully do with
    /// genuinely encrypted bytes, and holding them made every HTTPS
    /// connection's very first chunk (always the ClientHello) look like
    /// broken capture instead of the TLS handshake it actually is. See
    /// `add_injected_pid_rule`'s doc comment for the agreed real fix for
    /// genuinely-unencrypted apps (a separate, mutually-exclusive
    /// cleartext-traffic rule) — not this rule growing a third source.
    #[test]
    fn injected_pid_rule_never_holds_plain_socket_traffic() {
        let mut rules = RuleSet::new(vec![]);
        rules.add_injected_pid_rule();
        rules.add_injected_pid(42);

        let plain_socket_event = DataEvent {
            connection: ConnectionId {
                process_id: 42,
                process_name: "target.exe".into(),
                local_addr: "127.0.0.1:1".into(),
                remote_addr: "1.2.3.4:443".into(),
                remote_host: None,
                seq: 0,
            },
            source: shared::Source::PlainSocket,
            direction: shared::Direction::ClientToServer,
            bytes: b"\x16\x03\x01".to_vec(),
            chunk_seq: 0,
            quic_impl: None,
            transport: Default::default(),
        };
        assert!(
            matches!(rules.decide(&plain_socket_event), RuleAction::Forward),
            "PlainSocket chunks must pass through even for a tracked pid"
        );

        let decrypted_event = DataEvent { source: shared::Source::BoringSsl, ..plain_socket_event };
        assert!(
            matches!(rules.decide(&decrypted_event), RuleAction::Intercept),
            "the same pid's decrypted traffic must still be held"
        );
    }
}
