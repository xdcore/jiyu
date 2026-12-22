use crate::rules;
use slint::{ModelRc, VecModel};

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, Choice, RuleField, RuleItem};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, Choice, RuleField, RuleItem};

fn label_of(items: &[(&str, &str)], key: &str) -> String {
    items.iter().find(|i| i.0 == key).map_or(key, |i| i.1).to_string()
}

/// The rule list of the routing page.
pub(crate) fn show_rules(ui: &AppWindow, list: &[rules::Rule]) {
    let items: Vec<RuleItem> = list
        .iter()
        .map(|r| {
            // what it matches, briefly: network, protocols, then how many of each list
            let mut parts: Vec<String> = vec![];
            if r.network != "all" && !r.network.is_empty() {
                parts.push(label_of(&rules::NETWORKS, &r.network));
            }
            parts.extend(r.protocol.iter().map(|p| label_of(&rules::PROTOCOLS, p)));
            for (key, label, _) in rules::FIELDS {
                let n = r.lists.get(key).map_or(0, Vec::len);
                if n > 0 {
                    parts.push(format!("{label}: {n}"));
                }
            }
            RuleItem {
                name: r.name.as_str().into(),
                outbound: label_of(&rules::OUTBOUNDS, &r.outbound).to_uppercase().into(),
                kind: r.outbound.as_str().into(),
                summary: parts.join(" · ").into(),
                enabled: r.enabled,
                builtin: !r.builtin.is_empty(),
            }
        })
        .collect();
    ui.set_rules(ModelRc::new(VecModel::from(items)));
}

/// Fills the rule page with rule i.
pub(crate) fn show_rule(ui: &AppWindow, r: &rules::Rule) {
    let index = |items: &[(&str, &str)], key: &str| items.iter().position(|x| x.0 == key).unwrap_or(0) as i32;
    ui.set_rule_builtin(!r.builtin.is_empty());
    ui.set_rule_name(r.name.as_str().into());
    ui.set_rule_enabled(r.enabled);
    ui.set_rule_outbound(index(&rules::OUTBOUNDS, &r.outbound));
    ui.set_rule_network(index(&rules::NETWORKS, &r.network));
    let protocols: Vec<Choice> = rules::PROTOCOLS
        .iter()
        .map(|(key, label)| Choice { label: (*label).into(), on: r.protocol.iter().any(|p| p == key) })
        .collect();
    ui.set_rule_protocols(ModelRc::new(VecModel::from(protocols)));
    let fields: Vec<RuleField> = rules::FIELDS
        .iter()
        .map(|(key, label, hint)| {
            let items = r.lists.get(*key).cloned().unwrap_or_default();
            RuleField { label: (*label).into(), hint: (*hint).into(), text: items.join("\n").into(), lines: items.len() as i32 }
        })
        .collect();
    ui.set_rule_fields(ModelRc::new(VecModel::from(fields)));
}
