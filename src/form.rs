//! The page a config is edited on, of both apps: its fields change a draft, which Save puts in the profile's place.

use crate::configs::{self, Field, Kind};
use serde_json::Value;
use slint::{ComponentHandle, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::BTreeMap;

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, ConfigFieldItem, ConfigRow, ConfigSection};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, ConfigFieldItem, ConfigRow, ConfigSection};

/// The config on the page, and its fields by their number there, each with what a choice's places stand for.
#[derive(Default)]
struct Draft {
    /// as it was opened
    was: Value,
    config: Value,
    fields: Vec<(Field, Vec<String>)>,
    /// What is wrong with a field's text, which is then not in `config`.
    wrong: BTreeMap<i32, String>,
}

/// Why nothing is saved when an update has put another list there meanwhile.
pub const GONE: &str = "This config is no longer in the list: its subscription was updated.";

thread_local!(static DRAFT: RefCell<Draft> = RefCell::default());

fn model<T: Clone + 'static>(items: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(items))
}

/// Opens the page of `config`.
pub fn open(ui: &AppWindow, config: &Value) {
    DRAFT.with_borrow_mut(|d| (d.was, d.config) = (config.clone(), config.clone()));
    ui.set_config_error("".into());
    show(ui);
    ui.set_page(2);
}

fn show(ui: &AppWindow) {
    DRAFT.with_borrow_mut(|draft| {
        let through = draft.config["detour"].as_str().unwrap_or("").rsplit_once(" § ").map_or("", |(name, _)| name);
        let summary = configs::summary(&draft.config);
        ui.set_config_summary(if through.is_empty() { summary } else { format!("{summary} · through {through}") }.into());
        draft.fields.clear();
        draft.wrong.clear();
        let sections = configs::sections(&draft.config);
        let sections = sections.into_iter().map(|section| {
            let rows = section.rows.into_iter().map(|row| {
                let fields = row.into_iter().map(|field| {
                    let id = draft.fields.len() as i32;
                    let (mut values, mut labels): (Vec<String>, Vec<SharedString>) = match field.kind {
                        Kind::Choice(all) => all.iter().map(|&(value, label)| (value.to_string(), label.into())).unzip(),
                        _ => Default::default(),
                    };
                    let index = values.iter().position(|v| *v == field.text).unwrap_or_else(|| {
                        // one that is not in the list
                        if matches!(field.kind, Kind::Choice(_)) {
                            values.push(field.text.clone());
                            labels.push(field.text.as_str().into());
                        }
                        values.len().saturating_sub(1)
                    });
                    let kind = match field.kind {
                        Kind::Text | Kind::Numbers => "text",
                        Kind::Long => "long",
                        Kind::Number => "number",
                        Kind::Bool => "bool",
                        Kind::List => "list",
                        Kind::Choice(_) => "choice",
                    };
                    let item = ConfigFieldItem { id, label: field.label.as_str().into(), text: field.text.as_str().into(), kind: kind.into(), choices: model(labels), index: index as i32 };
                    draft.fields.push((field, values));
                    item
                }).collect();
                ConfigRow { fields: model(fields) }
            }).collect();
            ConfigSection { title: section.title.into(), rows: model(rows) }
        }).collect();
        ui.set_config_sections(model(sections));
    });
}

/// `save` puts the draft in the place of what was opened, if that is there still; Err: why not, and the page stays.
pub fn bind(ui: &AppWindow, save: impl Fn(&AppWindow, &Value, Value) -> Result<(), String> + 'static) {
    let wrong = || DRAFT.with_borrow(|d| d.wrong.values().next().cloned().unwrap_or_default());
    ui.on_config_field_edited({
        let weak = ui.as_weak();
        move |id, text| {
            let ui = weak.unwrap();
            let others = DRAFT.with_borrow_mut(|draft| {
                let (field, values) = draft.fields.get(id.max(0) as usize)?;
                // a choice says its place
                let text = match field.kind {
                    Kind::Choice(_) => values.get(text.parse::<usize>().ok()?)?.as_str(),
                    _ => text.as_str(),
                };
                match configs::set(&mut draft.config, field, text) {
                    Ok(()) => draft.wrong.remove(&id),
                    Err(e) => draft.wrong.insert(id, e),
                };
                // others may come and go with it
                Some(matches!(field.kind, Kind::Choice(_) | Kind::Bool))
            });
            if others == Some(true) {
                show(&ui);
            }
            ui.set_config_error(wrong().into());
        }
    });
    ui.on_config_save({
        let weak = ui.as_weak();
        move || {
            let ui = weak.unwrap();
            let wrong = wrong();
            if !wrong.is_empty() {
                return ui.set_config_error(wrong.into());
            }
            let (was, config) = DRAFT.with_borrow(|d| (d.was.clone(), d.config.clone()));
            match save(&ui, &was, config) {
                Ok(()) => ui.set_page(0),
                Err(e) => ui.set_config_error(e.into()),
            }
        }
    });
}
