//! Settings > DNS > Hosts, of both apps: rows of a name and its address (jiyu_net::dns::set_hosts).

use slint::{ComponentHandle, Model, ModelRc, VecModel};

#[cfg(target_os = "android")]
use crate::activity::{AppWindow, HostRow};
#[cfg(not(target_os = "android"))]
use crate::{AppWindow, HostRow};

pub type Hosts = Vec<(String, String)>;

/// A new list each time: a field that was typed in would keep its text when another row takes its place.
pub fn show(ui: &AppWindow, hosts: Hosts) {
    ui.set_hosts(ModelRc::new(VecModel::from_iter(hosts.into_iter().map(|(name, address)| HostRow { name: name.into(), address: address.into() }))));
}

pub fn read(ui: &AppWindow) -> Hosts {
    ui.get_hosts().iter().map(|row| (row.name.trim().to_string(), row.address.trim().to_string())).collect()
}

pub fn bind(ui: &AppWindow) {
    ui.on_host_name_ok(|name| jiyu_net::dns::is_host(&name));
    ui.on_host_address_ok(|address| address.trim().parse::<std::net::IpAddr>().is_ok());
    let with = |change: fn(&mut Hosts, usize)| {
        let weak = ui.as_weak();
        move |i: i32| {
            let ui = weak.unwrap();
            let mut hosts = read(&ui);
            change(&mut hosts, i.max(0) as usize);
            show(&ui, hosts);
            ui.invoke_settings_changed();
        }
    };
    let add = with(|hosts, _| hosts.push(Default::default()));
    ui.on_host_add(move || add(0));
    ui.on_host_remove(with(|hosts, i| {
        if i < hosts.len() {
            hosts.remove(i);
        }
    }));
    let weak = ui.as_weak();
    ui.on_host_edited(move |i, name, address| {
        let ui = weak.unwrap();
        ui.get_hosts().set_row_data(i.max(0) as usize, HostRow { name, address });
        ui.invoke_settings_changed();
    });
}
