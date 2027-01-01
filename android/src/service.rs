//! Java owns the cancellation pipe. Rust opens and owns the VPN interface once
//! the selected carrier has the addressing information it needs.
use crate::{builtin, engine, mhr, psiphon, routing::{self, Routing}, traffic::{self, Tun}, traffic_format::{size, speed}, warp};
use jni::{Env, EnvUnowned, JValue, jni_sig, jni_str, objects::{JObject, JString}};
use serde_json::Value;
use std::{os::fd::{BorrowedFd, FromRawFd, OwnedFd}, net::SocketAddr, path::Path, sync::Arc, time::Duration};
use tokio::io::unix::AsyncFd;

fn open_tun(env: &mut Env<'_>, service: &JObject<'_>, addresses: &str, mtu: u16, dns: &str) -> Result<Tun, String> {
    let mut establish = || -> jni::errors::Result<i32> {
        let addresses = env.new_string(addresses)?;
        let dns = env.new_string(dns)?;
        env.call_method(service, jni_str!("establishTunnel"),
            jni_sig!((addresses: JString, mtu: i32, dns: JString) -> i32),
            &[JValue::Object(&addresses), JValue::Int(i32::from(mtu)), JValue::Object(&dns)])?.i()
    };
    let fd = establish().map_err(|_| "Cannot open the Android VPN interface.")?;
    if fd < 0 { return Err("Cannot open the Android VPN interface.".into()) }
    // SAFETY: establishTunnel returns a detached fd and transfers its ownership.
    let tun = Tun::new(unsafe { OwnedFd::from_raw_fd(fd) }).map_err(|_| "Cannot monitor the VPN interface.")?;
    traffic::track(&tun.counters);
    Ok(tun)
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hiddify_hiddify_JiyuVpn_sampleTraffic<'a>(
    mut env: EnvUnowned<'a>, _service: JObject<'a>,
) -> JString<'a> {
    let text = traffic::sample().map_or_else(String::new, |t| format!("↓ {} | {}   ↑ {} | {}", size(t.down_total), speed(t.down), size(t.up_total), speed(t.up)));
    env.with_env(|env| JString::from_str(env, text)).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hiddify_hiddify_JiyuVpn_wake<'a>(_env: EnvUnowned<'a>, _class: jni::objects::JClass<'a>) {
    crate::activity::wake();
}

fn connection_owner(env: &Env<'_>, service: &JObject<'_>) -> jni::errors::Result<routing::Owner> {
    let vm = env.get_java_vm()?;
    let service = env.new_global_ref(service)?;
    Ok(Box::new(move |tcp: bool, src: SocketAddr, dst: SocketAddr| {
        vm.attach_current_thread(|env| -> jni::errors::Result<String> {
            let from = env.new_string(src.ip().to_string())?;
            let to = env.new_string(dst.ip().to_string())?;
            let packages = env.call_method(&service, jni_str!("connectionPackages"),
                jni_sig!((tcp: bool, src: JString, sport: i32, dst: JString, dport: i32) -> JString),
                &[JValue::Bool(tcp), JValue::Object(&from), JValue::Int(i32::from(src.port())),
                    JValue::Object(&to), JValue::Int(i32::from(dst.port()))])?.l()?;
            Ok(JString::cast_local(env, packages)?.to_string())
        }).unwrap_or_default()
    }))
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_hiddify_hiddify_JiyuVpn_runTunnel<'a>(
    mut env: EnvUnowned<'a>, service: JObject<'a>, control: i32,
    config: JString<'a>, data: JString<'a>, dns: JString<'a>,
) -> JString<'a> {
    env.with_env(|env| -> jni::errors::Result<_> {
        let mut run = || -> Result<(), String> {
            traffic::forget();
            let config = config.to_string();
            let store = data.to_string();
            let data = Path::new(&store);
            let network = env.call_method(&service, jni_str!("networkDns"), jni_sig!(() -> JString), &[])
                .and_then(|v| v.l()).map_err(|e| e.to_string())?;
            jiyu_net::dns::set_network_dns(&JString::cast_local(env, network).map_err(|e| e.to_string())?.to_string());
            let fallback_dns = dns.to_string();
            let request: Value = serde_json::from_str(&config).map_err(|_| "Invalid VPN profile.")?;
            let mut settings = request.get("settings").cloned().unwrap_or_else(|| {
                serde_json::json!({"remote-dns-address": fallback_dns})
            });
            psiphon::with_list(&mut settings, data);
            jiyu_net::dns::set(&settings);
            jiyu_net::congestion::set(&settings);
            jiyu_net::tls::set(&settings);
            let mtu = jiyu_net::warp_link::mtu(&settings, &Value::Null, jiyu_net::stack::MTU)?;
            let mut routing = Routing::new(&settings, data)?;
            if routing.needs_owner() {
                routing.owner = Some(connection_owner(env, &service).map_err(|e| e.to_string())?);
            }
            let routing = Arc::new(routing);
            let profile = settings["builtin-profile"].as_str().unwrap_or_default();
            let imported = settings["selected-config"].as_str().or_else(|| request["profile"].as_str()).unwrap_or(&config);
            if profile.is_empty() {
                jiyu_net::chain::supported(imported, &settings)?;
            }
            if !jiyu_net::chain::active(&settings) && matches!(profile, "psiphon" | "tor" | "auto") && matches!(routing.remote_dns.server().kind,
                jiyu_net::dns::Kind::Quic | jiyu_net::dns::Kind::Http3(_)) {
                return Err("This profile carries DNS over TCP. Choose tcp://, tls:// or https:// for Remote DNS.".into());
            }
            // SAFETY: Java holds the read end open until runTunnel returns.
            let control = unsafe { BorrowedFd::borrow_raw(control) };
            let mut builder = if matches!(profile, "warp" | "proton" | "warp_masque") || jiyu_net::chain::active(&settings) {
                let mut pool = tokio::runtime::Builder::new_multi_thread();
                pool.worker_threads(2);
                pool
            } else {
                tokio::runtime::Builder::new_current_thread()
            };
            let runtime = builder.enable_all().build()
                .map_err(|_| "Cannot start the VPN runtime.")?;
            let result = runtime.block_on(async {
                let cancel = unsafe { AsyncFd::register(control) }.map_err(|_| "Cannot monitor VPN cancellation.")?;
                if settings["rule-update"] != false {
                    let used = settings["route-rule"]["rules"].as_array().into_iter().flatten().flat_map(|rule| rule["rule_set"].as_array().into_iter().flatten());
                    let urls: Vec<String> = used.filter_map(Value::as_str).map(str::to_string).collect();
                    tokio::spawn(crate::rules::keep_new(data.into(), data.join("rule-sets"), move || urls.clone()));
                }
                if settings["inbound-mode"] == "router" {
                    return Err("Router mode requires Linux gateway access.".into());
                }
                let proxy_only = settings["inbound-mode"] == "proxy";
                let listeners = jiyu_net::inbound::Listener::from_settings(&settings, !proxy_only, false)?;
                if proxy_only && listeners.is_empty() { return Err("Enable a local or LAN proxy port".into()); }
                let fake_ip_tunnel = settings["enable-fake-dns"] == true && matches!(profile, "warp" | "warp_masque" | "proton");
                // an imported config is the shared chain's, whatever its protocol, and so are Psiphon, Tor and MHR with a server of the user's
                let web_alone = jiyu_net::mhr::web_alone(&settings);
                if !listeners.is_empty() || fake_ip_tunnel || matches!(profile, "" | "psiphon" | "tor" | "auto") || profile == "mhr" && !web_alone {
                    let chain = if jiyu_net::chain::active(&settings) {
                        Some(jiyu_net::chain::Plan::new(&settings, settings["selected-config"].as_str().unwrap_or(""))?)
                    } else if web_alone {
                        None
                    } else {
                        Some(jiyu_net::chain::Plan::single(&settings, imported))
                    };
                    let chain = if let Some(plan) = chain {
                        tokio::select! {
                            _ = cancel.readable() => return Ok(()),
                            result = jiyu_net::chain::Chain::open(&plan, jiyu_net::dns::Ways::plain(), data, jiyu_net::chain::quiet()) => Some(result?),
                        }
                    } else { None };
                    let run = async {
                        let carrier = if web_alone {
                            let dial = chain.as_ref().map_or_else(jiyu_net::mhr::plain_dial, |c| c.exit.dial());
                            engine::Carrier::Mhr(mhr::Mhr::via(&settings, data, dial).await?)
                        } else {
                            let chain = chain.as_ref().expect("carrier planned");
                            if !chain.exit.takes_udp(routing.remote_dns.server().port) && matches!(routing.remote_dns.server().kind,
                                jiyu_net::dns::Kind::Quic | jiyu_net::dns::Kind::Http3(_)) {
                                return Err("This exit carries TCP only: choose TCP, TLS or HTTPS for Remote DNS.".into());
                            }
                            engine::Carrier::Chain(chain.clone())
                        };
                        let mut bound = Vec::new();
                        for listener in listeners {
                            let socket = listener.bind().await.map_err(|e| format!("Proxy {}: {e}", listener.address))?;
                            bound.push((listener, socket));
                        }
                        let dial = carrier.clone().explicit_dial(routing.clone());
                        let udp = carrier.clone().explicit_udp(routing.clone());
                        let counters = Arc::<jiyu_net::stack::Counters>::default();
                        let _listeners: Vec<_> = bound.into_iter().map(|(spec, listener)| spec.serve(listener, dial.clone(), udp.clone(), counters.clone())).collect();
                        if proxy_only {
                            traffic::track(&counters);
                            let _ = env.call_method(&service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                            let (mut live, routing) = (engine::Live::new(), Some(routing));
                            loop {
                                engine::answer_live(live.asked().await, carrier.clone(), &routing);
                            }
                        } else {
                            let mut tun = open_tun(env, &service, "172.19.0.1/30", mtu, routing::LISTENER)?;
                            // one number for both
                            tun.counters = counters;
                            traffic::track(&tun.counters);
                            engine::run(tun, mtu, || carrier.clone(), Some(routing), || {
                                let _ = env.call_method(&service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                            }).await
                        }
                    };
                    let result = tokio::select! { biased; _ = cancel.readable() => Ok(()), result = run => result };
                    if let Some(chain) = chain { chain.goodbye().await; }
                    return result;
                }
                if jiyu_net::chain::active(&settings) {
                    let plan = jiyu_net::chain::Plan::new(&settings, settings["selected-config"].as_str().unwrap_or(""))?;
                    let chain = tokio::select! {
                        _ = cancel.readable() => return Ok(()),
                        result = jiyu_net::chain::Chain::open(&plan, jiyu_net::dns::Ways::plain(), data, jiyu_net::chain::quiet()) => result?,
                    };
                    if !chain.exit.takes_udp(routing.remote_dns.server().port) && matches!(routing.remote_dns.server().kind,
                        jiyu_net::dns::Kind::Quic | jiyu_net::dns::Kind::Http3(_)) {
                        return Err("This exit carries TCP only: choose TCP, TLS or HTTPS for Remote DNS.".into());
                    }
                    let run = async {
                        let carrier = if web_alone {
                            engine::Carrier::Mhr(mhr::Mhr::via(&settings, data, chain.exit.dial()).await?)
                        } else { engine::Carrier::Chain(chain.clone()) };
                        let tun = open_tun(env, &service, "172.19.0.1/30", mtu, routing::LISTENER)?;
                        engine::run(tun, mtu, || carrier.clone(), Some(routing), || {
                            let _ = env.call_method(&service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                        }).await
                    };
                    let result = tokio::select! { _ = cancel.readable() => Ok(()), result = run => result };
                    chain.goodbye().await;
                    return result;
                }
                if profile == "argo" {
                    let (env, service) = (&mut *env, &service);
                    let establish = move || {
                        let tun = open_tun(env, service, "172.19.0.1/30", mtu, routing::LISTENER)?;
                        Ok((tun, move || {
                            let _ = env.call_method(service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                        }))
                    };
                    return builtin::argo(establish, mtu, data, &settings, Some(routing), async {
                        let _ = cancel.readable().await;
                    }).await;
                }
                let run = async {
                    if matches!(profile, "warp" | "warp_masque" | "proton") {
                        let network_v6 = env.call_method(&service, jni_str!("networkHasIpv6"), jni_sig!(() -> jboolean), &[])
                            .and_then(|v| v.z()).map_err(|e| e.to_string())?;
                        let mut warp = warp::Warp::open(settings.clone(), data, profile == "warp_masque", network_v6).await?;
                        let mut tun = open_tun(env, &service, &warp.cidrs(), warp.mtu, routing::LISTENER)?;
                        let mut first = true;
                        loop {
                            warp.run(&tun, Some(routing.clone()), || {
                                if first {
                                    let _ = env.call_method(&service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                                    first = false;
                                }
                            }).await?;
                            // A reconnected link lost IPv6. Replace the interface before closing the old fd.
                            tun = open_tun(env, &service, &warp.cidrs(), warp.mtu, routing::LISTENER)?;
                        }
                    }
                    let carrier = match profile {
                        "fragment" => engine::Carrier::Fragment(Arc::new(jiyu_net::fragment::Tricks::from_settings(&settings, true)?)),
                        "mhr" => engine::Carrier::Mhr(mhr::Mhr::open(&settings, data).await?),
                        _ => return Err("This built-in profile is unavailable on Android.".into()),
                    };
                    let tun = open_tun(env, &service, "172.19.0.1/30", mtu, routing::LISTENER)?;
                    let ready = || {
                        let _ = env.call_method(&service, jni_str!("onReady"), jni_sig!(() -> void), &[]);
                    };
                    engine::run(tun, mtu, || carrier.clone(), Some(routing), ready).await
                };
                tokio::select! {
                    biased;
                    _ = cancel.readable() => Ok(()),
                    result = run => result,
                }
            });
            runtime.shutdown_timeout(Duration::from_millis(100));
            result
        };
        let message = run().err().unwrap_or_default();
        JString::from_str(env, message)
    }).resolve::<jni::errors::ThrowRuntimeExAndDefault>()
}
