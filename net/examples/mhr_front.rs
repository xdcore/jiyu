//! A Google front with an Apps Script behind it, for service/tests/mhr.sh: `mhr_front ADDRESS DIR` makes a
//! CA in DIR (ca.crt, for SSL_CERT_FILE) and answers each request relayed with as many zeros as its
//! path's last part says. An upload's answer is its length. `mhr_front ADDRESS DIR COMMAND…`: that command is the script
//! (jiyu_serverside/apps_script.js), a process a run, 30 at once as Google has it, and what it says comes by a redirect; a line for each run on stdout.

use base64::Engine;
use http_body_util::{BodyExt, Full};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::pin::Pin;
use std::process::Stdio;
use std::sync::Mutex;
use tokio::io::AsyncWriteExt;
use tokio::sync::Semaphore;

fn one(request: &Value) -> Value {
    let base64 = base64::engine::general_purpose::STANDARD;
    let body = match request["b"].as_str() {
        Some(sent) => base64.decode(sent).unwrap().len().to_string().into_bytes(),
        None => vec![0; request["u"].as_str().unwrap().rsplit('/').next().unwrap().parse().unwrap_or(0)],
    };
    json!({"s": 200, "h": {"content-type": "application/octet-stream"}, "b": base64.encode(body)})
}

async fn script(command: &[String], body: &[u8]) -> Vec<u8> {
    let mut run = tokio::process::Command::new(&command[0]).args(&command[1..]).stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().unwrap();
    let mut stdin = run.stdin.take().unwrap();
    let _ = stdin.write_all(body).await;
    drop(stdin);
    run.wait_with_output().await.unwrap().stdout
}

#[tokio::main]
async fn main() {
    let mut args = std::env::args().skip(1);
    let (address, dir) = (args.next().unwrap(), std::path::PathBuf::from(args.next().unwrap()));
    let ca = jiyu_net::mhr::Authority::ensure(&dir.join("ca.crt"), &dir.join("ca.key")).unwrap();
    let acceptor = ca.acceptor("www.google.com", b"\x02h2\x08http/1.1").unwrap();
    let listener = tokio::net::TcpListener::bind(address).await.unwrap();
    let command: &'static [String] = args.collect::<Vec<_>>().leak();
    let said: &'static Mutex<Vec<Option<Vec<u8>>>> = Box::leak(Box::default());
    let began = std::time::Instant::now();
    let runs: &'static Semaphore = Box::leak(Box::new(Semaphore::new(30)));
    loop {
        let Ok((tcp, _)) = listener.accept().await else { continue };
        let acceptor = acceptor.clone();
        tokio::spawn(async move {
            let mut tls = tokio_btls::SslStream::new(btls::ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
            if Pin::new(&mut tls).accept().await.is_err() {
                return;
            }
            let service = hyper::service::service_fn(|request: http::Request<hyper::body::Incoming>| async move {
                let id = request.uri().query().and_then(|q| q.strip_prefix("id=")?.parse::<usize>().ok());
                if let Some(id) = id {
                    let answer = said.lock().unwrap()[id].take().unwrap_or_default();
                    return Ok(http::Response::new(Full::new(answer.into())));
                }
                let body = request.into_body().collect().await.map(|b| b.to_bytes()).unwrap_or_default();
                if !command.is_empty() {
                    let came = began.elapsed();
                    let answer = match runs.try_acquire() {
                        Ok(_run) => script(command, &body).await,
                        Err(_) => b"<html>Too many simultaneous invocations</html>".to_vec(),
                    };
                    println!("a run: {} bytes in, {} out, from {} to {} ms", body.len(), answer.len(), came.as_millis(), began.elapsed().as_millis());
                    let mut all = said.lock().unwrap();
                    all.push(Some(answer));
                    let to = format!("https://script.googleusercontent.com/macros/echo?id={}", all.len() - 1);
                    return Ok(http::Response::builder().status(302).header("location", to).body(Full::default()).unwrap());
                }
                let v: Value = serde_json::from_slice(&body).unwrap_or_default();
                let answer = match v["q"].as_array() {
                    Some(q) => json!({"q": q.iter().map(one).collect::<Vec<_>>()}),
                    None => one(&v),
                };
                Ok::<_, Infallible>(http::Response::new(Full::new(bytes::Bytes::from(answer.to_string()))))
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new()).initial_stream_window_size(4 << 20).initial_connection_window_size(16 << 20).serve_connection(TokioIo::new(tls), service).await;
        });
    }
}
