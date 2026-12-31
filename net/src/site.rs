//! What a server of ours (crate::serve) shows whoever is not its user: the files of a folder, or nothing under any name, as any web
//! server's site. They are in memory from the start, so no request ever goes to the disk, and no name leads out of the folder.

use bytes::Bytes;
use http::header::{ALLOW, CONTENT_LENGTH, CONTENT_TYPE};
use http::{Method, Response, StatusCode};
use std::collections::HashMap;
use std::path::Path;

/// The bytes a site may have
const MOST: usize = 64 << 20;

/// By the path they are asked for: what each is, and it.
#[derive(Default)]
pub struct Site(HashMap<String, (&'static str, Bytes)>);

impl Site {
    /// The files in `folder` and those under it; none where it is "". What begins with a dot is left out, and so is a link.
    pub fn read(folder: &str) -> Result<Site, String> {
        let (mut site, mut size) = (Site::default(), 0);
        if folder.is_empty() {
            return Ok(site);
        }
        site.add(Path::new(folder), "/", &mut size).map_err(|e| format!("the site {folder}: {e}"))?;
        if site.0.contains_key("/") { Ok(site) } else { Err(format!("the site {folder}: it has no index.html")) }
    }

    fn add(&mut self, folder: &Path, at: &str, size: &mut usize) -> std::io::Result<()> {
        for entry in std::fs::read_dir(folder)? {
            let entry = entry?;
            let (kind, name) = (entry.file_type()?, entry.file_name().to_string_lossy().into_owned());
            if name.starts_with('.') {
                continue;
            }
            if kind.is_dir() {
                self.add(&entry.path(), &format!("{at}{name}/"), size)?;
            } else if kind.is_file() {
                *size += usize::try_from(entry.metadata()?.len()).unwrap_or(MOST);
                if *size > MOST {
                    return Err(std::io::Error::other(format!("more than {} MB", MOST >> 20)));
                }
                let file = (kind_of(&name), Bytes::from(std::fs::read(entry.path())?));
                if name == "index.html" {
                    self.0.insert(at.into(), file.clone());
                }
                self.0.insert(format!("{at}{name}"), file);
            }
        }
        Ok(())
    }

    /// The answer to a request, with its whole body: a HEAD's is left out by who sends it.
    pub fn answer(&self, method: &Method, path: &str) -> Response<Bytes> {
        let asked = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
        let (status, (kind, body)) = if method != Method::GET && method != Method::HEAD {
            (StatusCode::METHOD_NOT_ALLOWED, page(StatusCode::METHOD_NOT_ALLOWED))
        } else if let Some(file) = self.0.get(&*asked) {
            (StatusCode::OK, file.clone())
        } else {
            (StatusCode::NOT_FOUND, self.0.get("/404.html").cloned().unwrap_or_else(|| page(StatusCode::NOT_FOUND)))
        };
        let mut answer = Response::builder().status(status).header(CONTENT_TYPE, kind).header(CONTENT_LENGTH, body.len());
        if status == StatusCode::METHOD_NOT_ALLOWED {
            answer = answer.header(ALLOW, "GET, HEAD");
        }
        answer.body(body).expect("headers of ours")
    }
}

fn page(status: StatusCode) -> (&'static str, Bytes) {
    ("text/html", format!("<html>\n<head><title>{status}</title></head>\n<body>\n<center><h1>{status}</h1></center>\n</body>\n</html>\n").into())
}

fn kind_of(name: &str) -> &'static str {
    match name.rsplit('.').next().unwrap_or("").to_ascii_lowercase().as_str() {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "js" | "mjs" => "text/javascript; charset=utf-8",
        "txt" => "text/plain; charset=utf-8",
        "json" | "webmanifest" => "application/json",
        "xml" => "application/xml",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "avif" => "image/avif",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        "woff" => "font/woff",
        "mp4" => "video/mp4",
        "pdf" => "application/pdf",
        _ => "application/octet-stream",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_folder_is_a_site_and_nothing_beside_it() {
        let root = std::env::temp_dir().join(format!("jiyu-site-{}", std::process::id()));
        let folder = root.join("www");
        std::fs::create_dir_all(folder.join("a b")).unwrap();
        std::fs::write(root.join("secret"), "no").unwrap();
        let read = || Site::read(folder.to_str().unwrap());
        assert!(read().err().unwrap().contains("index.html"));
        for (name, text) in [("index.html", "home"), ("a b/index.html", "inner"), ("a b/s.css", "x"), (".hidden", "no")] {
            std::fs::write(folder.join(name), text).unwrap();
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(root.join("secret"), folder.join("link")).unwrap();
        let site = read().unwrap();
        let get = |path| {
            let a = site.answer(&Method::GET, path);
            (a.status().as_u16(), a.headers()[CONTENT_TYPE].to_str().unwrap().to_string(), String::from_utf8(a.body().to_vec()).unwrap())
        };
        assert_eq!(get("/"), (200, "text/html; charset=utf-8".into(), "home".into()));
        assert_eq!((get("/index.html"), get("/a%20b/").2, get("/a%20b/s.css").1), (get("/"), "inner".into(), "text/css; charset=utf-8".into()));
        let nothing = get("/nothing");
        assert_eq!((nothing.0, nothing.1.as_str(), nothing.2.contains("404 Not Found")), (404, "text/html", true));
        for path in ["/link", "/.hidden", "/../secret", "/%2e%2e/secret", "/..%2fsecret", "//", "/a b/../index.html", "*", ""] {
            assert_eq!(get(path), nothing, "{path}");
        }
        let post = site.answer(&Method::POST, "/");
        assert!(post.status() == 405 && post.headers()[ALLOW] == "GET, HEAD");
        std::fs::write(folder.join("404.html"), "ours").unwrap();
        let ours = read().unwrap().answer(&Method::GET, "/nothing");
        assert_eq!((ours.status().as_u16(), &ours.body()[..]), (404, &b"ours"[..]));
        assert_eq!(Site::read("").unwrap().answer(&Method::GET, "/").status(), 404);
        std::fs::remove_dir_all(root).unwrap();
    }
}
