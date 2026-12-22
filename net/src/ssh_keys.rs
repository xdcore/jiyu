//! SSH's keys: a server's signature checked, and a user's key as ssh-keygen and OpenSSL write it.

use base64::Engine as _;
use btls::bn::{BigNum, BigNumContext};
use btls::ec::{EcGroup, EcKey, EcPoint, PointConversionForm};
use btls::ecdsa::EcdsaSig;
use btls::hash::MessageDigest;
use btls::nid::Nid;
use btls::pkey::{Id, PKey, Private};
use btls::rsa::Rsa;
use btls::sign::{Signer, Verifier};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use std::io;

pub(crate) fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!("SSH: {e}"))
}

/// The fields of a message, one after another.
pub(crate) struct Fields<'a>(pub &'a [u8]);

impl<'a> Fields<'a> {
    pub fn bytes(&mut self, n: usize) -> io::Result<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(n).ok_or_else(|| other("a message cut short"))?;
        self.0 = rest;
        Ok(taken)
    }
    pub fn u8(&mut self) -> io::Result<u8> {
        Ok(self.bytes(1)?[0])
    }
    pub fn u32(&mut self) -> io::Result<u32> {
        Ok(u32::from_be_bytes(self.bytes(4)?.try_into().unwrap()))
    }
    pub fn string(&mut self) -> io::Result<&'a [u8]> {
        let n = self.u32()?;
        self.bytes(n as usize)
    }
    pub fn text(&mut self) -> io::Result<String> {
        Ok(String::from_utf8_lossy(self.string()?).into_owned())
    }
    fn number(&mut self) -> io::Result<BigNum> {
        Ok(BigNum::from_slice(self.string()?)?)
    }
}

pub(crate) fn string(data: impl AsRef<[u8]>) -> Vec<u8> {
    let data = data.as_ref();
    [&(data.len() as u32).to_be_bytes()[..], data].concat()
}

/// A number from its bytes, the highest first.
pub(crate) fn number(bytes: &[u8]) -> Vec<u8> {
    let bytes = &bytes[bytes.iter().take_while(|b| **b == 0).count()..];
    let sign = bytes.first().is_some_and(|b| *b >= 0x80);
    string([if sign { &[0][..] } else { &[] }, bytes].concat())
}

fn curve(kind: &str) -> Option<(Nid, MessageDigest)> {
    Some(match kind.strip_prefix("ecdsa-sha2-")? {
        "nistp256" => (Nid::X9_62_PRIME256V1, MessageDigest::sha256()),
        "nistp384" => (Nid::SECP384R1, MessageDigest::sha384()),
        "nistp521" => (Nid::SECP521R1, MessageDigest::sha512()),
        _ => return None,
    })
}

/// The signatures taken from a server, and the kind of key each is of.
pub(crate) const HOST_KEYS: [(&str, &str); 6] = [
    ("ssh-ed25519", "ssh-ed25519"),
    ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256"),
    ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384"),
    ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521"),
    ("rsa-sha2-512", "ssh-rsa"),
    ("rsa-sha2-256", "ssh-rsa"),
];

/// Whether `signature`, of the kind agreed on, is `key`'s of `data`.
pub(crate) fn verify(algorithm: &str, key: &[u8], signature: &[u8], data: &[u8]) -> io::Result<()> {
    let (mut key, mut signature) = (Fields(key), Fields(signature));
    let kind = key.text()?;
    if signature.text()? != algorithm || !HOST_KEYS.contains(&(algorithm, &kind)) {
        return Err(other("the server signs with another key than it said"));
    }
    let mut signature = Fields(signature.string()?);
    let right = if let Some((nid, digest)) = curve(&kind) {
        key.string()?;
        let group = EcGroup::from_curve_name(nid)?;
        let point = EcPoint::from_bytes(&group, key.string()?, &mut *BigNumContext::new()?)?;
        let sig = EcdsaSig::from_private_components(signature.number()?, signature.number()?)?;
        sig.verify(&btls::hash::hash(digest, data)?, &*EcKey::from_public_key(&group, &point)?)?
    } else if kind == "ssh-rsa" {
        let (e, n) = (key.number()?, key.number()?);
        let key = PKey::from_rsa(Rsa::from_public_components(n, e)?)?;
        let digest = if algorithm == "rsa-sha2-512" { MessageDigest::sha512() } else { MessageDigest::sha256() };
        let mut verifier = Verifier::new(digest, &key)?;
        verifier.update(data)?;
        verifier.verify(signature.0)?
    } else {
        UnparsedPublicKey::new(&ED25519, key.string()?).verify(data, signature.0).is_ok()
    };
    if right { Ok(()) } else { Err(other("the server's signature is wrong")) }
}

enum Secret {
    Ed25519(Ed25519KeyPair),
    Rsa(PKey<Private>),
    Ec(EcKey<Private>, MessageDigest),
}

/// A user's key: how it signs, and its public part as the server knows it.
pub(crate) struct UserKey {
    pub algorithm: String,
    pub public: Vec<u8>,
    secret: Secret,
}

impl UserKey {
    pub fn parse(text: &str, passphrase: &str) -> io::Result<UserKey> {
        // shortcut: OpenSSH's encrypted files want its bcrypt_pbkdf; the error says what takes the passphrase off
        let Some(body) = text.split("-----BEGIN OPENSSH PRIVATE KEY-----").nth(1) else {
            let key = if passphrase.is_empty() { PKey::private_key_from_pem_callback(text.as_bytes(), |_| Ok(0)) } else { PKey::private_key_from_pem_passphrase(text.as_bytes(), passphrase.as_bytes()) };
            let key = key.map_err(|_| other(if passphrase.is_empty() { "a private key that cannot be read" } else { "a private key that this passphrase does not open" }))?;
            return match key.id() {
                Id::RSA => Self::rsa(key.rsa()?),
                Id::EC => Self::ec(key.ec_key()?),
                Id::ED25519 => Self::ed25519(key.raw_private_key(&mut [0; 32])?),
                _ => Err(other("a private key of another kind")),
            };
        };
        let body: String = body.split("-----END").next().unwrap_or("").split_whitespace().collect();
        let body = base64::engine::general_purpose::STANDARD.decode(body).map_err(|_| other("a private key that is not base64"))?;
        let mut file = Fields(body.strip_prefix(b"openssh-key-v1\0").ok_or_else(|| other("not an OpenSSH private key"))?);
        if file.string()? != b"none" {
            return Err(other("an encrypted private key: ssh-keygen -p takes the passphrase off"));
        }
        (file.string()?, file.string()?);
        if file.u32()? != 1 {
            return Err(other("a file of several private keys"));
        }
        file.string()?;
        let mut key = Fields(file.string()?);
        if key.u32()? != key.u32()? {
            return Err(other("a broken private key"));
        }
        match key.text()?.as_str() {
            "ssh-ed25519" => {
                key.string()?;
                Self::ed25519(key.string()?.get(..32).ok_or_else(|| other("a broken private key"))?)
            }
            "ssh-rsa" => {
                let [n, e, d, iqmp, p, q] = [key.number()?, key.number()?, key.number()?, key.number()?, key.number()?, key.number()?];
                let below = |prime: &BigNum| -> io::Result<BigNum> {
                    let (mut less, mut rest) = (BigNum::from_slice(&prime.to_vec())?, BigNum::new()?);
                    less.sub_word(1)?;
                    rest.checked_rem(&d, &less, &mut *BigNumContext::new()?)?;
                    Ok(rest)
                };
                let (dp, dq) = (below(&p)?, below(&q)?);
                Self::rsa(Rsa::from_private_components(n, e, d, p, q, dp, dq, iqmp)?)
            }
            kind if let Some((nid, _)) = curve(kind) => {
                key.string()?;
                let group = EcGroup::from_curve_name(nid)?;
                let point = EcPoint::from_bytes(&group, key.string()?, &mut *BigNumContext::new()?)?;
                Self::ec(EcKey::from_private_components(&group, &*key.number()?, &point)?)
            }
            kind => Err(other(format!("a private key of the kind {kind}"))),
        }
    }

    fn ed25519(seed: &[u8]) -> io::Result<UserKey> {
        let pair = Ed25519KeyPair::from_seed_unchecked(seed).map_err(|_| other("a broken private key"))?;
        Ok(UserKey { algorithm: "ssh-ed25519".into(), public: [string("ssh-ed25519"), string(pair.public_key())].concat(), secret: Secret::Ed25519(pair) })
    }

    fn rsa(key: Rsa<Private>) -> io::Result<UserKey> {
        let public = [string("ssh-rsa"), number(&key.e().to_vec()), number(&key.n().to_vec())].concat();
        // every server that is not ten years old takes it
        Ok(UserKey { algorithm: "rsa-sha2-256".into(), public, secret: Secret::Rsa(PKey::from_rsa(key)?) })
    }

    fn ec(key: EcKey<Private>) -> io::Result<UserKey> {
        let name = ["nistp256", "nistp384", "nistp521"].into_iter().find(|n| curve(&format!("ecdsa-sha2-{n}")).map(|c| c.0) == key.group().curve_name());
        let name = name.ok_or_else(|| other("a private key on another curve"))?;
        let algorithm = format!("ecdsa-sha2-{name}");
        let point = key.public_key().to_bytes(key.group(), PointConversionForm::UNCOMPRESSED, &mut *BigNumContext::new()?)?;
        let digest = curve(&algorithm).expect("one of these").1;
        Ok(UserKey { public: [string(&algorithm), string(name), string(point)].concat(), algorithm, secret: Secret::Ec(key, digest) })
    }

    pub fn sign(&self, data: &[u8]) -> io::Result<Vec<u8>> {
        let signature = match &self.secret {
            Secret::Ed25519(pair) => pair.sign(data).as_ref().to_vec(),
            Secret::Rsa(key) => {
                let mut signer = Signer::new(MessageDigest::sha256(), key)?;
                signer.update(data)?;
                signer.sign_to_vec()?
            }
            Secret::Ec(key, digest) => {
                let sig = EcdsaSig::sign(&btls::hash::hash(*digest, data)?, &**key)?;
                [number(&sig.r().to_vec()), number(&sig.s().to_vec())].concat()
            }
        };
        Ok([string(&self.algorithm), string(signature)].concat())
    }
}

/// The key of a line of authorized_keys or known_hosts.
pub(crate) fn public(line: &str) -> Result<Vec<u8>, String> {
    let key = line.split_whitespace().skip_while(|w| !HOST_KEYS.iter().any(|(_, kind)| kind == w)).nth(1);
    let key = key.and_then(|k| base64::engine::general_purpose::STANDARD.decode(k).ok());
    key.filter(|k| Fields(k).string().is_ok()).ok_or_else(|| "SSH's host_key, which is not a public key".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_have_no_sign() {
        assert_eq!(number(&[0, 0, 0x7f, 1]), [0, 0, 0, 2, 0x7f, 1]);
        assert_eq!(number(&[0x80]), [0, 0, 0, 2, 0, 0x80]);
        assert_eq!(number(&[0]), [0, 0, 0, 0]);
        assert!(Fields(&[0, 0, 0, 9, 1]).string().is_err());
    }

    /// Keys as ssh-keygen makes them, where it is.
    #[test]
    fn what_ssh_keygen_writes() {
        let dir = std::env::temp_dir().join(format!("jiyu-ssh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        for (i, (kind, more)) in [("ed25519", &[][..]), ("rsa", &["-b", "2048"]), ("rsa", &["-b", "2048", "-m", "PEM"]), ("ecdsa", &["-b", "256"]), ("ecdsa", &["-b", "384", "-m", "PKCS8"]), ("ecdsa", &["-b", "521"]), ("rsa", &["-b", "2048", "-m", "PEM", "-N", "secret"])].into_iter().enumerate() {
            let file = dir.join(i.to_string());
            let _ = std::fs::remove_file(&file);
            let phrase = if more.contains(&"-N") { &[][..] } else { &["-N", ""] };
            let Ok(made) = std::process::Command::new("ssh-keygen").args(["-q", "-t", kind, "-f"]).arg(&file).args(more).args(phrase).output() else { return };
            assert!(made.status.success(), "{made:?}");
            let text = std::fs::read_to_string(&file).unwrap();
            let key = UserKey::parse(&text, if phrase.is_empty() { "secret" } else { "" }).unwrap_or_else(|e| panic!("{kind} {more:?}: {e}"));
            let line = std::fs::read_to_string(file.with_extension("pub")).unwrap();
            assert_eq!(public(&line).unwrap(), key.public, "{kind} {more:?}");
            let signature = key.sign(b"these").unwrap();
            verify(&key.algorithm, &key.public, &signature, b"these").unwrap();
            assert!(verify(&key.algorithm, &key.public, &signature, b"those").is_err());
            if phrase.is_empty() {
                assert!(UserKey::parse(&text, "").is_err() && UserKey::parse(&text, "wrong").is_err());
            }
        }
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(public("not a key").is_err());
        assert!(UserKey::parse("nothing", "").is_err());
    }
}
